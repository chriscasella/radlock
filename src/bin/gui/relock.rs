//! Close and Encrypt for an unlocked folder, from the window's button or automatically
//! when Windows locks (Win+L) or goes to sleep.
//!
//! The automatic part runs on its own thread, not in the window's update: a minimized
//! window, or one behind the lock screen, may not be redrawn until someone looks at it.
//!
//! - **Locked:** a thread polls the session's lock state every couple of seconds.
//! - **Sleep:** a suspend/resume callback (no window needed, so nothing to fight winit
//!   over). Windows allows about 2 s before sleeping, so the relock starts without
//!   counting on finishing; the process is frozen mid-way and carries on after resume.
//! - **Files still open:** the attempt fails without changing anything (see
//!   [`relock_folder`]). It's retried every 30 s until it works or the user is back
//!   (the PC is unlocked again), who then sees the list of files in the window.

use eframe::egui;
use radlock::{relock_folder, Credentials, EncryptOptions, Error, Progress};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How often the lock state is checked.
const POLL: Duration = Duration::from_secs(2);
/// How long to wait before trying an automatic relock again after it failed.
const RETRY: Duration = Duration::from_secs(30);
/// How long the suspend callback holds up sleep while the relock runs. Windows allows
/// about 2 s.
#[cfg(windows)]
const SUSPEND_WAIT: Duration = Duration::from_millis(1500);

/// Why an automatic relock started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Locked,
    Sleep,
}

impl Reason {
    /// "when your PC was locked", for messages.
    pub fn when(self) -> &'static str {
        match self {
            Reason::Locked => "when your PC was locked",
            Reason::Sleep => "when your PC went to sleep",
        }
    }
}

/// A finished relock attempt.
pub struct Outcome {
    pub result: Result<(), Error>,
    /// Set if it started automatically.
    pub auto: Option<Reason>,
}

struct Shared {
    folder: PathBuf,
    enc: PathBuf,
    /// Password and keyfile hash to re-encrypt with; zeroized when dropped.
    creds: Credentials,
    /// Re-encrypt with recovery data, as the file had it.
    recovery: bool,
    /// Some while a relock runs: how far it has got.
    running: Mutex<Option<Progress>>,
    /// A relock succeeded: the session is over.
    finished: AtomicBool,
    outcomes: Sender<Outcome>,
    ctx: egui::Context,
}

/// Runs relocks for one unlocked folder, one at a time.
#[derive(Clone)]
pub struct Relocker(Arc<Shared>);

impl Relocker {
    /// Returns the relocker and where finished attempts are reported.
    pub fn new(
        folder: PathBuf,
        enc: PathBuf,
        creds: Credentials,
        recovery: bool,
        ctx: egui::Context,
    ) -> (Self, Receiver<Outcome>) {
        let (outcomes, rx) = channel();
        let shared = Shared {
            folder,
            enc,
            creds,
            recovery,
            running: Mutex::new(None),
            finished: AtomicBool::new(false),
            outcomes,
            ctx,
        };
        (Self(Arc::new(shared)), rx)
    }

    fn running(&self) -> MutexGuard<'_, Option<Progress>> {
        self.0.running.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// How far the running relock has got, or None if none is running.
    pub fn progress(&self) -> Option<Progress> {
        self.running().clone()
    }

    pub fn busy(&self) -> bool {
        self.running().is_some()
    }

    fn finished(&self) -> bool {
        self.0.finished.load(Ordering::Acquire)
    }

    /// Marks a relock as running, unless one already is or the folder is locked.
    fn claim(&self) -> Option<Progress> {
        let mut running = self.running();
        if running.is_some() || self.finished() {
            return None;
        }
        let progress = Progress::new();
        *running = Some(progress.clone());
        Some(progress)
    }

    /// Runs a claimed relock on this thread and reports it. True if it worked.
    fn run(&self, progress: Progress, auto: Option<Reason>) -> bool {
        let s = &self.0;
        let opts = EncryptOptions {
            recovery: s.recovery,
            progress,
            ..Default::default()
        };
        let result = relock_folder(&s.folder, &s.enc, &s.creds, &opts);
        let ok = result.is_ok();
        {
            let mut running = self.running();
            s.finished.store(ok, Ordering::Release);
            *running = None;
        }
        let _ = s.outcomes.send(Outcome { result, auto });
        s.ctx.request_repaint();
        ok
    }

    /// Starts a relock on a new thread (Close and Encrypt). False if one is already
    /// running.
    pub fn start(&self) -> bool {
        let Some(progress) = self.claim() else {
            return false;
        };
        let me = self.clone();
        std::thread::spawn(move || me.run(progress, None));
        true
    }

    /// Runs an automatic relock on this thread. None if one is already running.
    fn run_auto(&self, reason: Reason) -> Option<bool> {
        let progress = self.claim()?;
        Some(self.run(progress, Some(reason)))
    }
}

/// What the watcher thread is told.
enum Signal {
    /// Windows is about to sleep. The sender is answered once the relock attempt is
    /// over, so the suspend callback can hold up sleep for a moment.
    Suspending(Option<Sender<()>>),
    Resumed,
    Stop,
}

/// A change in whether the PC is locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edge {
    Locked,
    Unlocked,
}

/// Turns lock-state readings into changes. Only changes count: a folder unlocked while
/// the reading is already "locked" (or unknown) isn't relocked on that reading alone.
#[derive(Default)]
struct LockEdges(Option<bool>);

impl LockEdges {
    /// `locked`: the latest reading, None if it couldn't be read (ignored).
    fn update(&mut self, locked: Option<bool>) -> Option<Edge> {
        let now = locked?;
        match (self.0.replace(now), now) {
            (Some(false), true) => Some(Edge::Locked),
            (Some(true), false) => Some(Edge::Unlocked),
            _ => None,
        }
    }
}

/// When to try an automatic relock.
#[derive(Default)]
struct Plan {
    pending: Option<Reason>,
    next_try: Option<Instant>,
}

impl Plan {
    fn want(&mut self, reason: Reason, now: Instant) {
        // Locked and then asleep: still "locked" as far as the user is concerned.
        self.pending.get_or_insert(reason);
        self.next_try = Some(now);
    }

    fn on_signal(&mut self, signal: &Signal, now: Instant) {
        match signal {
            Signal::Suspending(_) => self.want(Reason::Sleep, now),
            // Woken up with the folder still unlocked: try again straight away.
            Signal::Resumed if self.pending.is_some() => self.next_try = Some(now),
            _ => {}
        }
    }

    fn on_edge(&mut self, edge: Edge, now: Instant) {
        match edge {
            Edge::Locked => self.want(Reason::Locked, now),
            // The user is back: the window shows what's still open, and they take it
            // from there.
            Edge::Unlocked => *self = Plan::default(),
        }
    }

    /// The reason to try now, if it's time.
    fn due(&self, now: Instant) -> Option<Reason> {
        self.pending
            .filter(|_| self.next_try.is_some_and(|t| now >= t))
    }

    /// After an attempt: `None` means another relock was already running.
    fn attempted(&mut self, worked: Option<bool>, now: Instant) {
        self.next_try = Some(match worked {
            None => now + POLL,
            Some(_) => now + RETRY,
        });
    }
}

fn watch(relocker: Relocker, signals: Receiver<Signal>) {
    let mut edges = LockEdges::default();
    edges.update(session_locked());
    let mut plan = Plan::default();
    loop {
        let mut ack = None;
        match signals.recv_timeout(POLL) {
            Ok(Signal::Stop) | Err(RecvTimeoutError::Disconnected) => return,
            Ok(signal) => {
                plan.on_signal(&signal, Instant::now());
                if let Signal::Suspending(a) = signal {
                    ack = a;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
        if relocker.finished() {
            return;
        }
        if let Some(edge) = edges.update(session_locked()) {
            plan.on_edge(edge, Instant::now());
        }
        if let Some(reason) = plan.due(Instant::now()) {
            let worked = relocker.run_auto(reason);
            if worked == Some(true) {
                return;
            }
            plan.attempted(worked, Instant::now());
        }
        if let Some(ack) = ack {
            let _ = ack.send(());
        }
    }
}

/// Watches for Windows locking or going to sleep, and relocks the folder when it does.
/// Stops when dropped (waiting for a relock in progress to finish).
pub struct Watcher {
    signals: Sender<Signal>,
    thread: Option<JoinHandle<()>>,
    #[cfg(windows)]
    _power: Option<power::Registration>,
}

impl Watcher {
    /// None where locking can't be detected (not Windows).
    pub fn start(relocker: Relocker) -> Option<Self> {
        if cfg!(not(windows)) {
            return None;
        }
        let (signals, rx) = channel();
        // Without sleep notifications, locking still works (and sleep usually locks).
        #[cfg(windows)]
        let power = power::Registration::new(signals.clone());
        let thread = std::thread::Builder::new()
            .name("radlock-autolock".into())
            .spawn(move || watch(relocker, rx))
            .ok()?;
        Some(Self {
            signals,
            thread: Some(thread),
            #[cfg(windows)]
            _power: power,
        })
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        #[cfg(windows)]
        drop(self._power.take());
        let _ = self.signals.send(Signal::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Whether this Windows session is locked; None if it can't be told.
#[cfg(windows)]
fn session_locked() -> Option<bool> {
    use windows::core::PWSTR;
    use windows::Win32::System::RemoteDesktop::{
        WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfoEx, WTSINFOEXW,
        WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_LOCK,
        WTS_SESSIONSTATE_UNLOCK,
    };

    let mut buf = PWSTR::null();
    let mut len = 0u32;
    // SAFETY: on success the buffer holds `len` bytes, read only when big enough for a
    // WTSINFOEXW, and is freed with WTSFreeMemory.
    unsafe {
        WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buf,
            &mut len,
        )
        .ok()?;
        if buf.is_null() {
            return None;
        }
        let flags = (len as usize >= std::mem::size_of::<WTSINFOEXW>())
            .then(|| buf.0.cast::<WTSINFOEXW>().read_unaligned())
            .filter(|info| info.Level == 1)
            .map(|info| info.Data.WTSInfoExLevel1.SessionFlags as u32);
        WTSFreeMemory(buf.0.cast());
        match flags? {
            WTS_SESSIONSTATE_LOCK => Some(true),
            WTS_SESSIONSTATE_UNLOCK => Some(false),
            _ => None,
        }
    }
}

#[cfg(not(windows))]
fn session_locked() -> Option<bool> {
    None
}

/// Sleep and wake notifications through a callback, so no window is needed.
#[cfg(windows)]
mod power {
    use super::{Signal, SUSPEND_WAIT};
    use std::ffi::c_void;
    use std::sync::mpsc::{channel, Sender};
    use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows::Win32::System::Power::{
        PowerRegisterSuspendResumeNotification, PowerUnregisterSuspendResumeNotification,
        DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, HPOWERNOTIFY,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND,
    };

    pub struct Registration {
        handle: *mut c_void,
        /// Owned by this registration; the callback borrows it until unregistered.
        context: *mut Sender<Signal>,
        _params: Box<DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS>,
    }

    impl Registration {
        pub fn new(signals: Sender<Signal>) -> Option<Self> {
            let context = Box::into_raw(Box::new(signals));
            let mut params = Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
                Callback: Some(on_power),
                Context: context.cast(),
            });
            let mut handle = std::ptr::null_mut();
            // SAFETY: `params` and `context` live until Drop, which unregisters first.
            let err = unsafe {
                PowerRegisterSuspendResumeNotification(
                    DEVICE_NOTIFY_CALLBACK,
                    HANDLE(std::ptr::from_mut(&mut *params).cast()),
                    &mut handle,
                )
            };
            if err != ERROR_SUCCESS {
                // SAFETY: not registered, so nothing else holds the pointer.
                drop(unsafe { Box::from_raw(context) });
                return None;
            }
            Some(Self {
                handle,
                context,
                _params: params,
            })
        }
    }

    impl Drop for Registration {
        fn drop(&mut self) {
            // SAFETY: unregistering stops further callbacks before the context is freed.
            unsafe {
                let _ =
                    PowerUnregisterSuspendResumeNotification(HPOWERNOTIFY(self.handle as isize));
                drop(Box::from_raw(self.context));
            }
        }
    }

    unsafe extern "system" fn on_power(
        context: *const c_void,
        kind: u32,
        _setting: *const c_void,
    ) -> u32 {
        // SAFETY: `context` is the Registration's Sender, alive while registered.
        let signals = unsafe { &*context.cast::<Sender<Signal>>() };
        match kind {
            PBT_APMSUSPEND => {
                let (ack, done) = channel();
                if signals.send(Signal::Suspending(Some(ack))).is_ok() {
                    let _ = done.recv_timeout(SUSPEND_WAIT);
                }
            }
            PBT_APMRESUMEAUTOMATIC => {
                let _ = signals.send(Signal::Resumed);
            }
            _ => {}
        }
        ERROR_SUCCESS.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_changes_in_lock_state_count() {
        let mut e = LockEdges::default();
        assert_eq!(e.update(Some(true)), None, "first reading is not a change");
        assert_eq!(e.update(Some(true)), None);
        assert_eq!(e.update(None), None, "unreadable is ignored");
        assert_eq!(e.update(Some(false)), Some(Edge::Unlocked));
        assert_eq!(e.update(None), None);
        assert_eq!(e.update(Some(true)), Some(Edge::Locked));
        assert_eq!(e.update(Some(true)), None);
    }

    #[test]
    fn locking_relocks_now_and_failures_retry_until_the_user_is_back() {
        let t0 = Instant::now();
        let mut p = Plan::default();
        assert_eq!(p.due(t0), None);

        p.on_edge(Edge::Locked, t0);
        assert_eq!(p.due(t0), Some(Reason::Locked));

        // Files still open: wait before the next try.
        p.attempted(Some(false), t0);
        assert_eq!(p.due(t0 + POLL), None);
        assert_eq!(p.due(t0 + RETRY), Some(Reason::Locked));

        // A relock from the button was running: check again soon.
        p.attempted(None, t0);
        assert_eq!(p.due(t0 + POLL), Some(Reason::Locked));

        // Unlocking the PC hands it back to the user.
        p.on_edge(Edge::Unlocked, t0);
        assert_eq!(p.due(t0 + RETRY), None);
    }

    #[test]
    fn sleep_relocks_and_waking_retries_at_once() {
        let t0 = Instant::now();
        let mut p = Plan::default();
        p.on_signal(&Signal::Resumed, t0);
        assert_eq!(p.due(t0), None, "waking alone does nothing");

        p.on_signal(&Signal::Suspending(None), t0);
        assert_eq!(p.due(t0), Some(Reason::Sleep));
        p.attempted(Some(false), t0);
        assert_eq!(p.due(t0 + POLL), None);

        p.on_signal(&Signal::Resumed, t0 + POLL);
        assert_eq!(p.due(t0 + POLL), Some(Reason::Sleep));
    }

    #[test]
    fn locked_then_asleep_stays_locked() {
        let t0 = Instant::now();
        let mut p = Plan::default();
        p.on_edge(Edge::Locked, t0);
        p.on_signal(&Signal::Suspending(None), t0);
        assert_eq!(p.due(t0), Some(Reason::Locked));
    }

    #[cfg(windows)]
    #[test]
    fn lock_state_can_be_read() {
        // Unknown on some service sessions (CI); it mustn't fail either way.
        let _ = session_locked();
    }
}
