//! `--report <file>`: tells whoever opened the window (`radlock mcp`) how it ended.
//!
//! Exactly one small JSON object is written:
//!
//! - `{"status": "done", ...}` as soon as the job succeeds (the window may stay open,
//!   for example for an unlocked folder);
//! - otherwise when the window closes: `{"status": "failed", "message": ...}` if the
//!   last attempt failed (say, a wrong password), else `{"status": "cancelled"}`.
//!
//! It's written to a temporary name and renamed into place, so a reader never sees half
//! of it. It never holds a password or file contents: only paths and messages.

use eframe::egui;
use serde_json::{json, Value};
use std::path::PathBuf;

pub struct Report {
    path: Option<PathBuf>,
    sent: bool,
    /// Why the last attempt failed, reported if the window closes without success.
    last_error: Option<String>,
    raised: bool,
}

impl Report {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            sent: false,
            last_error: None,
            raised: false,
        }
    }

    /// The window was opened by another program, which waits for its result.
    pub fn wanted(&self) -> bool {
        self.path.is_some()
    }

    /// Brings the window forward once: it was opened from the background, so Windows
    /// may leave it behind the app the user is in.
    pub fn raise_once(&mut self, ctx: &egui::Context) {
        if self.wanted() && !self.raised {
            self.raised = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                egui::UserAttentionType::Informational,
            ));
        }
    }

    /// The job worked. `details` is an object; `"status": "done"` is added to it.
    pub fn done(&mut self, mut details: Value) {
        if let Some(obj) = details.as_object_mut() {
            obj.insert("status".into(), "done".into());
        }
        self.send(details);
    }

    /// An attempt failed; the user may still try again in the window.
    pub fn failed_attempt(&mut self, message: &str) {
        if !self.sent {
            self.last_error = Some(message.to_string());
        }
    }

    fn send(&mut self, value: Value) {
        if self.sent {
            return;
        }
        self.sent = true;
        let Some(path) = &self.path else { return };
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        // Nothing useful to do if this fails: the reader then sees "closed without a
        // result" once the window exits.
        if std::fs::write(&tmp, value.to_string()).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

impl Drop for Report {
    /// The window is closing without having succeeded.
    fn drop(&mut self) {
        let value = match self.last_error.take() {
            Some(message) => json!({ "status": "failed", "message": message }),
            None => json!({ "status": "cancelled" }),
        };
        self.send(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(p: &std::path::Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    #[test]
    fn success_is_reported_once_and_closing_adds_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.json");
        let mut r = Report::new(Some(path.clone()));
        r.failed_attempt("wrong password");
        r.done(json!({ "items": [] }));
        assert_eq!(read(&path)["status"], "done");
        r.failed_attempt("later failure");
        drop(r);
        assert_eq!(read(&path), json!({ "status": "done", "items": [] }));
        assert!(!dir.path().join("report.json.tmp").exists());
    }

    #[test]
    fn closing_after_a_failure_reports_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.json");
        let mut r = Report::new(Some(path.clone()));
        r.failed_attempt("Wrong password");
        drop(r);
        assert_eq!(
            read(&path),
            json!({ "status": "failed", "message": "Wrong password" })
        );
    }

    #[test]
    fn closing_untouched_is_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.json");
        drop(Report::new(Some(path.clone())));
        assert_eq!(read(&path), json!({ "status": "cancelled" }));
    }

    #[test]
    fn without_a_path_nothing_is_written() {
        let mut r = Report::new(None);
        assert!(!r.wanted());
        r.done(json!({}));
    }
}
