//! One window for several items selected together in Explorer ("Encrypt with Radlock"
//! or "Decrypt with Radlock" on a multi-selection).
//!
//! Encrypting offers each item separately or all of them combined into one `.radlock`
//! (which decrypts to a folder holding them). Decrypting tries one password (and
//! keyfile) on every file. Every item gets its own result line; one failure doesn't
//! stop the rest.

use super::*;
use radlock::{encrypt_items, encrypt_items_and_delete, PayloadKind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq)]
enum Combine {
    Separately,
    OneArchive,
}

/// The outcome for one line of the result screen.
struct ItemResult {
    name: String,
    /// Output path and any notes (e.g. repairs), or why it failed.
    outcome: std::result::Result<(PathBuf, Vec<String>), String>,
}

enum Status {
    Idle,
    Working {
        rx: Receiver<std::result::Result<Vec<ItemResult>, String>>,
        done: Arc<AtomicUsize>,
    },
    Failed(String),
    Finished(Vec<ItemResult>),
}

pub struct BatchApp {
    logo: TextureHandle,
    action: Action,
    items: Vec<PathBuf>,
    password: Zeroizing<String>,
    confirm: Zeroizing<String>,
    show_password: bool,
    /// Decrypting: at least one file needs a keyfile.
    keyfile_required: bool,
    use_keyfile: bool,
    keyfile: Option<PathBuf>,
    recovery: bool,
    overwrite: bool,
    delete_original: bool,
    combine: Combine,
    archive_name: String,
    focus_requested: bool,
    /// Decrypting: "Test all" was clicked, so files are only checked, not decrypted.
    testing: bool,
    /// The password was filled in by Suggest and hasn't been edited since.
    suggested: bool,
    /// Encrypting: why overwriting the originals may not erase every copy.
    storage_note: Option<&'static str>,
    /// Encrypting: "More options" (keyfile, recovery data) is expanded.
    more_open: bool,
    /// Decrypting: outputs that already exist, found when the window opens (folders
    /// aren't listed: they're never replaced, they get a free name instead).
    existing_decrypt_outputs: Vec<PathBuf>,
    status: Status,
}

/// "report" for report.pdf, "Photos" for a folder.
fn short_name(p: &Path) -> String {
    let name = if p.is_dir() {
        p.file_name()
    } else {
        p.file_stem()
    };
    name.map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| display_name(p))
}

impl BatchApp {
    pub fn new(logo: TextureHandle, action: Action, items: Vec<PathBuf>) -> Self {
        let keyfile_required = action == Action::Decrypt
            && items
                .iter()
                .any(|p| inspect(p).is_ok_and(|i| i.needs_keyfile));
        let archive_name = format!("{} and {} more", short_name(&items[0]), items.len() - 1);
        let storage_note = (action == Action::Encrypt)
            .then(|| radlock::wipe::storage_note(&items[0]))
            .flatten();
        let existing_decrypt_outputs = if action == Action::Decrypt {
            items
                .iter()
                .filter(|p| inspect(p).is_ok_and(|i| i.kind == PayloadKind::File))
                .filter_map(|p| radlock::ops::default_decrypt_output(p).ok())
                .filter(|o| o.exists())
                .collect()
        } else {
            Vec::new()
        };
        Self {
            logo,
            action,
            items,
            password: Zeroizing::new(String::new()),
            confirm: Zeroizing::new(String::new()),
            show_password: false,
            keyfile_required,
            use_keyfile: false,
            keyfile: None,
            recovery: false,
            overwrite: false,
            delete_original: false,
            combine: Combine::Separately,
            archive_name,
            focus_requested: false,
            testing: false,
            suggested: false,
            storage_note,
            more_open: false,
            existing_decrypt_outputs,
            status: Status::Idle,
        }
    }

    fn folder(&self) -> PathBuf {
        self.items[0]
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default()
    }

    fn archive_path(&self) -> PathBuf {
        self.folder().join(format!(
            "{}.{}",
            self.archive_name.trim(),
            radlock::ops::EXTENSION
        ))
    }

    /// Outputs that are already there and would be replaced if "Replace them" is ticked.
    fn existing_outputs(&self) -> Vec<PathBuf> {
        match (self.action, self.combine) {
            (Action::Encrypt, Combine::OneArchive) => {
                let p = self.archive_path();
                if p.exists() {
                    vec![p]
                } else {
                    Vec::new()
                }
            }
            (Action::Encrypt, Combine::Separately) => self
                .items
                .iter()
                .filter_map(|p| radlock::ops::default_encrypt_output(p).ok())
                .filter(|o| o.exists())
                .collect(),
            (Action::Decrypt, _) => self.existing_decrypt_outputs.clone(),
        }
    }

    fn wants_keyfile(&self) -> bool {
        match self.action {
            Action::Encrypt => self.use_keyfile,
            Action::Decrypt => self.keyfile_required,
        }
    }

    fn validation_error(&self) -> Option<String> {
        if self.password.is_empty() {
            return Some("Enter a password".into());
        }
        if self.action == Action::Encrypt && *self.password != *self.confirm {
            return Some("Passwords do not match".into());
        }
        if self.wants_keyfile() {
            let Some(k) = &self.keyfile else {
                return Some("Choose a keyfile".into());
            };
            let inside = self.action == Action::Encrypt
                && self.items.iter().any(|item| {
                    match (std::fs::canonicalize(k), std::fs::canonicalize(item)) {
                        (Ok(k), Ok(t)) => k.starts_with(t),
                        _ => false,
                    }
                });
            if inside {
                return Some(KEYFILE_INSIDE_TARGET.into());
            }
        }
        if self.action == Action::Encrypt && self.combine == Combine::OneArchive {
            let name = self.archive_name.trim();
            let one_part = Path::new(name).components().count() == 1;
            if name.is_empty()
                || !one_part
                || radlock::archive::check_entry_path(Path::new(name)).is_err()
            {
                return Some("Choose a valid name for the combined file".into());
            }
            if self.archive_path().exists() && !self.overwrite {
                return Some(format!(
                    "{name}.radlock already exists here; tick \u{201c}Replace it\u{201d} to \
                     overwrite it"
                ));
            }
        }
        None
    }

    fn start(&mut self, ctx: &egui::Context, testing: bool) {
        self.testing = testing;
        let (tx, rx) = channel();
        let done = Arc::new(AtomicUsize::new(0));
        let action = self.action;
        let items = self.items.clone();
        let password = self.password.clone();
        let keyfile = self.wants_keyfile().then(|| self.keyfile.clone()).flatten();
        let opts = EncryptOptions {
            force: self.overwrite,
            recovery: self.recovery,
            ..Default::default()
        };
        let delete = self.delete_original;
        let combine = self.combine;
        let archive = self.archive_path();
        let counter = done.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let tick = || {
                counter.fetch_add(1, Ordering::SeqCst);
                ctx2.request_repaint();
            };
            let result = (|| {
                let creds =
                    credentials(&password, keyfile.as_deref()).map_err(|e| friendly_error(&e))?;
                // Decrypting a mix: files without a keyfile must be tried without it.
                let password_only = Credentials::password(password.as_bytes());
                let mut results = Vec::new();
                match (action, combine) {
                    (Action::Encrypt, Combine::OneArchive) => {
                        let r = if delete {
                            encrypt_items_and_delete(&items, &archive, &creds, &opts)
                        } else {
                            encrypt_items(&items, &archive, &creds, &opts)
                        };
                        results.push(ItemResult {
                            name: display_name(&archive),
                            outcome: r
                                .map(|out| (out, Vec::new()))
                                .map_err(|e| friendly_error(&e)),
                        });
                        tick();
                    }
                    (Action::Encrypt, Combine::Separately) => {
                        for item in &items {
                            let r = if delete {
                                encrypt_and_delete(item, None, &creds, &opts)
                            } else {
                                encrypt_path(item, None, &creds, &opts)
                            };
                            results.push(ItemResult {
                                name: display_name(item),
                                outcome: r
                                    .map(|out| (out, Vec::new()))
                                    .map_err(|e| friendly_error(&e)),
                            });
                            tick();
                        }
                    }
                    (Action::Decrypt, _) if testing => {
                        for item in &items {
                            let r = inspect(item).and_then(|info| {
                                let c = if info.needs_keyfile {
                                    &creds
                                } else {
                                    &password_only
                                };
                                radlock::verify(item, c)
                            });
                            results.push(ItemResult {
                                name: display_name(item),
                                outcome: r
                                    .map(|v| (item.clone(), verify_notes(&v)))
                                    .map_err(|e| friendly_error(&e)),
                            });
                            tick();
                        }
                    }
                    (Action::Decrypt, _) => {
                        for item in &items {
                            let r = (|| {
                                let mut out = radlock::ops::default_decrypt_output(item)?;
                                let info = inspect(item)?;
                                if info.kind == PayloadKind::Folder {
                                    out = free_path(&out);
                                }
                                let c = if info.needs_keyfile {
                                    &creds
                                } else {
                                    &password_only
                                };
                                radlock::ops::decrypt(item, Some(&out), c, opts.force)
                            })();
                            results.push(ItemResult {
                                name: display_name(item),
                                outcome: r
                                    .map(|d| {
                                        let notes = repair_notes(&d);
                                        (d.output, notes)
                                    })
                                    .map_err(|e| friendly_error(&e)),
                            });
                            tick();
                        }
                    }
                }
                Ok(results)
            })();
            let _ = tx.send(result);
            ctx2.request_repaint();
        });
        self.status = Status::Working { rx, done };
    }

    fn poll(&mut self) {
        let Status::Working { rx, .. } = &self.status else {
            return;
        };
        let Ok(result) = rx.try_recv() else { return };
        self.status = match result {
            Ok(results) => {
                self.password.clear();
                self.confirm.clear();
                Status::Finished(results)
            }
            Err(msg) => Status::Failed(msg),
        };
    }

    /// Number of steps the job reports (one per item, or one for a combined file).
    fn steps(&self) -> usize {
        if self.action == Action::Encrypt && self.combine == Combine::OneArchive {
            1
        } else {
            self.items.len()
        }
    }

    fn item_list(&self, ui: &mut Ui) {
        egui::ScrollArea::vertical()
            .max_height(96.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                for item in &self.items {
                    let kind = if item.is_dir() { "  (folder)" } else { "" };
                    ui.label(
                        RichText::new(format!("\u{2022}  {}{kind}", display_name(item)))
                            .color(palette::TEXT),
                    );
                }
            });
    }

    fn form_ui(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let n = self.items.len();
        let kicker = match self.action {
            Action::Encrypt => format!("ENCRYPT {n} ITEMS"),
            Action::Decrypt => format!("DECRYPT {n} FILES"),
        };
        let folder = self.folder();
        header(
            ui,
            &self.logo,
            &kicker,
            palette::ACCENT_HOVER,
            &format!("{} and {} more", display_name(&self.items[0]), n - 1),
            Some(&folder),
        );
        self.item_list(ui);
        ui.add_space(6.0);

        let working = matches!(self.status, Status::Working { .. });
        let mut submit = false;
        ui.add_enabled_ui(!working, |ui| {
            if self.action == Action::Encrypt {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.radio_value(
                    &mut self.combine,
                    Combine::Separately,
                    format!("Encrypt each item separately ({n} .radlock files)"),
                );
                ui.radio_value(
                    &mut self.combine,
                    Combine::OneArchive,
                    "Combine into one .radlock",
                );
                if self.combine == Combine::OneArchive {
                    ui.horizontal(|ui| {
                        ui.add_space(24.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut self.archive_name)
                                .desired_width(260.0)
                                .margin(Margin::symmetric(8, 5)),
                        );
                        ui.label(RichText::new(".radlock").color(palette::TEXT_DIM));
                    });
                    ui.horizontal(|ui| {
                        ui.add_space(24.0);
                        ui.label(
                            RichText::new("Decrypts to a folder with this name.")
                                .small()
                                .color(palette::TEXT_FAINT),
                        );
                    });
                }
                ui.add_space(6.0);
            }

            if self.action == Action::Encrypt {
                if new_password_label(ui, "Password", Some(&mut self.show_password)) {
                    if let Some(p) = suggested_passphrase() {
                        self.password = p.clone();
                        self.confirm = p;
                        self.show_password = true;
                        self.suggested = true;
                    }
                }
            } else {
                label_with_toggle(ui, "Password", &mut self.show_password);
            }
            let hint = match self.action {
                Action::Encrypt => "Choose a password",
                Action::Decrypt => "Enter the password",
            };
            let pw = ui.add(password_field(
                &mut self.password,
                !self.show_password,
                hint,
            ));
            if !self.focus_requested {
                pw.request_focus();
                self.focus_requested = true;
            }
            if pw.changed() {
                self.suggested = false;
            }
            let mut enter = pw.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if self.action == Action::Encrypt {
                if !self.password.is_empty() {
                    strength_meter(ui, &self.password);
                }
                ui.add_space(2.0);
                field_label(ui, "Confirm password");
                let c = ui.add(password_field(
                    &mut self.confirm,
                    !self.show_password,
                    "Type it again",
                ));
                if enter {
                    c.request_focus();
                    enter = false;
                }
                enter |= c.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if self.suggested {
                    suggested_note(ui);
                }
            }
            submit |= enter;

            if self.action == Action::Decrypt && self.keyfile_required {
                keyfile_row(
                    ui,
                    "Keyfile (some of these files need one)",
                    &mut self.keyfile,
                );
            }
            ui.add_space(6.0);
            ui.spacing_mut().item_spacing.y = 4.0;
            match self.existing_outputs().as_slice() {
                [] => {}
                [one] => replace_existing(ui, one, &mut self.overwrite),
                many => {
                    let names: Vec<String> =
                        many.iter().take(3).map(|p| display_name(p)).collect();
                    let more = if many.len() > 3 { ", \u{2026}" } else { "" };
                    ui.label(
                        RichText::new(format!(
                            "{} of the results already exist here ({}{more}).",
                            many.len(),
                            names.join(", ")
                        ))
                        .small()
                        .color(palette::WARN),
                    );
                    checkbox(ui, &mut self.overwrite, "Replace them");
                }
            }
            if self.action == Action::Encrypt {
                checkbox(
                    ui,
                    &mut self.delete_original,
                    "Delete the originals after encrypting",
                )
                .on_hover_text(
                    "Each only after its encrypted copy is written and verified. The \
                     originals are overwritten, then deleted. Permanent: skips the Recycle Bin.",
                );

                let mut active = Vec::new();
                if self.use_keyfile {
                    active.push("keyfile");
                }
                if self.recovery {
                    active.push("recovery data");
                }
                ui.add_space(2.0);
                if more_options_toggle(ui, self.more_open, &active) {
                    self.more_open = !self.more_open;
                }
                if self.more_open {
                    ui.indent("more_options", |ui| {
                        checkbox(ui, &mut self.use_keyfile, "Also require a keyfile");
                        if self.use_keyfile {
                            keyfile_row(ui, "Keyfile", &mut self.keyfile);
                            keyfile_warning(ui);
                            ui.add_space(2.0);
                        }
                        checkbox(ui, &mut self.recovery, "Add recovery data").on_hover_text(
                            "About 6% larger. Lets Radlock repair small damage, like a \
                             few bad sectors.",
                        );
                    });
                }
            }
        });

        if self.action == Action::Encrypt && self.delete_original {
            ui.add_space(4.0);
            banner(ui, Tone::Warn, 0.0, |ui| {
                banner_title(ui, Tone::Warn, "The originals will be permanently deleted");
                body_text(
                    ui,
                    "They're overwritten, then deleted, skipping the Recycle Bin. Make \
                     sure you remember the password.",
                );
                if let Some(note) = self.storage_note {
                    ui.label(RichText::new(note).small().color(palette::TEXT_FAINT));
                }
            });
        }
        let problem = self.validation_error();
        if let Some(p) = &problem {
            // Shown even when "More options" is collapsed: it blocks encrypting.
            if p.as_str() == KEYFILE_INSIDE_TARGET {
                error_note(ui, p);
            }
        }
        if let Status::Failed(msg) = &self.status {
            ui.add_space(4.0);
            banner(ui, Tone::Danger, 0.0, |ui| {
                banner_title(ui, Tone::Danger, "Couldn't start");
                body_text(ui, msg.as_str());
            });
        }

        let verb = self.action.verb();
        let mut test = false;
        footer(ui, |ui| {
            let go = primary_button(ui, !working && problem.is_none(), verb)
                .on_disabled_hover_text(problem.clone().unwrap_or_default());
            submit |= go.clicked();
            if secondary_button(ui, !working, "Cancel").clicked() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            if self.action == Action::Decrypt {
                test = secondary_button(ui, !working && problem.is_none(), "Test all")
                    .on_hover_text(
                        "Check that every file opens and is intact, without decrypting \
                         anything to disk.",
                    )
                    .on_disabled_hover_text(problem.clone().unwrap_or_default())
                    .clicked();
            }
            if let Status::Working { done, .. } = &self.status {
                let step = (done.load(Ordering::SeqCst) + 1).min(self.steps());
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.spinner();
                    let msg = match self.action {
                        _ if self.testing => "Testing",
                        Action::Encrypt => "Encrypting",
                        Action::Decrypt => "Decrypting",
                    };
                    let text = if self.steps() > 1 {
                        format!("{msg} {step} of {}\u{2026}", self.steps())
                    } else {
                        format!("{msg}\u{2026}")
                    };
                    ui.label(RichText::new(text).color(palette::TEXT_DIM));
                });
            }
        });
        if (submit || test) && !working && problem.is_none() {
            self.start(ctx, test);
        }
    }

    fn finished_ui(&self, ui: &mut Ui, ctx: &egui::Context, results: &[ItemResult]) {
        let ok = results.iter().filter(|r| r.outcome.is_ok()).count();
        let verb = match self.action {
            _ if self.testing => "open and intact",
            Action::Encrypt => "encrypted",
            Action::Decrypt => "decrypted",
        };
        let (title, tone) = if ok == results.len() {
            (format!("All {verb}"), palette::SUCCESS)
        } else {
            (format!("{ok} of {} {verb}", results.len()), palette::WARN)
        };
        header(ui, &self.logo, "DONE", tone, &title, None);
        egui::ScrollArea::vertical()
            .max_height(260.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for r in results {
                    match &r.outcome {
                        Ok((out, notes)) => {
                            let line = if self.testing {
                                format!("\u{2714}  {}", r.name)
                            } else {
                                format!("\u{2714}  {}  \u{2192}  {}", r.name, display_name(out))
                            };
                            ui.label(RichText::new(line).color(palette::SUCCESS));
                            for n in notes {
                                ui.label(
                                    RichText::new(format!("      {n}"))
                                        .small()
                                        .color(palette::WARN),
                                );
                            }
                        }
                        Err(why) => {
                            ui.label(
                                RichText::new(format!("\u{2716}  {}", r.name))
                                    .color(palette::DANGER),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("      {why}"))
                                        .small()
                                        .color(palette::TEXT_DIM),
                                )
                                .wrap(),
                            );
                        }
                    }
                }
            });
        footer(ui, |ui| {
            if primary_button(ui, true, "Close").clicked() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            if secondary_button(ui, true, "Show in folder").clicked() {
                open_in_explorer(&self.folder());
            }
        });
    }

    /// A file dropped on the window becomes the keyfile.
    fn take_dropped_keyfile(&mut self, ctx: &egui::Context) {
        if !matches!(self.status, Status::Idle | Status::Failed(_)) {
            return;
        }
        let Some(path) = ctx.input(|i| i.raw.dropped_files.iter().find_map(|f| f.path.clone()))
        else {
            return;
        };
        if path.is_dir() {
            return;
        }
        match self.action {
            Action::Encrypt => {
                self.use_keyfile = true;
                self.keyfile = Some(path);
                self.more_open = true;
            }
            Action::Decrypt if self.keyfile_required => self.keyfile = Some(path),
            Action::Decrypt => {}
        }
    }
}

impl eframe::App for BatchApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        // Closing mid-job would abandon it halfway; finish first.
        if ctx.input(|i| i.viewport().close_requested())
            && matches!(self.status, Status::Working { .. })
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        self.take_dropped_keyfile(ctx);

        egui::CentralPanel::default()
            .frame(page_frame())
            .show(ctx, |ui| {
                if let Status::Finished(results) = &self.status {
                    self.finished_ui(ui, ctx, results);
                } else {
                    self.form_ui(ui, ctx);
                }
                fit_window_to_content(ctx, ui);
            });

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}
