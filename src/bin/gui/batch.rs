//! One window for several items selected together in Explorer ("Encrypt with Radlock"
//! or "Decrypt with Radlock" on a multi-selection).
//!
//! Encrypting offers each item separately or all of them combined into one `.radlock`
//! (which decrypts to a folder holding them). Decrypting tries one password (and
//! keyfile) on every file. Every item gets its own result line; one failure doesn't
//! stop the rest.

use super::*;
use radlock::{encrypt_items, encrypt_items_and_delete, PayloadKind};
use std::sync::{Arc, Mutex};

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
        /// Whether each finished step worked, in order.
        outcomes: Arc<Mutex<Vec<bool>>>,
        /// How far the current step has got.
        progress: Progress,
    },
    Failed(String),
    Finished(Vec<ItemResult>),
}

pub struct BatchApp {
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
    /// Where to tell `radlock mcp` how it ended, if it opened this window.
    report: report::Report,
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
    pub fn new(action: Action, items: Vec<PathBuf>, report: report::Report) -> Self {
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
            report,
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
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let progress = Progress::new();
        let action = self.action;
        let items = self.items.clone();
        let password = self.password.clone();
        let keyfile = self.wants_keyfile().then(|| self.keyfile.clone()).flatten();
        let opts = EncryptOptions {
            force: self.overwrite,
            recovery: self.recovery,
            progress: progress.clone(),
            ..Default::default()
        };
        let delete = self.delete_original;
        let combine = self.combine;
        let archive = self.archive_path();
        let finished = outcomes.clone();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let progress = opts.progress.clone();
            let tick = |ok: bool| {
                if let Ok(mut f) = finished.lock() {
                    f.push(ok);
                }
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
                        tick(results.last().is_some_and(|r| r.outcome.is_ok()));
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
                            tick(results.last().is_some_and(|r| r.outcome.is_ok()));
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
                                radlock::verify_with_progress(item, c, &progress)
                            });
                            results.push(ItemResult {
                                name: display_name(item),
                                outcome: r
                                    .map(|v| (item.clone(), verify_notes(&v)))
                                    .map_err(|e| friendly_error(&e)),
                            });
                            tick(results.last().is_some_and(|r| r.outcome.is_ok()));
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
                                radlock::decrypt_with_progress(
                                    item,
                                    Some(&out),
                                    c,
                                    opts.force,
                                    &progress,
                                )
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
                            tick(results.last().is_some_and(|r| r.outcome.is_ok()));
                        }
                    }
                }
                Ok(results)
            })();
            let _ = tx.send(result);
            ctx2.request_repaint();
        });
        self.status = Status::Working {
            rx,
            outcomes,
            progress,
        };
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
                self.report.done(report_items(&results));
                Status::Finished(results)
            }
            Err(msg) => {
                self.report.failed_attempt(&msg);
                Status::Failed(msg)
            }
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
            Action::Encrypt => format!("Encrypt {n} items"),
            Action::Decrypt => format!("Decrypt {n} files"),
        };
        let folder = self.folder();
        header(
            ui,
            &kicker,
            palette::LINK,
            &format!("{} and {} more", display_name(&self.items[0]), n - 1),
            Some(&folder.display().to_string()),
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
                                .size(12.0)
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
        });
        if (submit || test) && !working && problem.is_none() {
            self.start(ctx, test);
        }
    }

    /// While the job runs: a bar for the whole job, then each item with a check mark
    /// (or a cross) once done, the current one with its percentage, the rest waiting.
    fn working_ui(&self, ui: &mut Ui, outcomes: &[bool], progress: &Progress) {
        ui.ctx().request_repaint_after(Duration::from_millis(100));
        let steps = self.steps();
        let n = self.items.len();
        let verb = match self.action {
            _ if self.testing => "Testing",
            Action::Encrypt => "Encrypting",
            Action::Decrypt => "Decrypting",
        };
        let title = match self.action {
            Action::Encrypt if self.combine == Combine::OneArchive => {
                format!("Into {}", display_name(&self.archive_path()))
            }
            Action::Encrypt => "Each into its own .radlock file".to_string(),
            Action::Decrypt => "With the same password".to_string(),
        };
        let folder = self.folder();
        let noun = match self.action {
            Action::Encrypt => "items",
            Action::Decrypt => "files",
        };
        header(
            ui,
            &format!("{verb} {n} {noun}"),
            palette::LINK,
            &title,
            Some(&folder.display().to_string()),
            Some(&folder),
        );

        let current = progress.fraction().unwrap_or(0.0);
        let overall = (outcomes.len() as f32 + current) / steps as f32;
        progress_bar(ui, ui.available_width(), overall);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("{} of {steps} done", outcomes.len()))
                    .font(fonts::mono(12.0))
                    .color(palette::TEXT_DIM),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(stage_label(progress.stage()))
                        .font(fonts::mono(12.0))
                        .color(palette::TEXT_DIM),
                );
            });
        });
        ui.add_space(6.0);

        // One row per step: the items, or the combined file.
        let rows: Vec<String> = if steps == 1 && n > 1 {
            vec![display_name(&self.archive_path())]
        } else {
            self.items.iter().map(|p| display_name(p)).collect()
        };
        egui::ScrollArea::vertical()
            .max_height(300.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (i, name) in rows.iter().enumerate() {
                    let (rect, _) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 40.0),
                        egui::Sense::hover(),
                    );
                    let p = ui.painter();
                    p.hline(rect.x_range(), rect.top(), Stroke::new(1.0_f32, palette::BORDER));
                    let mid = rect.center().y;
                    let icon = egui::pos2(rect.left() + 8.0, mid);
                    let (text_color, right) = match outcomes.get(i) {
                        Some(true) => {
                            p.text(icon, egui::Align2::CENTER_CENTER, "\u{2714}", fonts::regular(13.0), palette::SUCCESS);
                            (palette::TEXT, String::new())
                        }
                        Some(false) => {
                            p.text(icon, egui::Align2::CENTER_CENTER, "\u{2716}", fonts::regular(13.0), palette::DANGER);
                            (palette::TEXT, "failed".to_string())
                        }
                        None if i == outcomes.len() => {
                            // A turning arc, like egui's spinner.
                            let t = ui.input(|inp| inp.time) as f32;
                            let start = t * 4.0;
                            let pts: Vec<egui::Pos2> = (0..=16)
                                .map(|k| {
                                    let a = start + k as f32 / 16.0 * 4.5;
                                    icon + 5.0 * egui::vec2(a.cos(), a.sin())
                                })
                                .collect();
                            p.add(egui::Shape::line(pts, Stroke::new(2.0_f32, palette::LINK)));
                            let pct = progress
                                .fraction()
                                .map(|f| format!("{:.0}%", f * 100.0))
                                .unwrap_or_default();
                            (palette::TEXT, pct)
                        }
                        None => {
                            p.circle_filled(icon, 3.0, palette::TEXT_FAINT);
                            (palette::TEXT_DIM, String::new())
                        }
                    };
                    let right_w = if right.is_empty() { 0.0 } else { 56.0 };
                    let text_rect = egui::Rect::from_min_max(
                        egui::pos2(rect.left() + 26.0, rect.top()),
                        egui::pos2(rect.right() - right_w, rect.bottom()),
                    );
                    let galley = ui.painter().layout_no_wrap(
                        name.clone(),
                        fonts::regular(14.0),
                        text_color,
                    );
                    // One line only: long names are cut off at the right.
                    ui.painter().with_clip_rect(text_rect).galley(
                        egui::pos2(text_rect.left(), mid - galley.rows[0].height() / 2.0),
                        galley,
                        text_color,
                    );
                    if !right.is_empty() {
                        ui.painter().text(
                            egui::pos2(rect.right(), mid),
                            egui::Align2::RIGHT_CENTER,
                            right,
                            fonts::mono(12.0),
                            palette::TEXT_DIM,
                        );
                    }
                }
            });
        footer(ui, |ui| {
            let note = if self.delete_original && self.action == Action::Encrypt {
                "Originals are deleted once each is checked"
            } else if self.testing {
                "Nothing is written to disk"
            } else {
                "Keep this window open until it finishes"
            };
            footer_status(ui, note, false);
        });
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
        header(ui, "Done", tone, &title, None, None);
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

/// Each item's output or why it failed, for `--report`.
fn report_items(results: &[ItemResult]) -> serde_json::Value {
    let items: Vec<_> = results
        .iter()
        .map(|r| match &r.outcome {
            Ok((output, notes)) => json!({
                "name": r.name,
                "output": output.display().to_string(),
                "notes": notes,
            }),
            Err(message) => json!({ "name": r.name, "error": message }),
        })
        .collect();
    json!({ "items": items })
}

impl eframe::App for BatchApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.report.raise_once(ctx);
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
                } else if let Status::Working {
                    outcomes, progress, ..
                } = &self.status
                {
                    let done = outcomes.lock().map(|o| o.clone()).unwrap_or_default();
                    self.working_ui(ui, &done, progress);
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
