//! Encrypted `.nr` profile exchange, drag/drop, and PNG QR scanning.
//!
//! File dialogs, Argon2id derivation, AES-GCM, compression, and image decoding
//! all run on worker threads. The egui thread only renders previews and merges
//! an already validated profile array into `AppState`.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui::{self, Align, CornerRadius, Frame, Id, Layout, Margin, RichText, Stroke};

use crate::core::profile_file::{self, NrError};
use crate::models::{AppState, Profile, ToastKind};
use crate::ui::{
    ACCENT_BRIGHT, AMBER, BORDER, CARD, CARD_ALT, CHECK, FAINT, FOLDER, GREEN, MUTED, RED, TEXT, X,
    chip, icon_text, primary_button, protocol_badge, secondary_button, secret_input, text_input,
};

/// PNG files are decoded before the grayscale pixel cap is applied; keep the
/// compressed input bounded as well so a small file cannot be a disk bomb.
const MAX_QR_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Initial selection for a scoped `.nr` export. Once opened, the candidate
/// IDs are snapshotted so later list changes cannot widen the scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportScope {
    All,
    Profile(u64),
    Group(String),
}

struct PreviewData {
    source: String,
    profiles: Vec<Profile>,
    encrypted: bool,
    app_version: String,
}

enum FileMessage {
    Idle,
    Exported(Result<(PathBuf, usize), String>),
    Preview(PreviewData),
    NeedsPassword { source: String, bytes: Vec<u8> },
    ImportFailed(String),
}

/// UI state and worker channel for `.nr` and QR file operations.
pub struct ProfileFilesUi {
    tx: Sender<FileMessage>,
    rx: Receiver<FileMessage>,
    export_open: bool,
    export_password: String,
    export_confirm: String,
    export_show: bool,
    export_busy: bool,
    export_notice: Option<(bool, String)>,
    export_scope_title: String,
    export_filename: String,
    export_note: String,
    export_candidates: Vec<(u64, String)>,
    export_selected: HashSet<u64>,
    import_open: bool,
    import_source: String,
    import_password: String,
    import_show: bool,
    import_busy: bool,
    import_error: Option<String>,
    picker_busy: bool,
    preview: Option<PreviewData>,
    locked_bytes: Option<Vec<u8>>,
}

impl Default for ProfileFilesUi {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            tx,
            rx,
            export_open: false,
            export_password: String::new(),
            export_confirm: String::new(),
            export_show: false,
            export_busy: false,
            export_notice: None,
            export_scope_title: String::new(),
            export_filename: String::from("netrust-profiles.nr"),
            export_note: String::new(),
            export_candidates: Vec::new(),
            export_selected: HashSet::new(),
            import_open: false,
            import_source: String::new(),
            import_password: String::new(),
            import_show: false,
            import_busy: false,
            import_error: None,
            picker_busy: false,
            preview: None,
            locked_bytes: None,
        }
    }
}

impl ProfileFilesUi {
    pub fn is_busy(&self) -> bool {
        self.picker_busy || self.export_busy || self.import_busy
    }

    /// Number of profiles the requested scope resolves to in the live store.
    pub fn scope_count(profiles: &[Profile], scope: &ExportScope) -> usize {
        match scope {
            ExportScope::All => profiles.len(),
            ExportScope::Profile(id) => profiles.iter().filter(|profile| profile.id == *id).count(),
            ExportScope::Group(group) => profiles
                .iter()
                .filter(|profile| profile.group_name().eq_ignore_ascii_case(group.trim()))
                .count(),
        }
    }

    /// Open the export modal pre-scoped to all, one server, or one group.
    /// Returns false for an empty scope (the caller disables/shows a notice).
    pub fn open_export(&mut self, profiles: &[Profile], scope: ExportScope) -> bool {
        let selected: Vec<&Profile> = match &scope {
            ExportScope::All => profiles.iter().collect(),
            ExportScope::Profile(id) => profiles.iter().filter(|p| p.id == *id).collect(),
            ExportScope::Group(group) => profiles
                .iter()
                .filter(|p| p.group_name().eq_ignore_ascii_case(group.trim()))
                .collect(),
        };
        if selected.is_empty() {
            return false;
        }
        self.export_candidates = selected
            .iter()
            .map(|profile| (profile.id, profile.display_name()))
            .collect();
        self.export_selected = selected.iter().map(|profile| profile.id).collect();
        self.export_scope_title = match &scope {
            ExportScope::All => format!(
                "All profiles ({} {})",
                selected.len(),
                if selected.len() == 1 {
                    "server"
                } else {
                    "servers"
                }
            ),
            ExportScope::Profile(_) => format!(
                "1 server: {}",
                self.export_candidates
                    .first()
                    .map(|(_, name)| name.as_str())
                    .unwrap_or("profile")
            ),
            ExportScope::Group(group) => format!(
                "Group: {group} ({} {})",
                selected.len(),
                if selected.len() == 1 {
                    "server"
                } else {
                    "servers"
                }
            ),
        };
        let label = match &scope {
            ExportScope::All => String::from("netrust-profiles"),
            ExportScope::Profile(_) => self
                .export_candidates
                .first()
                .map(|(_, name)| name.clone())
                .unwrap_or_else(|| String::from("profile")),
            ExportScope::Group(group) => group.clone(),
        };
        self.export_filename = profile_file::export_file_name(&label);
        self.export_note.clear();
        self.export_open = true;
        self.export_password.clear();
        self.export_confirm.clear();
        self.export_show = false;
        self.export_busy = false;
        self.export_notice = None;
        true
    }

    /// Pick a `.nr` or PNG QR image and decode it on a worker thread.
    pub fn pick_import(&mut self, ctx: &egui::Context) {
        if self.is_busy() {
            return;
        }
        self.picker_busy = true;
        let tx = self.tx.clone();
        let wake = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name(String::from("netrust-profile-pick"))
            .spawn(move || {
                let message = match pick_open_file(
                    "Open NetRust profile or QR image",
                    "NetRust profile or QR image|*.nr;*.png|All files|*.*",
                ) {
                    Ok(Some(path)) => match read_bounded_file(&path, MAX_QR_FILE_BYTES) {
                        Ok(bytes) => {
                            return deliver_loaded(&tx, &wake, display_name(&path), &bytes);
                        }
                        Err(error) => FileMessage::ImportFailed(error),
                    },
                    Ok(None) => FileMessage::Idle,
                    Err(error) => FileMessage::ImportFailed(error),
                };
                let _ = tx.send(message);
                wake.request_repaint();
            });
        if spawned.is_err() {
            self.picker_busy = false;
            self.import_open = true;
            self.import_error = Some(String::from("could not start the profile file worker"));
            ctx.request_repaint();
        }
    }

    /// Pick a PNG QR code and preview the profile it contains.
    pub fn pick_qr(&mut self, ctx: &egui::Context) {
        if self.is_busy() {
            return;
        }
        self.picker_busy = true;
        let tx = self.tx.clone();
        let wake = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name(String::from("netrust-qr-scan"))
            .spawn(move || {
                let message = match pick_open_file(
                    "Open a QR code image",
                    "PNG images (*.png)|*.png|All files|*.*",
                ) {
                    Ok(Some(path)) => match read_bounded_file(&path, MAX_QR_FILE_BYTES) {
                        Ok(bytes) => {
                            return deliver_loaded(&tx, &wake, display_name(&path), &bytes);
                        }
                        Err(error) => FileMessage::ImportFailed(error),
                    },
                    Ok(None) => FileMessage::Idle,
                    Err(error) => FileMessage::ImportFailed(error),
                };
                let _ = tx.send(message);
                wake.request_repaint();
            });
        if spawned.is_err() {
            self.picker_busy = false;
            self.import_open = true;
            self.import_error = Some(String::from("could not start the QR scan worker"));
            ctx.request_repaint();
        }
    }

    /// Open a path supplied by drag/drop, a dropped QR, or the command line.
    pub fn submit_path(&mut self, path: PathBuf, ctx: &egui::Context) {
        let tx = self.tx.clone();
        let wake = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name(String::from("netrust-profile-open"))
            .spawn(move || {
                let source = display_name(&path);
                let message = match read_bounded_file(&path, MAX_QR_FILE_BYTES) {
                    Ok(bytes) => return deliver_loaded(&tx, &wake, source, &bytes),
                    Err(error) => FileMessage::ImportFailed(error),
                };
                let _ = tx.send(message);
                wake.request_repaint();
            });
        if spawned.is_err() {
            self.import_open = true;
            self.import_error = Some(String::from("could not start the profile file worker"));
            ctx.request_repaint();
        }
    }

    /// Consume finished worker results without blocking the UI thread.
    pub fn poll(&mut self, state: &mut AppState) {
        while let Ok(message) = self.rx.try_recv() {
            match message {
                FileMessage::Idle => {
                    self.picker_busy = false;
                    self.export_busy = false;
                    self.import_busy = false;
                }
                FileMessage::Exported(Ok((path, count))) => {
                    self.export_busy = false;
                    self.export_open = false;
                    self.export_password.clear();
                    self.export_confirm.clear();
                    self.export_note.clear();
                    self.export_selected.clear();
                    self.export_candidates.clear();
                    state.notify(
                        ToastKind::Success,
                        format!("Exported {count} profile(s) to {}", display_name(&path)),
                    );
                }
                FileMessage::Exported(Err(error)) => {
                    self.export_busy = false;
                    self.export_notice = Some((false, error));
                }
                FileMessage::Preview(preview) => {
                    self.picker_busy = false;
                    self.export_busy = false;
                    self.import_busy = false;
                    self.import_open = true;
                    self.import_source = preview.source.clone();
                    self.preview = Some(preview);
                    self.locked_bytes = None;
                    self.import_password.clear();
                    self.import_show = false;
                    self.import_error = None;
                }
                FileMessage::NeedsPassword { source, bytes } => {
                    self.picker_busy = false;
                    self.import_busy = false;
                    self.import_open = true;
                    self.import_source = source;
                    self.preview = None;
                    self.locked_bytes = Some(bytes);
                    self.import_password.clear();
                    self.import_error = None;
                }
                FileMessage::ImportFailed(error) => {
                    self.picker_busy = false;
                    self.export_busy = false;
                    self.import_busy = false;
                    self.import_open = true;
                    self.preview = None;
                    self.locked_bytes = None;
                    self.import_error = Some(error);
                }
            }
        }
    }

    fn reset_export(&mut self) {
        self.export_open = false;
        self.export_password.clear();
        self.export_confirm.clear();
        self.export_busy = false;
        self.export_notice = None;
        self.export_note.clear();
        self.export_password.clear();
        self.export_confirm.clear();
        self.export_selected.clear();
        self.export_candidates.clear();
    }

    fn reset_import(&mut self) {
        self.import_open = false;
        self.import_source.clear();
        self.import_password.clear();
        self.import_busy = false;
        self.import_error = None;
        self.preview = None;
        self.locked_bytes = None;
    }

    fn start_export(&mut self, ctx: &egui::Context, profiles: Vec<Profile>) {
        let password = if self.export_password.is_empty() {
            None
        } else {
            Some(self.export_password.clone())
        };
        let note = self.export_note.trim().to_owned();
        let filename = self.export_filename.clone();
        self.export_busy = true;
        self.export_notice = None;
        let tx = self.tx.clone();
        let wake = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name(String::from("netrust-profile-export"))
            .spawn(move || {
                let message = match pick_save_file("Export NetRust profiles", &filename) {
                    Ok(None) => FileMessage::Idle,
                    Ok(Some(path)) => {
                        match profile_file::export_profiles_with_note(
                            &profiles,
                            password.as_deref(),
                            (!note.is_empty()).then_some(note.as_str()),
                        ) {
                            Ok(bytes) => match write_export(&path, &bytes) {
                                Ok(()) => FileMessage::Exported(Ok((path, profiles.len()))),
                                Err(error) => FileMessage::Exported(Err(error)),
                            },
                            Err(error) => FileMessage::Exported(Err(error.to_string())),
                        }
                    }
                    Err(error) => FileMessage::Exported(Err(error)),
                };
                let _ = tx.send(message);
                wake.request_repaint();
            });
        if spawned.is_err() {
            self.export_busy = false;
            self.export_notice = Some((false, String::from("could not start the export worker")));
            ctx.request_repaint();
        }
    }

    fn start_unlock(&mut self, ctx: &egui::Context) {
        let Some(bytes) = self.locked_bytes.clone() else {
            return;
        };
        let source = self.import_source.clone();
        let password = self.import_password.clone();
        self.import_busy = true;
        self.import_error = None;
        let tx = self.tx.clone();
        let wake = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name(String::from("netrust-profile-decrypt"))
            .spawn(move || {
                deliver_decoded(&tx, &wake, source, &bytes, Some(&password));
            });
        if spawned.is_err() {
            self.import_busy = false;
            self.import_error = Some(String::from("could not start the decryption worker"));
            ctx.request_repaint();
        }
    }

    /// Draw the export and import modals.
    pub fn show_modals(&mut self, ctx: &egui::Context, state: &mut AppState) {
        self.show_export(ctx, state);
        self.show_import(ctx, state);
    }

    fn show_export(&mut self, ctx: &egui::Context, state: &mut AppState) {
        if !self.export_open {
            return;
        }
        let mut close = false;
        let mut start = false;
        let response = egui::Modal::new(Id::unique("netrust_profile_export_modal"))
            .frame(
                Frame::new()
                    .fill(CARD)
                    .stroke(Stroke::new(1.0, BORDER))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| {
                ui.set_width(410.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(FOLDER).size(15.0).color(ACCENT_BRIGHT));
                    ui.label(
                        RichText::new("Export NetRust profiles")
                            .size(15.0)
                            .strong()
                            .color(TEXT),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        chip(ui, ".nr  /  v1", ACCENT_BRIGHT);
                    });
                });
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!(
                        "Export scope: {}  ·  default file {}",
                        self.export_scope_title, self.export_filename
                    ))
                    .size(11.5)
                    .strong()
                    .color(TEXT),
                );
                ui.add_space(8.0);
                let candidates = self.export_candidates.clone();
                if candidates.len() > 1 {
                    ui.label(RichText::new("Included profiles (check or uncheck)").size(11.0).color(MUTED));
                    Frame::new()
                        .fill(CARD_ALT)
                        .stroke(Stroke::new(1.0, BORDER))
                        .corner_radius(CornerRadius::same(9))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical().max_height(150.0).show(ui, |ui| {
                                for (id, name) in &candidates {
                                    let mut checked = self.export_selected.contains(id);
                                    if ui.checkbox(&mut checked, name).on_hover_text(name).changed() {
                                        if checked { self.export_selected.insert(*id); }
                                        else { self.export_selected.remove(id); }
                                    }
                                }
                            });
                        });
                    ui.add_space(6.0);
                }
                ui.add_enabled_ui(!self.export_busy, |ui| {
                    ui.label(RichText::new("Note (optional, stored inside the archive)").size(11.0).color(MUTED));
                    if text_input(ui, &mut self.export_note, "Optional note").changed() {
                        if self.export_note.len() > 512 {
                            self.export_note = self.export_note.chars().take(512).collect();
                        }
                    }
                });
                ui.add_space(10.0);
                ui.add_enabled_ui(!self.export_busy, |ui| {
                    ui.label(
                        RichText::new("Password (optional)")
                            .size(11.0)
                            .color(MUTED),
                    );
                    secret_input(
                        ui,
                        &mut self.export_password,
                        "Leave empty for an unlocked .nr file",
                        self.export_show,
                    );
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("Confirm password")
                            .size(11.0)
                            .color(MUTED),
                    );
                    secret_input(
                        ui,
                        &mut self.export_confirm,
                        "Repeat the password",
                        self.export_show,
                    );
                    ui.checkbox(&mut self.export_show, "Show password");
                });
                ui.add_space(10.0);
                ui.label(
                    RichText::new(
                        "A password encrypts the archive with AES-256-GCM and a fresh Argon2id key. The password is never stored.",
                    )
                    .size(10.5)
                    .color(FAINT),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new(if self.export_password.is_empty() {
                        "PLAINTEXT WARNING: no password set. Profiles and credentials are compressed/encoded, not encrypted."
                    } else {
                        "Password lock enabled: Argon2id + AES-256-GCM."
                    })
                    .size(10.5)
                    .color(if self.export_password.is_empty() { RED } else { GREEN }),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "{} of {} checked profile(s) will be written. Other profiles never enter the archive.",
                        self.export_selected.len(),
                        self.export_candidates.len()
                    ))
                    .size(10.5)
                    .color(MUTED),
                );
                if let Some((ok, message)) = &self.export_notice {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(message)
                            .size(11.0)
                            .color(if *ok { GREEN } else { RED }),
                    );
                }
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if secondary_button(ui, icon_text(X, "Cancel"))
                        .clicked()
                        && !self.export_busy
                    {
                        close = true;
                    }
                    if self.export_busy {
                        ui.spinner();
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if primary_button(ui, icon_text("", "Save .nr"))
                            .on_hover_text("Choose where to save the profile archive")
                            .clicked()
                            && !self.export_busy
                        {
                            start = true;
                        }
                    });
                });
            });
        if response.should_close() && !self.export_busy {
            close = true;
        }
        if close {
            self.reset_export();
            return;
        }
        if start {
            if self.export_selected.is_empty() {
                self.export_notice = Some((
                    false,
                    String::from("Select at least one profile to export."),
                ));
                return;
            }
            if self.export_password != self.export_confirm {
                self.export_notice = Some((false, String::from("The passwords do not match.")));
                return;
            }
            if self.export_password.len() > profile_file::MAX_NR_PASSWORD_BYTES {
                self.export_notice = Some((
                    false,
                    format!(
                        "Use a password of at most {} bytes.",
                        profile_file::MAX_NR_PASSWORD_BYTES
                    ),
                ));
                return;
            }
            if self.export_note.len() > profile_file::MAX_NR_NOTE_BYTES {
                self.export_notice = Some((false, String::from("The note is too long.")));
                return;
            }
            // Snapshot only checked candidates from the scoped snapshot.
            let selected_ids = self.export_selected.clone();
            let profiles: Vec<Profile> = state
                .profiles
                .iter()
                .filter(|profile| selected_ids.contains(&profile.id))
                .cloned()
                .collect();
            if profiles.is_empty() {
                self.export_notice = Some((
                    false,
                    String::from("The selected profiles no longer exist."),
                ));
                return;
            }
            self.export_password.clear();
            self.export_confirm.clear();
            self.start_export(ctx, profiles);
        }
    }

    fn show_import(&mut self, ctx: &egui::Context, state: &mut AppState) {
        if !self.import_open {
            return;
        }
        let mut close = false;
        let mut accept = false;
        let mut unlock = false;
        let response = egui::Modal::new(Id::unique("netrust_profile_import_modal"))
            .frame(
                Frame::new()
                    .fill(CARD)
                    .stroke(Stroke::new(1.0, BORDER))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| {
                ui.set_width(440.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(FOLDER).size(15.0).color(ACCENT_BRIGHT));
                    ui.label(
                        RichText::new("Import profiles")
                            .size(15.0)
                            .strong()
                            .color(TEXT),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        chip(
                            ui,
                            if self.locked_bytes.is_some() { "LOCKED" } else { "PREVIEW" },
                            if self.locked_bytes.is_some() { AMBER } else { ACCENT_BRIGHT },
                        );
                    });
                });
                if !self.import_source.is_empty() {
                    ui.label(
                        RichText::new(self.import_source.as_str())
                            .size(11.0)
                            .color(MUTED),
                    );
                }
                ui.add_space(10.0);
                if let Some(preview) = &self.preview {
                    ui.label(
                        RichText::new(format!(
                            "{} profile(s) · {} · exported by NetRust {}",
                            preview.profiles.len(),
                            if preview.encrypted { "authenticated encryption" } else { "unlocked archive" },
                            if preview.app_version.is_empty() { "unknown" } else { &preview.app_version }
                        ))
                        .size(11.0)
                        .color(MUTED),
                    );
                    ui.add_space(8.0);
                    Frame::new()
                        .fill(egui::Color32::from_rgb(11, 16, 24))
                        .stroke(Stroke::new(1.0, BORDER))
                        .corner_radius(CornerRadius::same(9))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.spacing_mut().item_spacing.y = 6.0;
                            for profile in preview.profiles.iter().take(12) {
                                ui.horizontal(|ui| {
                                    protocol_badge(ui, profile.protocol);
                                    ui.label(
                                        RichText::new(profile.display_name())
                                            .size(11.0)
                                            .color(TEXT),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(
                                            RichText::new(profile.endpoint())
                                                .size(10.0)
                                                .color(FAINT),
                                        );
                                    });
                                });
                            }
                            if preview.profiles.len() > 12 {
                                ui.label(
                                    RichText::new(format!(
                                        "+ {} more profile(s)",
                                        preview.profiles.len() - 12
                                    ))
                                    .size(10.5)
                                    .color(MUTED),
                                );
                            }
                        });
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(
                            "Imported records receive fresh local IDs. Existing profiles are kept; their groups and full connection fields are preserved.",
                        )
                        .size(10.5)
                        .color(FAINT),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if secondary_button(ui, icon_text(X, "Cancel")).clicked() {
                            close = true;
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if primary_button(
                                ui,
                                icon_text(CHECK, format!("Import {}", preview.profiles.len())),
                            )
                            .clicked()
                            {
                                accept = true;
                            }
                        });
                    });
                } else if self.locked_bytes.is_some() {
                    ui.label(
                        RichText::new(
                            "This archive is locked. Enter its password to authenticate and decrypt it. The password is never stored.",
                        )
                        .size(11.0)
                        .color(MUTED),
                    );
                    ui.add_space(10.0);
                    ui.add_enabled_ui(!self.import_busy, |ui| {
                        secret_input(
                            ui,
                            &mut self.import_password,
                            "Archive password",
                            self.import_show,
                        );
                        ui.checkbox(&mut self.import_show, "Show password");
                    });
                    if let Some(error) = &self.import_error {
                        ui.add_space(8.0);
                        ui.label(RichText::new(error).size(11.0).color(RED));
                    }
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if secondary_button(ui, icon_text(X, "Cancel"))
                            .clicked()
                            && !self.import_busy
                        {
                            close = true;
                        }
                        if self.import_busy {
                            ui.spinner();
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if primary_button(ui, icon_text("", "Unlock & Preview"))
                                .clicked()
                                && !self.import_busy
                            {
                                unlock = true;
                            }
                        });
                    });
                } else {
                    if let Some(error) = &self.import_error {
                        ui.label(RichText::new(error).size(11.5).color(RED));
                    }
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if secondary_button(ui, icon_text(X, "Close")).clicked() {
                            close = true;
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if secondary_button(ui, icon_text(FOLDER, "Choose another file")).clicked() {
                                close = true;
                            }
                        });
                    });
                }
            });
        if response.should_close() && !self.import_busy {
            close = true;
        }
        if accept {
            if let Some(preview) = self.preview.take() {
                let count = state.add_imported_profiles(preview.profiles);
                if count > 0 {
                    crate::ui::persist_profiles(state);
                    state.notify(ToastKind::Success, format!("Imported {count} profile(s)"));
                }
            }
            self.reset_import();
            return;
        }
        if unlock && !self.import_busy {
            if self.import_password.is_empty() {
                self.import_error = Some(String::from("This archive requires a password."));
                return;
            }
            self.start_unlock(ctx);
        }
        if close {
            self.reset_import();
        }
    }
}

fn display_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .unwrap_or_else(|| String::from("profile file"))
}

fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("could not read the selected file: {error}"))?;
    if !metadata.is_file() {
        return Err(String::from("the selected path is not a regular file"));
    }
    if metadata.len() > max_bytes {
        return Err(format!(
            "the selected file is larger than {} MiB",
            max_bytes / (1024 * 1024)
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|error| format!("could not open the selected file: {error}"))?;
    let mut bytes = Vec::with_capacity(metadata.len().min(256 * 1024) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("could not read the selected file: {error}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "the selected file is larger than {} MiB",
            max_bytes / (1024 * 1024)
        ));
    }
    Ok(bytes)
}

fn write_export(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes)
        .map_err(|error| format!("could not write the profile archive: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn is_png(bytes: &[u8]) -> bool {
    bytes.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10])
}

fn deliver_loaded(tx: &Sender<FileMessage>, wake: &egui::Context, source: String, bytes: &[u8]) {
    if is_png(bytes) {
        let message = match scan_png(bytes) {
            Ok((profiles, encrypted, app_version)) if !profiles.is_empty() => {
                FileMessage::Preview(PreviewData {
                    source,
                    profiles,
                    encrypted,
                    app_version,
                })
            }
            Ok(_) => FileMessage::ImportFailed(String::from(
                "the QR image contained no supported profile",
            )),
            Err(error) => FileMessage::ImportFailed(error),
        };
        let _ = tx.send(message);
        wake.request_repaint();
        return;
    }
    deliver_decoded(tx, wake, source, bytes, None);
}

fn deliver_decoded(
    tx: &Sender<FileMessage>,
    wake: &egui::Context,
    source: String,
    bytes: &[u8],
    password: Option<&str>,
) {
    let message = if profile_file::is_nr_bytes(bytes) {
        match profile_file::import_profiles(bytes, password) {
            Ok(imported) => FileMessage::Preview(PreviewData {
                source,
                profiles: imported.profiles,
                encrypted: imported.encrypted,
                app_version: imported.app_version,
            }),
            Err(NrError::PasswordRequired) => FileMessage::NeedsPassword {
                source,
                bytes: bytes.to_vec(),
            },
            Err(error) => FileMessage::ImportFailed(error.to_string()),
        }
    } else {
        parse_text_profiles(bytes, source)
    };
    let _ = tx.send(message);
    wake.request_repaint();
}

fn parse_text_profiles(bytes: &[u8], source: String) -> FileMessage {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return FileMessage::ImportFailed(String::from(
            "the selected file is not a NetRust archive, PNG QR image, or profile URI",
        ));
    };
    let text = text.trim();
    if text.is_empty() || text.len() > 256 * 1024 {
        return FileMessage::ImportFailed(String::from(
            "the selected file contains no importable profile text",
        ));
    }
    if !text.starts_with('{') {
        let report = crate::parser::parse_profiles(text);
        if !report.profiles.is_empty() {
            return FileMessage::Preview(PreviewData {
                source,
                profiles: report.profiles,
                encrypted: false,
                app_version: String::new(),
            });
        }
    }
    FileMessage::ImportFailed(String::from(
        "not a valid NetRust profile archive or supported profile URI",
    ))
}

/// Decode one QR PNG into profiles. PNG is the only image codec compiled into
/// the desktop build; rqrr handles the bounded grayscale matrix in core.
fn scan_png(bytes: &[u8]) -> Result<(Vec<Profile>, bool, String), String> {
    let image = image::load_from_memory(bytes)
        .map_err(|_| String::from("the selected file is not a readable PNG image"))?;
    let luma = image.to_luma8();
    let (width, height) = luma.dimensions();
    let texts = crate::core::qr::decode_qr_greyscale(width, height, luma.as_raw())
        .map_err(|error| error.to_string())?;
    let mut profiles = Vec::new();
    let mut encrypted = false;
    let mut app_version = String::new();
    for text in texts {
        if profile_file::is_nr_bytes(text.as_bytes()) {
            let imported = profile_file::import_profiles(text.as_bytes(), None)
                .map_err(|error| error.to_string())?;
            encrypted |= imported.encrypted;
            if !imported.app_version.is_empty() {
                app_version = imported.app_version;
            }
            profiles.extend(imported.profiles);
        } else {
            profiles.extend(crate::parser::parse_profiles(&text).profiles);
        }
    }
    Ok((profiles, encrypted, app_version))
}

fn pick_open_file(title: &str, filter: &str) -> Result<Option<PathBuf>, String> {
    #[cfg(windows)]
    {
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
            $d = New-Object System.Windows.Forms.OpenFileDialog; \
            $d.Title = '{title}'; \
            $d.Filter = '{filter}'; \
            $d.Multiselect = $false; \
            if ($d.ShowDialog() -eq 'OK') {{ $d.FileName }}"
        );
        let mut command = std::process::Command::new("powershell.exe");
        command.args(["-NoProfile", "-STA", "-Command", &script]);
        {
            use std::os::windows::process::CommandExt as _;
            command.creation_flags(0x0800_0000);
        }
        let output = command
            .output()
            .map_err(|error| format!("could not start the file picker: {error}"))?;
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Ok((!chosen.is_empty()).then(|| PathBuf::from(chosen)))
    }
    #[cfg(target_os = "linux")]
    {
        let _ = filter;
        let output = std::process::Command::new("zenity")
            .args([
                "--file-selection",
                &format!("--title={title}"),
                "--file-filter=NetRust profile files | *.nr *.png",
            ])
            .output()
            .map_err(|error| format!("could not start the file picker: {error}"))?;
        if !output.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Ok((!chosen.is_empty()).then(|| PathBuf::from(chosen)))
    }
    #[cfg(target_os = "macos")]
    {
        let _ = filter;
        let output = std::process::Command::new("osascript")
            .args([
                "-e",
                "POSIX path of (choose file with prompt \"Open a NetRust profile or QR image\")",
            ])
            .output()
            .map_err(|error| format!("could not start the file picker: {error}"))?;
        if !output.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Ok((!chosen.is_empty()).then(|| PathBuf::from(chosen)))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (title, filter);
        Err(String::from(
            "no native file picker is available on this platform",
        ))
    }
}

fn pick_save_file(title: &str, filename: &str) -> Result<Option<PathBuf>, String> {
    let filename = profile_file::export_file_name(filename.trim_end_matches(".nr"));
    let title = title.replace(['\'', '\n', '\r'], " ");
    #[cfg(windows)]
    let filename_ps = filename.replace(['\'', '\n', '\r'], " ");
    #[cfg(windows)]
    {
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
            $d = New-Object System.Windows.Forms.SaveFileDialog; \
            $d.Title = '{title}'; \
            $d.Filter = 'NetRust profile archive (*.nr)|*.nr'; \
            $d.DefaultExt = 'nr'; \
            $d.AddExtension = $true; \
            $d.FileName = '{filename_ps}'; \
            if ($d.ShowDialog() -eq 'OK') {{ $d.FileName }}"
        );
        let mut command = std::process::Command::new("powershell.exe");
        command.args(["-NoProfile", "-STA", "-Command", &script]);
        {
            use std::os::windows::process::CommandExt as _;
            command.creation_flags(0x0800_0000);
        }
        let output = command
            .output()
            .map_err(|error| format!("could not start the save dialog: {error}"))?;
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Ok((!chosen.is_empty()).then(|| ensure_nr_extension(PathBuf::from(chosen))))
    }
    #[cfg(target_os = "linux")]
    {
        let output = std::process::Command::new("zenity")
            .args([
                "--file-selection",
                "--save",
                "--confirm-overwrite",
                &format!("--title={title}"),
                &format!("--filename={filename}"),
                "--file-filter=NetRust profile archive (*.nr) | *.nr",
            ])
            .output()
            .map_err(|error| format!("could not start the save dialog: {error}"))?;
        if !output.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Ok((!chosen.is_empty()).then(|| ensure_nr_extension(PathBuf::from(chosen))))
    }
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("osascript")
            .args([
                "-e",
                "POSIX path of (choose file name with prompt \"Export NetRust profiles\" default name \"netrust-profiles.nr\")",
            ])
            .output()
            .map_err(|error| format!("could not start the save dialog: {error}"))?;
        if !output.status.success() {
            return Ok(None);
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Ok((!chosen.is_empty()).then(|| ensure_nr_extension(PathBuf::from(chosen))))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = title;
        Err(String::from(
            "no native save dialog is available on this platform",
        ))
    }
}

fn ensure_nr_extension(mut path: PathBuf) -> PathBuf {
    if path.extension().is_none() {
        path.set_extension("nr");
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_extension_and_png_magic_are_checked() {
        assert_eq!(
            ensure_nr_extension(PathBuf::from("profiles")),
            PathBuf::from("profiles.nr")
        );
        assert_eq!(
            ensure_nr_extension(PathBuf::from("backup.keep")),
            PathBuf::from("backup.keep")
        );
        assert!(is_png(&[137, 80, 78, 71, 13, 10, 26, 10, 0]));
        assert!(!is_png(b"{\"format\":\"netrust-profile-file\"}"));
    }

    #[test]
    fn scanned_uri_text_becomes_a_preview_without_writing_profiles() {
        let text = b"vless://00000000-0000-4000-8000-000000000009@edge.example:443?security=tls&type=ws#Demo";
        let message = parse_text_profiles(text, String::from("qr.png"));
        match message {
            FileMessage::Preview(preview) => {
                assert_eq!(preview.profiles.len(), 1);
                assert_eq!(preview.profiles[0].protocol, crate::models::Protocol::Vless);
                assert!(!preview.encrypted);
            }
            _ => panic!("a supported URI must produce a preview"),
        }
        assert!(matches!(
            parse_text_profiles(b"not a profile", String::from("bad.txt")),
            FileMessage::ImportFailed(_)
        ));
    }

    #[test]
    fn scanned_concatenated_uris_become_one_preview() {
        let text = b"vless://00000000-0000-4000-8000-000000000009@node1.example.com:443?security=tls#Node1vless://00000000-0000-4000-8000-000000000010@node2.example.com:443?security=tls#Node2";
        match parse_text_profiles(text, String::from("qr.png")) {
            FileMessage::Preview(preview) => {
                assert_eq!(preview.profiles.len(), 2);
                assert_eq!(preview.profiles[0].name, "Node1");
                assert_eq!(preview.profiles[1].name, "Node2");
            }
            _ => panic!("concatenated URIs must produce a preview"),
        }
    }

    #[test]
    fn ui_starts_idle_without_background_work() {
        let ui = ProfileFilesUi::default();
        assert!(!ui.is_busy());
        assert!(!ui.export_open);
        assert!(!ui.import_open);
    }
}
