//! Generate locally, then return to the public key review or the identity draft.
use super::*;
use sshore_core::keys::{self, Algorithm};
use zeroize::Zeroizing;

pub(super) struct Generate {
    upload: Option<upload::Upload>,
    algorithm: Algorithm,
    path: String,
    custom_path: bool,
    protect: bool,
    passphrase: Zeroizing<String>,
    confirm: Zeroizing<String>,
    error: Option<String>,
    pending: Option<(u64, std::thread::JoinHandle<()>)>,
}

impl Generate {
    pub(super) fn new(upload: Option<upload::Upload>) -> Self {
        let algorithm = Algorithm::default();
        Self {
            upload, algorithm, path: algorithm.suggested_path(), custom_path: false,
            protect: false, passphrase: Zeroizing::default(), confirm: Zeroizing::default(),
            error: None, pending: None,
        }
    }

    pub(super) fn finished(mut self: Box<Self>, job: u64, result: Result<PublicKey, String>, app: &mut Sshore) -> Option<Dialog> {
        if self.pending.as_ref().map(|p| p.0) != Some(job) {
            return Some(Dialog::Generate(self));
        }
        self.pending = None;
        let key = match result {
            Ok(key) => key,
            Err(error) => {
                self.error = Some(error);
                return Some(Dialog::Generate(self));
            }
        };
        let path = keys::expand(&self.path);
        app.saved = Some((format!("Created {}", display_path(&path)), Instant::now()));
        if let Some(mut upload) = self.upload.take() {
            upload.select(path.with_added_extension("pub"), Ok(key));
            Some(Dialog::Upload(upload))
        } else {
            if let Some(Page::Host(host)) = &mut app.page {
                host.add_identity(&path, &app.hosts);
            }
            None
        }
    }

    pub(super) fn finish_write(&mut self) {
        if let Some((_, thread)) = self.pending.take() {
            let _ = thread.join();
        }
    }

    pub(super) fn show(mut self: Box<Self>, app: &mut Sshore, ctx: &egui::Context) -> Option<Dialog> {
        let busy = self.pending.is_some();
        let modal = theme::dialog(ctx, Id::unique("generate-key"), 470.0, |ui| {
            ui.spacing_mut().item_spacing.y = if ctx.content_rect().height() < 450.0 { 3.0 } else { 6.0 };
            ui.spacing_mut().scroll.fade.strength = 0.0;
            if theme::dialog_title(ui, "Generate SSH key") && !busy {
                return Some(false);
            }
            let valid = ui.add_enabled_ui(!busy, |ui| {
                let options = [
                    (Algorithm::Ed25519, "Ed25519"),
                    (Algorithm::EcdsaP256, "ECDSA P-256"),
                    (Algorithm::MlDsa44Ed25519, "ML-DSA-44 + Ed25519"),
                ];
                theme::field(ui, "Algorithm", "", |ui| {
                    if theme::segmented(ui, &mut self.algorithm, &options) {
                        if !self.custom_path {
                            self.path = self.algorithm.suggested_path();
                        }
                        self.error = None;
                    }
                    if self.algorithm == Algorithm::MlDsa44Ed25519 {
                        theme::note(ui, "Both your SSH client and the server must support ssh-mldsa44-ed25519.", theme::DARK.muted);
                    }
                });
                theme::field(ui, "Private key path", "The public key is saved alongside it with .pub appended. Existing files are kept.", |ui| {
                    if theme::text_input(ui, &mut self.path, self.algorithm.default_path(), Some(Icon::Key), ui.available_width()).changed() {
                        self.custom_path = !self.path.is_empty();
                        self.error = None;
                    }
                });
                ui.checkbox(&mut self.protect, "Protect the private key with a passphrase");
                let mut valid = !self.path.trim().is_empty();
                if self.protect {
                    ui.columns(2, |cols| {
                        secret(&mut cols[0], &mut self.passphrase, "Passphrase");
                        secret(&mut cols[1], &mut self.confirm, "Confirm passphrase");
                    });
                    if !self.confirm.is_empty() && self.passphrase != self.confirm {
                        theme::note(ui, "Passphrases do not match.", theme::DARK.warning);
                    }
                    valid &= !self.passphrase.is_empty() && self.passphrase == self.confirm;
                } else {
                    theme::note(ui, "Anyone who can read the private key will be able to use it.", theme::DARK.warning);
                }
                valid
            }).inner;
            if let Some(error) = &self.error {
                ui.add(egui::Label::new(RichText::new(error).size(12.0).color(theme::DARK.warning)).truncate()).on_hover_text(error);
            } else if busy {
                ui.spinner();
            } else {
                let hint = if self.upload.is_some() {
                    "You’ll review the public key before uploading."
                } else {
                    "The private key path will be added to this host’s draft."
                };
                theme::note(ui, hint, theme::DARK.muted);
            }
            theme::footer(ui, |ui| {
                if theme::button_enabled(ui, valid && !busy, Kind::Primary, Some(Icon::Plus), "Generate").clicked() {
                    return Some(true);
                }
                theme::button_enabled(ui, !busy, Kind::Secondary, None, "Cancel").clicked().then_some(false)
            })
        });
        if !busy && (modal.should_close() || modal.inner == Some(false)) {
            return self.upload.take().map(Dialog::Upload);
        }
        if modal.inner == Some(true) {
            self.error = None;
            let path = match std::path::absolute(keys::expand(&self.path)) {
                Ok(path) => path,
                Err(err) => {
                    self.error = Some(err.to_string());
                    return Some(Dialog::Generate(self));
                }
            };
            self.path = display_path(&path);
            let passphrase = self.protect.then(|| std::mem::take(&mut self.passphrase));
            self.confirm = Zeroizing::default();
            let id = app.next_job();
            let algorithm = self.algorithm;
            let thread = app.worker.spawn(move || Done::Generated(id, keys::generate(algorithm, &path, passphrase.as_ref().map(|s| s.as_str()))));
            self.pending = Some((id, thread));
        }
        Some(Dialog::Generate(self))
    }
}

impl Drop for Generate {
    fn drop(&mut self) {
        self.finish_write();
    }
}

fn secret(ui: &mut Ui, value: &mut String, hint: &str) {
    let edit = TextEdit::singleline(value).password(true).hint_text(hint);
    let response = theme::text_edit(ui, edit, None, ui.available_width());
    if let Some(mut state) = TextEdit::load_state(ui.ctx(), response.id) {
        state.clear_undoer();
    }
}
