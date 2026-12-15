//! Pick a public key independently of the identity ssh uses for login.
use super::*;
use crate::key_picker::{self, Choice, Picker};
use sshore_core::keys;
use theme::DARK;

pub(super) struct Upload {
    alias: String,
    destination: String,
    picker: Picker,
    name: String,
    selected: Option<Result<PublicKey, String>>,
    pending: Option<u64>,
    check_at: Option<Instant>,
    copied: bool,
}

impl Upload {
    pub(super) fn new(alias: String, host: &HostPage) -> Self {
        let destination = host.effective().map_or_else(|| alias.clone(), |e| format!("{alias}  ·  {}@{}:{}", e.user(), e.host_name(), e.port()));
        Self { alias, destination, picker: Picker::default(), name: String::new(), selected: None, pending: None, check_at: None, copied: false }
    }

    pub(super) fn picked(&mut self, job: u64, selection: Option<(PathBuf, Result<PublicKey, String>)>) {
        if self.pending == Some(job) {
            self.pending = None;
            if let Some((path, result)) = selection {
                self.select(path, result);
            }
        }
    }

    pub(super) fn select(&mut self, path: PathBuf, result: Result<PublicKey, String>) {
        if keys::expand(&self.name) != path {
            self.picker = Picker::default();
            self.name = display_path(&path);
        }
        self.check_at = None;
        self.pending = None;
        self.copied = false;
        self.selected = Some(result);
    }

    fn choose(&mut self, app: &mut Sshore, selected: Option<PathBuf>) {
        let job = app.next_job();
        self.check_at = None;
        self.pending = Some(job);
        let pick = selected.is_none().then(|| key_picker::file_dialog(true).pick_file());
        app.worker.spawn(move || {
            let path = selected.or_else(|| pollster::block_on(pick?).map(|file| file.path().to_owned()));
            Done::PublicKey(job, path.map(|path| {
                let key = PublicKey::read(&path);
                (path, key)
            }))
        });
    }

    fn path_field(&mut self, app: &mut Sshore, ui: &mut Ui) {
        let effective = match &app.page {
            Some(Page::Host(host)) => host.effective(),
            _ => None,
        };
        let (field, choice) = self.picker.show(ui, &mut self.name, "Choose a public key or type its path", effective, true);
        if field.changed() {
            // Invalidate both the old fingerprint and any outstanding read immediately.
            self.selected = None;
            self.pending = None;
            self.copied = false;
            self.check_at = (!self.name.is_empty()).then(|| Instant::now() + Duration::from_millis(350));
        }
        if let Some(Choice::File(path)) = choice {
            self.choose(app, Some(path));
        } else if let Some(Choice::Browse) = choice {
            self.choose(app, None);
        } else if !self.name.is_empty() && submitted(&field) {
            self.choose(app, Some(keys::expand(&self.name)));
        } else if let Some(at) = self.check_at && !egui::Popup::is_any_open(ui.ctx()) {
            let now = Instant::now();
            if now >= at {
                self.choose(app, Some(keys::expand(&self.name)));
            } else {
                ui.ctx().request_repaint_after(at - now);
            }
        }
    }

    pub(super) fn show(mut self, app: &mut Sshore, ctx: &egui::Context) -> Option<Dialog> {
        enum Action { Generate, Upload, Cancel }
        let modal = egui::Modal::new(Id::unique("upload-key")).frame(theme::dialog_frame(ctx)).show(ctx, |ui| {
            ui.set_width(520.0);
            ui.spacing_mut().item_spacing.y = 6.0;
            ui.spacing_mut().scroll.fade.strength = 0.0;
            if theme::dialog_title(ui, "Upload public key") {
                return Some(Action::Cancel);
            }
            ui.add(egui::Label::new(RichText::new(&self.destination).font(theme::medium(15.0))).truncate()).on_hover_text(&self.destination);
            theme::note(ui, "Opens a terminal and signs in as usual. On Unix hosts, adds the key to ~/.ssh/authorized_keys only if it’s missing.", DARK.muted);
            ui.add_space(6.0);
            self.path_field(app, ui);
            ui.add_space(2.0);
            let ready = ui.vertical(|ui| {
                ui.set_min_height(44.0);
                if self.pending.is_some() {
                    ui.spinner();
                    return false;
                }
                match &self.selected {
                    Some(Ok(key)) => {
                        ui.label(RichText::new(&key.algorithm).color(DARK.muted));
                        ui.monospace(&key.fingerprint);
                        true
                    }
                    Some(Err(error)) => {
                        theme::note(ui, error, DARK.warning);
                        false
                    }
                    None => {
                        theme::note(ui, "Choose one public key (.pub) to review its fingerprint.", DARK.muted);
                        false
                    }
                }
            }).inner;
            theme::footer(ui, |ui| {
                if theme::button_enabled(ui, ready, Kind::Primary, Some(Icon::Key), "Upload").clicked() {
                    return Some(Action::Upload);
                }
                if theme::button(ui, Kind::Secondary, None, "Cancel").clicked() {
                    return Some(Action::Cancel);
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    if theme::button(ui, Kind::Secondary, Some(Icon::Plus), "Generate key…").clicked() {
                        return Some(Action::Generate);
                    }
                    let label = if self.copied { "Public key copied" } else { "Copy public key" };
                    if theme::button_enabled(ui, ready, Kind::Secondary, None, label)
                        .on_hover_text("Copy the public key for a server that manages keys elsewhere")
                        .clicked()
                        && let Some(Ok(key)) = &self.selected
                    {
                        ctx.copy_text(key.openssh().to_owned());
                        self.copied = true;
                    }
                    None
                }).inner
            })
        });
        match modal.inner {
            Some(Action::Generate) => {
                self.pending = None;
                Some(Dialog::Generate(Box::new(generate::Generate::new(Some(self)))))
            }
            Some(Action::Upload) => {
                if let Some(Ok(key)) = self.selected {
                    app.connect(&self.alias, Some(key));
                }
                None
            }
            None if !modal.should_close() => Some(Dialog::Upload(self)),
            _ => None,
        }
    }
}
