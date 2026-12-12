//! The details pane: the selected host or config file, always editable. Edits are evaluated in
//! memory as they are typed, so what they change shows before anything is written; Save writes
//! them, Discard reads the files again.

use std::path::{Path, PathBuf};

use egui::Ui;
use sshore_core::config::ConfigFile;
use sshore_core::edit::{self, Loaded, Problem};
use sshore_core::effective::{self, Destination, Effective, Files, Source};
use sshore_core::hosts::Hosts;

use crate::app::{Selection, Sshore, display_path};
use crate::file_page::FilePage;
use crate::host_page::HostPage;
use crate::theme;

pub(crate) enum Page {
    Host(Box<HostPage>),
    File(Box<FilePage>),
}

/// What a save did: what to select afterwards, if anything.
pub(crate) struct Saved {
    pub select: Option<Selection>,
}

impl Page {
    pub(crate) fn open(hosts: &Hosts, selection: &Selection) -> Result<Self, String> {
        Ok(match selection {
            Selection::Host(alias) => Self::Host(Box::new(HostPage::open(hosts, alias)?)),
            Selection::File(path) => Self::File(Box::new(FilePage::open(hosts, path)?)),
        })
    }

    pub(crate) fn title(&self) -> String {
        match self {
            Self::Host(page) => page.title(),
            Self::File(page) => display_path(page.path()),
        }
    }

    /// Whether anything was changed.
    pub(crate) fn changed(&self) -> bool {
        match self {
            Self::Host(page) => page.changed(),
            Self::File(page) => page.changed(),
        }
    }

    /// Whether Save would write: changed, and nothing ssh would refuse.
    pub(crate) fn can_save(&self) -> bool {
        self.changed()
            && match self {
                Self::Host(page) => page.can_save(),
                Self::File(page) => page.can_save(),
            }
    }

    /// The errors evaluating the config ran into, to report once when the page opens.
    pub(crate) fn errors(&self) -> Vec<String> {
        match self {
            Self::Host(page) => page.errors(),
            Self::File(_) => Vec::new(),
        }
    }
}

/// The config files, read again; refused when they differ from what `hosts` holds, because what
/// is shown must be what is edited: line numbers point into these files.
pub(crate) fn load(hosts: &Hosts) -> Result<Vec<Loaded>, String> {
    let loaded: Vec<Loaded> = hosts.files().iter().map(|file| Loaded::read(file.path())).collect::<Result<_, _>>()?;
    if loaded.iter().zip(hosts.files()).any(|(loaded, file)| loaded.config != *file.config()) {
        return Err("The config changed on disk since it was loaded; reload first.".into());
    }
    Ok(loaded)
}

/// The files as `overlay` texts, with `writes` in place of their current content.
pub(crate) fn overlay(loaded: &[Loaded], writes: &[(usize, ConfigFile)]) -> Files {
    let overlay = loaded
        .iter()
        .enumerate()
        .map(|(index, loaded)| {
            let config = writes.iter().find(|(written, _)| *written == index).map_or(&loaded.config, |(_, config)| config);
            (loaded.path.clone(), config.to_text())
        })
        .collect();
    Files { overlay, ..Files::standard() }
}

/// An `Include` loop in `files`, which ssh refuses (it reads every include, even of blocks that
/// do not apply, so any destination finds it).
pub(crate) fn include_loop(files: &Files) -> Option<String> {
    looping(&effective::evaluate(Destination::host("sshore.invalid"), files))
}

/// The include loop `effective` ran into, said for the page.
pub(crate) fn looping(effective: &Effective) -> Option<String> {
    let err = effective.errors().iter().find(|err| err.ends_with(": includes nested too deeply"))?;
    let path = err.trim_end_matches(": includes nested too deeply");
    Some(format!("The config would include itself, at {}; ssh refuses to read it then.", display_path(Path::new(path))))
}

/// What ssh would newly refuse in `after`, as `line 3: ...`.
pub(crate) fn breaks(before: &ConfigFile, after: &ConfigFile) -> Option<String> {
    edit::new_problems(before, after).into_iter().find(|problem| problem.fatal).map(|problem| format!("line {}: {}", problem.line + 1, problem.message))
}

/// `problem` at its line in `path`, for a list of problems outside what is being edited.
pub(crate) fn located(path: &Path, problem: Problem) -> Problem {
    let at = crate::app::source_label(&Source::Line { file: path.to_path_buf(), line: problem.line + 1 });
    Problem { message: format!("{at}: {}", problem.message), ..problem }
}

pub(crate) fn problem_alerts(problems: &[Problem]) -> Vec<theme::Alert> {
    problems.iter().map(|p| theme::Alert { message: p.message.clone(), fatal: p.fatal }).collect()
}

/// Problems in red (ssh refuses the config) or amber (a likely mistake).
pub(crate) fn problem_notes(ui: &mut Ui, problems: &[Problem]) {
    let palette = &theme::DARK;
    for problem in problems {
        theme::note(ui, &problem.message, if problem.fatal { palette.danger } else { palette.warning });
    }
}

/// What to do once unsaved changes are saved or discarded.
#[derive(Debug, Clone)]
pub(crate) enum Then {
    Select(Selection),
    NewHost(PathBuf),
}

impl Sshore {
    /// Draws the page; drops it once it deleted what it shows.
    pub(crate) fn show_page(&mut self, ui: &mut Ui) {
        let Some(mut page) = self.page.take() else { return };
        let saved = match &mut page {
            Page::Host(host) => host.show(self, ui),
            Page::File(file) => file.show(self, ui),
        };
        self.page = Some(page);
        if let Some(saved) = saved {
            self.finish_saving(saved);
        }
    }

    /// Saves what the page holds; false when it could not.
    pub(crate) fn save_page(&mut self) -> bool {
        let Some(mut page) = self.page.take() else { return true };
        let saved = match &mut page {
            Page::Host(host) => host.save(self),
            Page::File(file) => file.save(),
        };
        self.page = Some(page);
        match saved {
            Ok(saved) => {
                self.finish_saving(saved);
                true
            }
            Err(err) => {
                self.error(err);
                false
            }
        }
    }

    fn finish_saving(&mut self, saved: Saved) {
        let previous = self.page.take();
        self.selected = None;
        self.reload_quietly();
        if let Some(selection) = saved.select {
            self.select(selection);
            if let (Some(Page::File(before)), Some(Page::File(after))) = (previous, &mut self.page) {
                after.restore_expanded(&before);
            }
        }
    }
}
