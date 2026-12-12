//! Coordinate unlocks with the terminal without putting desktop wallet calls
//! (which may prompt the user) on the first frame or the UI thread.
use std::thread::JoinHandle;

use super::*;

#[derive(Default)]
pub(super) struct Keyring {
    // Separate from lock_job: writing a host changes lock_job but must not
    // cancel an outstanding change to how the current unlock is kept.
    pub(super) generation: u64,
    checking: bool,
    writing: Option<JoinHandle<()>>,
    pub(super) suspended: bool,
    pub(super) warning: Option<String>,
}

pub(crate) enum ResultOf {
    Checked(u64, Result<Option<(StoreKey, Lease)>, String>),
    Updated(u64, Result<Lease, String>),
}

impl Keyring {
    pub(super) fn finish(&mut self) {
        if let Some(thread) = self.writing.take() {
            let _ = thread.join();
        }
    }

    pub(super) fn busy(&self) -> bool {
        self.writing.is_some()
    }
}

impl Sshore {
    pub(crate) fn keyring_warning(&self) -> Option<&str> {
        self.keyring.warning.as_deref()
    }

    pub(super) fn check_keyring(&mut self) {
        let mode = self.settings.keepass_unlock;
        if mode == Retention::MemoryOnly || self.keyring.checking || self.keyring.busy() || self.keyring.suspended || matches!(self.lock, Lock::Unlocking) {
            return;
        }
        if matches!(mode, Retention::Timed { .. }) && matches!(self.lock, Lock::Unlocked(_)) {
            return; // the live lease is checked directly on each frame
        }
        let Some(config) = &self.settings.store else { return };
        let path = config.database.clone();
        let generation = self.keyring.generation;
        self.keyring.checking = true;
        self.worker.spawn(move || Done::Keyring(ResultOf::Checked(generation, mode.load(&path))));
    }

    pub(super) fn keyring_result(&mut self, result: ResultOf) {
        match result {
            ResultOf::Checked(job, result) if self.keyring.generation == job => {
                self.keyring.checking = false;
                match result {
                    Ok(Some((key, lease))) if matches!(self.lock, Lock::Locked) => self.open_store(key, lease),
                    Ok(None) if matches!(self.lock, Lock::Unlocked(_)) => self.drop_unlock(),
                    Ok(_) => {}
                    Err(err) => {
                        // Do not repeatedly prompt for an inaccessible desktop wallet.
                        self.keyring.suspended = true;
                        self.keyring.warning = Some(format!("Could not retrieve the KeePass key. {err}"));
                    }
                }
            }
            ResultOf::Updated(job, result) => {
                if job == self.keyring.generation {
                    self.keyring.writing = None;
                    self.keyring.suspended = result.is_err();
                    if let Lock::Unlocked(unlocked) = &mut self.lock {
                        unlocked.lease = result.as_ref().copied().unwrap_or(Lease::MemoryOnly);
                    }
                    self.keyring.warning = result.err();
                } else if let Err(err) = result {
                    self.error(err);
                }
            }
            ResultOf::Checked(..) => {}
        }
    }

    // Serialize writes, including a Lock clicked while the OS is still
    // accepting a persistent key. Removal must always run after storage.
    fn change_keyring(&mut self, forget: Option<(Retention, PathBuf)>, keep: Option<(Retention, PathBuf, StoreKey)>) {
        self.keyring.generation += 1;
        self.keyring.checking = false;
        self.keyring.suspended = false;
        let forget = forget.filter(|(mode, _)| *mode != Retention::MemoryOnly);
        let keep = keep.filter(|(mode, _, _)| *mode != Retention::MemoryOnly);
        let previous = self.keyring.writing.take();
        if forget.is_none() && keep.is_none() && previous.is_none() {
            self.keyring.warning = None;
            return;
        }
        let generation = self.keyring.generation;
        self.keyring.writing = Some(self.worker.spawn(move || {
            if let Some(previous) = previous {
                let _ = previous.join();
            }
            let update = || {
                if let Some((old, path)) = forget {
                    old.remove(&path).map_err(|err| format!("The previous KeePass key may still be saved. {err}"))?;
                }
                if let Some((mode, path, key)) = keep {
                    return mode.store(&path, &key).map_err(|err| format!("KeePass is unlocked in memory only. {err}"));
                }
                Ok(Lease::MemoryOnly)
            };
            Done::Keyring(ResultOf::Updated(generation, update()))
        }));
    }

    pub(super) fn drop_unlock(&mut self) {
        self.lock_job = self.next_job();
        self.handovers.clear();
        self.lock = Lock::Locked;
        // A refresh failure can lock the database while a wallet write is
        // pending. Its completion must still retire the thread. It cannot
        // reinstall a dropped unlock. Invalidate outstanding reads only.
        if self.keyring.checking {
            self.keyring.generation += 1;
            self.keyring.checking = false;
        }
    }

    pub(crate) fn lock(&mut self) {
        self.drop_unlock();
        let forget = self.settings.store.as_ref().map(|config| (self.settings.keepass_unlock, config.database.clone()));
        self.change_keyring(forget, None);
    }

    pub(crate) fn unlink(&mut self) -> Result<(), String> {
        let mut settings = self.settings.clone();
        settings.store = None;
        settings.save().map_err(|err| format!("Could not save settings. {err}"))?;
        self.lock();
        self.settings = settings;
        self.index = None;
        Index::remove();
        Ok(())
    }

    /// Save the preference and link together. Changing the group alone does
    /// not extend a timed unlock. A new interactive unlock always starts it.
    pub(crate) fn configure(&mut self, settings: Settings, opened: Option<Decrypted>) -> Result<(), String> {
        let old_mode = self.settings.keepass_unlock;
        let mode = settings.keepass_unlock;
        let old = self.settings.store.as_ref().map(|c| c.database.clone());
        let new = settings.store.as_ref().map(|c| c.database.clone());
        if self.settings != settings {
            settings.save().map_err(|err| format!("Could not save settings. {err}"))?;
            if self.settings.store != settings.store
                && let Lock::Unlocked(unlocked) = &mut self.lock
            {
                unlocked.inbox = None;
                self.handovers.clear();
            }
            self.settings = settings;
        }
        if let Some(decrypted) = opened {
            let config = self.settings.store.as_ref().expect("linked on unlock");
            Index::write(config, &decrypted.contents);
            self.index = Index::load(config);
            self.lock_job = self.next_job();
            self.install_store(decrypted, Lease::MemoryOnly);
        } else if old == new && old_mode == mode {
            return Ok(());
        } else if matches!(self.lock, Lock::Unlocking) {
            self.drop_unlock();
        }
        let forget = old.filter(|path| Some(path) != new.as_ref() || mode != old_mode).map(|path| (old_mode, path));
        let keep = if let (Lock::Unlocked(unlocked), Some(path)) = (&mut self.lock, new) {
            unlocked.lease = Lease::MemoryOnly;
            (mode != Retention::MemoryOnly).then(|| (mode, path, unlocked.decrypted.key().clone()))
        } else {
            None
        };
        self.change_keyring(forget, keep);
        Ok(())
    }
}
