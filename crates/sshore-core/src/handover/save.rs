//! One return address per eligible (alias, user). Only the password travels back.
//! The app supplies the target from its own single-use permit. Claiming a request
//! and withdrawing it compete for the same directory entry. Never retry a claim
//! whose outcome is unknown, even when the app dies before the receipt arrives.

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead as _, Payload};
use chacha20poly1305::{KeyInit as _, XChaCha20Poly1305, XNonce};
use notify::Watcher as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::paths;
use crate::store::{Decrypted, Destination, Expected, StoreConfig};

const LIFETIME: Duration = Duration::from_secs(600);
const CLAIM_WAIT: Duration = Duration::from_secs(2);
const REPLY_WAIT: Duration = Duration::from_secs(30);
const MAX_MESSAGE: u64 = 128 * 1024;
const REQUEST: &[u8] = b"sshore/save/v1";
const LIVE: &str = "open";

/// Created lazily for an unlocked, writable store. The watcher only wakes the UI.
/// No watcher thread has a database key or permission to write.
pub struct Inbox {
    watcher: notify::RecommendedWatcher,
    dir: PathBuf,
    permits: Vec<Permit>,
}

impl Inbox {
    pub fn new(wake: impl Fn() + Send + 'static) -> Result<Self, String> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("sshore-save-").rand_bytes(24);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let dir = builder.tempdir_in(paths::runtime_dir()).map_err(|e| e.to_string())?;
        fs::File::create_new(dir.path().join(LIVE)).map_err(|e| e.to_string())?;
        let mut watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
            if event.is_ok_and(|event| !event.kind.is_access() && event.paths.iter().any(|p| p.extension().is_some_and(|ext| ext == "request"))) {
                wake();
            }
        })
        .map_err(|e| e.to_string())?;
        watcher.watch(dir.path(), notify::RecursiveMode::NonRecursive).map_err(|e| e.to_string())?;
        Ok(Self { watcher, dir: dir.keep(), permits: Vec::new() })
    }

    pub fn address(&self) -> PathBuf {
        self.dir.clone()
    }

    pub fn register(&mut self, permits: Vec<Permit>) {
        self.permits.extend(permits.into_iter().filter(|p| p.ticket.dir == self.dir));
    }

    pub fn expire(&mut self) -> bool {
        self.permits.retain(|p| p.issued.elapsed() < LIFETIME);
        self.permits.is_empty()
    }

    /// Called only when the UI can start the write immediately. Other requests
    /// stay unclaimed and can still be withdrawn if the window closes.
    pub fn take(&mut self, config: &StoreConfig) -> Option<Save> {
        self.permits.retain(|p| p.issued.elapsed() < LIFETIME && p.ticket.config == *config);
        while let Some(index) = self.permits.iter().position(|p| p.ticket.path("request").exists()) {
            let Permit { ticket, previous, .. } = self.permits.swap_remove(index);
            let claimed = ticket.path("claimed");
            // Authenticate only the bytes we actually claimed. If askpass withdrew
            // them first, this rename fails and the UI has no authority to write.
            if fs::rename(ticket.path("request"), &claimed).is_err() {
                continue;
            }
            let Some(packet) = read(&claimed) else { continue };
            let Some(bytes) = ticket.open(&packet, REQUEST) else { continue };
            let Ok(password) = std::str::from_utf8(&bytes) else { continue };
            if !password.is_empty() {
                return Some(Save { ticket, password: Zeroizing::new(password.to_owned()), nonce: packet[..24].try_into().ok()?, previous });
            }
        }
        None
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        let _ = self.watcher.unwatch(&self.dir);
        // Never delete a pending request or unread receipt. Its terminal owns
        // cleanup and must still be able to withdraw after this window closes.
        let _ = fs::remove_file(self.dir.join(LIVE));
        let _ = fs::remove_dir(&self.dir);
    }
}

/// The encrypted outgoing handover is the only way this reaches askpass.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Ticket {
    dir: PathBuf,
    id: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    config: StoreConfig,
    pub(crate) destination: Destination,
    alias: String,
    user: String,
    names: Vec<String>,
}

pub struct Permit {
    ticket: Ticket,
    issued: Instant,
    previous: Option<Zeroizing<String>>,
}

impl Ticket {
    pub(crate) fn issue(
        dir: &Path,
        config: &StoreConfig,
        destination: &Destination,
        alias: &str,
        user: &str,
        names: &[String],
        previous: Option<Zeroizing<String>>,
    ) -> Result<(Self, Permit), String> {
        let mut id = [0; 16];
        let mut key = Zeroizing::new([0; 32]);
        getrandom::fill(&mut id).and_then(|()| getrandom::fill(key.as_mut())).map_err(|e| e.to_string())?;
        let ticket = Self {
            dir: dir.into(),
            id,
            key,
            config: config.clone(),
            destination: destination.clone(),
            alias: alias.into(),
            user: user.into(),
            names: names.into(),
        };
        let permit = Permit { ticket: ticket.clone(), issued: Instant::now(), previous };
        Ok((ticket, permit))
    }

    pub(crate) fn matches(&self, config: &StoreConfig, alias: &str, user: &str, host: &str) -> bool {
        self.config == *config && self.alias == alias && self.user == user && self.names.iter().any(|name| name.eq_ignore_ascii_case(host))
    }

    fn path(&self, suffix: &str) -> PathBuf {
        self.dir.join(format!("{}.{suffix}", super::hex(&self.id)))
    }

    fn seal(&self, text: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = [0; 24];
        getrandom::fill(&mut nonce).ok()?;
        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let sealed = cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: text, aad }).ok()?;
        Some([nonce.as_slice(), &sealed].concat())
    }

    fn open(&self, packet: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (nonce, msg) = packet.split_at_checked(24)?;
        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        cipher.decrypt(XNonce::from_slice(nonce), Payload { msg, aad }).ok().map(Zeroizing::new)
    }

    /// None means that this terminal still owns the save. After publication only
    /// a successful withdrawal can return ownership. A receipt authenticates the
    /// original random request nonce, so a previous reply cannot confirm a retry.
    pub(crate) fn send(&self, password: &str) -> Option<Result<String, String>> {
        self.send_with_deadlines(password, CLAIM_WAIT, REPLY_WAIT)
    }

    fn send_with_deadlines(&self, password: &str, claim_wait: Duration, reply_wait: Duration) -> Option<Result<String, String>> {
        let live = self.dir.join(LIVE);
        if !live.exists() {
            return None;
        }
        let packet = self.seal(password.as_bytes(), REQUEST)?;
        // Prevent overlapping prompts from consuming each other's receipts or
        // withdrawing a different request for this same ticket.
        let sending = self.path("sending");
        match fs::File::create_new(&sending) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Some(Err("another save is already pending".into())),
            Err(_) => return None,
        }
        let result = if publish(&self.path("request"), &packet).is_ok() { self.wait(&packet[..24], claim_wait, reply_wait) } else { None };
        let _ = fs::remove_file(sending);
        if !live.exists() {
            let _ = fs::remove_dir(&self.dir);
        }
        result
    }

    fn wait(&self, nonce: &[u8], claim_wait: Duration, reply_wait: Duration) -> Option<Result<String, String>> {
        let started = Instant::now();
        let reply = self.path("reply");
        let claimed = self.path("claimed");
        let result = loop {
            if let Some(packet_out) = read(&reply)
                && let Some(message) = self.open(&packet_out, nonce)
                && let Some((&status, body)) = message.split_first()
            {
                let text = String::from_utf8_lossy(body).into_owned();
                break Some(if status == 1 { Ok(text) } else { Err(text) });
            }
            if (started.elapsed() >= claim_wait || !self.dir.join(LIVE).exists()) && fs::remove_file(self.path("request")).is_ok() {
                break None;
            }
            if started.elapsed() >= reply_wait {
                break Some(Err("save outcome unknown. Check KeePass before retrying.".into()));
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let _ = fs::remove_file(reply);
        let _ = fs::remove_file(claimed);
        result
    }
}

fn read(path: &Path) -> Option<Vec<u8>> {
    let mut options = fs::File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut file = file.take(MAX_MESSAGE + 1);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= MAX_MESSAGE).then_some(bytes)
}

fn publish(path: &Path, packet: &[u8]) -> io::Result<()> {
    if packet.len() as u64 > MAX_MESSAGE {
        return Err(io::Error::other("save message too large"));
    }
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    temp.write_all(packet)?;
    temp.into_temp_path().persist_noclobber(path).map_err(|e| e.error)
}

pub struct Save {
    ticket: Ticket,
    password: Zeroizing<String>,
    previous: Option<Zeroizing<String>>,
    nonce: [u8; 24],
}

impl Save {
    pub fn alias(&self) -> &str {
        &self.ticket.alias
    }

    /// The worker sends its own receipt. Closing the window joins the worker
    /// without requiring another frame to complete the terminal's request.
    pub fn write(self, db: &Decrypted) -> Result<Decrypted, String> {
        let t = &self.ticket;
        let expected = Expected::Password { previous: self.previous.as_ref().map(|p| p.as_str()), destination: Some(&t.destination) };
        let result = db.access.save_password(&t.config, &t.alias, &t.user, &self.password, expected);
        self.reply(result.as_ref().map(|(title, _)| title.as_str()).map_err(String::as_str));
        result.map(|(_, updated)| updated)
    }

    fn reply(&self, result: Result<&str, &str>) {
        let mut message = vec![u8::from(result.is_ok())];
        message.extend_from_slice(result.unwrap_or_else(|e| e).as_bytes());
        if let Some(packet) = self.ticket.seal(&message, &self.nonce) {
            let _ = publish(&self.ticket.path("reply"), &packet);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn setup() -> (Inbox, StoreConfig, Ticket, mpsc::Receiver<()>) {
        let (tx, rx) = mpsc::channel();
        let mut inbox = Inbox::new(move || {
            let _ = tx.send(());
        })
        .unwrap();
        let config = StoreConfig { database: "sample.kdbx".into(), keyfile: None, group: vec!["SSH".into()] };
        let mut db = keepass::Database::new();
        db.root_mut().add_group().edit(|g| g.name = "SSH".into());
        let target = Destination::for_store(&db, &config).unwrap();
        let (ticket, permit) = Ticket::issue(&inbox.dir, &config, &target, "box", "me", &["box.invalid".into()], None).unwrap();
        inbox.register(vec![permit]);
        (inbox, config, ticket, rx)
    }

    #[test]
    fn one_claim_and_authenticated_receipt_survive_window_close() {
        let (mut inbox, config, ticket, rx) = setup();
        let dir = inbox.address();
        let client = std::thread::spawn(move || ticket.send("example"));
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let save = inbox.take(&config).unwrap();
        assert_eq!(save.alias(), "box");
        assert_eq!(save.password.as_str(), "example");
        assert!(inbox.take(&config).is_none());
        drop(inbox);
        save.reply(Ok("box"));
        assert_eq!(client.join().unwrap(), Some(Ok("box".into())));
        assert!(!dir.exists());
    }

    #[test]
    fn closing_before_claim_or_timing_out_allows_only_the_terminal_to_save() {
        let (mut inbox, config, ticket, _) = setup();
        assert_eq!(ticket.send_with_deadlines("example", Duration::ZERO, Duration::ZERO), None);
        assert!(inbox.take(&config).is_none());
        drop(inbox);
        assert_eq!(ticket.send("example"), None);
    }

    #[test]
    fn lost_receipt_after_claim_never_allows_a_second_save() {
        let (mut inbox, config, ticket, _) = setup();
        let packet = ticket.seal(b"sample", REQUEST).unwrap();
        publish(&ticket.path("request"), &packet).unwrap();
        let save = inbox.take(&config).unwrap();
        // An older receipt cannot confirm this request.
        let unrelated = [1; 24];
        save.reply(Ok("box"));
        assert!(ticket.wait(&unrelated, Duration::ZERO, Duration::ZERO).unwrap().unwrap_err().contains("unknown"));
    }

    #[test]
    fn scoped_to_the_prompt_database_group_and_unlock() {
        let (mut inbox, mut config, ticket, _) = setup();
        assert!(ticket.matches(&config, "box", "me", "BOX.invalid"));
        assert!(!ticket.matches(&config, "box", "other", "box.invalid"));
        assert!(!ticket.matches(&config, "box", "me", "elsewhere.invalid"));
        let packet = ticket.seal(b"sample", REQUEST).unwrap();
        let request = ticket.path("request");
        publish(&request, &packet).unwrap();
        config.group.clear();
        assert!(!ticket.matches(&config, "box", "me", "box.invalid"));
        assert!(inbox.take(&config).is_none());
        assert!(request.exists());
        fs::remove_file(request).unwrap();
        let (mut inbox, config, _, _) = setup();
        inbox.permits[0].issued -= LIFETIME;
        assert!(inbox.expire());
        assert!(inbox.take(&config).is_none());
    }

    #[test]
    fn rejects_tampering_and_cross_ticket_requests() {
        let (mut inbox, config, ticket, _) = setup();
        let mut packet = ticket.seal(b"sample", REQUEST).unwrap();
        let (_, _, other, _) = setup();
        assert!(other.open(&packet, REQUEST).is_none());
        *packet.last_mut().unwrap() ^= 1;
        publish(&ticket.path("request"), &packet).unwrap();
        assert!(inbox.take(&config).is_none());
        fs::remove_file(ticket.path("claimed")).unwrap();
    }
}
