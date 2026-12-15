//! A single public key, from the file the user selected to the remote account.
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ssh_key::{Algorithm, HashAlg};

const MAX_LINE: usize = 8192;
const INVALID: &str = "Choose a file containing one OpenSSH public key (.pub), without options or certificates.";

pub struct PublicKey {
    line: String,
    pub fingerprint: String,
    pub algorithm: String,
}

impl PublicKey {
    pub fn read(path: &Path) -> Result<Self, String> {
        let mut options = std::fs::File::options();
        options.read(true);
        // A manually entered path may be a FIFO. Never wait for a writer.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
        let file = options.open(path).map_err(|e| e.to_string())?;
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err("Choose a regular public key file.".into());
        }
        let mut bytes = Vec::new();
        file.take(MAX_LINE as u64 + 3).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        Self::parse(&bytes)
    }

    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, String> {
        let text = std::str::from_utf8(bytes).map_err(|_| INVALID)?;
        let line = text.strip_suffix("\r\n").or_else(|| text.strip_suffix('\n')).unwrap_or(text);
        if line.len() > MAX_LINE || line.chars().any(|c| c.is_control() && c != '\t') {
            return Err(INVALID.into());
        }
        // OpenSSH accepts runs of spaces and tabs between the fields.
        let (kind, rest) = line.trim().split_once([' ', '\t']).ok_or(INVALID)?;
        let rest = rest.trim_start();
        let (data, comment) = rest.split_once([' ', '\t']).unwrap_or((rest, ""));
        let key = ssh_key::PublicKey::from_openssh(&format!("{kind} {data} {comment}")).map_err(|_| INVALID)?;
        let algorithm = key.algorithm();
        if matches!(algorithm, Algorithm::Other(_) | Algorithm::Dsa) {
            return Err(INVALID.into());
        }
        Ok(Self {
            line: key.to_openssh().map_err(|_| INVALID)?,
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            algorithm: algorithm.to_string(),
        })
    }

    pub fn openssh(&self) -> &str {
        &self.line
    }

    // Pass the reviewed snapshot, never a path that might point at another key
    // by the time the terminal starts. Keep comment punctuation out of terminal syntax.
    pub fn argument(&self) -> String {
        STANDARD.encode(&self.line)
    }

    pub fn from_argument(arg: &str) -> Result<Self, String> {
        Self::parse(&STANDARD.decode(arg).map_err(|_| INVALID)?)
    }

    pub(crate) fn install(&self, command: &mut Command) -> io::Result<i32> {
        // Only the fixed script is shell source. ssh can still prompt on the
        // controlling terminal while its stdin carries the public key.
        let script = include_str!("upload.sh").replace("\r\n", "\n").replace('\'', "'\\''");
        let mut child = command.arg(format!("sh -c '{script}'")).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        let sent = writeln!(child.stdin.take().unwrap(), "{}", self.line);
        // Allow a login banner, but bound the reply from a different service.
        let mut reply = Vec::new();
        let received = child.stdout.take().unwrap().take(65536).read_to_end(&mut reply);
        let status = child.wait()?;
        if !status.success() {
            eprintln!("sshore: key upload failed or could not be confirmed ({status}).");
            return Ok(status.code().unwrap_or(1));
        }
        sent?;
        received?;
        // A forced command can ignore the installation and still exit successfully.
        match reply.trim_ascii_end().rsplit(|&b| b == b'\n').next() {
            Some(b"sshore:present") => eprintln!("Public key already registered in ~/.ssh/authorized_keys. Nothing changed."),
            Some(b"sshore:added") => eprintln!("Public key added to ~/.ssh/authorized_keys. Login with this key has not been tested."),
            _ => {
                eprintln!("sshore: the server did not confirm the upload. Check that the account allows Unix shell commands.");
                return Ok(1);
            }
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";

    #[test]
    fn terminal_receives_the_reviewed_public_key_even_if_the_file_changes() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("my key.pub");
        fs::write(&path, format!("{} owner's laptop\r\n", KEY.replace(' ', "\t  "))).unwrap();
        let key = PublicKey::read(&path).unwrap();
        fs::write(&path, "replaced").unwrap();
        let received = PublicKey::from_argument(&key.argument()).unwrap();
        assert_eq!(received.algorithm, "ssh-ed25519");
        assert_eq!(received.fingerprint, "SHA256:UCUiLr7Pjs9wFFJMDByLgc3NrtdU344OgUM45wZPcIQ");
        assert_eq!(received.line, format!("{KEY} owner's laptop"));
    }

    #[test]
    fn rejects_private_malformed_and_multiple_keys_at_both_ends() {
        for line in [
            "-----BEGIN OPENSSH PRIVATE KEY-----\n...".into(),
            "ssh-ed25519 AAAA".into(),
            KEY.replace("ed25519", "rsa"),
            format!("restrict {KEY}"),
            format!("{KEY}\n{KEY}"),
            format!("{KEY}\r{KEY}"),
            format!("{KEY} comment\0"),
            format!("{KEY} {}", "x".repeat(MAX_LINE)),
        ] {
            assert!(PublicKey::parse(line.as_bytes()).is_err());
            assert!(PublicKey::from_argument(&STANDARD.encode(line)).is_err());
        }
    }

    #[cfg(unix)]
    fn install(home: &Path) -> i32 {
        let key = PublicKey::parse(format!("{KEY} laptop's $(touch marker); $HOME").as_bytes()).unwrap();
        key.install(Command::new("sh").arg("-c").env("HOME", home).current_dir(home)).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn creates_private_files_and_only_appends_literal_data_once() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".ssh");
        let file = dir.join("authorized_keys");
        let line = format!("{KEY} laptop's $(touch marker); $HOME\n");
        assert_eq!(install(home.path()), 0);
        assert_eq!(fs::read_to_string(&file).unwrap(), line);
        for path in [&dir, &file] {
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        for existing in [format!("# {KEY}"), format!("  # {KEY}\n"), format!("ssh-rsa other {KEY}\n")] {
            fs::write(&file, &existing).unwrap();
            assert_eq!(install(home.path()), 0);
            assert_eq!(install(home.path()), 0);
            assert_eq!(fs::read_to_string(&file).unwrap(), format!("{}\n{line}", existing.trim_end()));
        }
        assert!(!home.path().join("marker").exists());
        assert!(!dir.join("marker").exists());
    }

    #[cfg(unix)]
    #[test]
    fn preserves_options_and_comments_on_existing_keys_byte_for_byte() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(".ssh/authorized_keys");
        fs::create_dir(file.parent().unwrap()).unwrap();
        for options in ["", "restrict ", "  restrict,command=\"echo \\\"hello world\\\"\"\t"] {
            for suffix in ["", " old comment\n", "\r\n"] {
                let original = format!("{options}{}{suffix}", KEY.replace(' ', "\t "));
                fs::write(&file, &original).unwrap();
                assert_eq!(install(home.path()), 0);
                assert_eq!(fs::read_to_string(&file).unwrap(), original);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_redirected_files_and_requires_confirmation() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path();
        fs::create_dir(path.join(".ssh")).unwrap();
        fs::write(path.join("other"), "untouched").unwrap();
        std::os::unix::fs::symlink("../other", path.join(".ssh/authorized_keys")).unwrap();
        assert_ne!(install(path), 0);
        assert_eq!(fs::read_to_string(path.join("other")).unwrap(), "untouched");
        let key = PublicKey::parse(KEY.as_bytes()).unwrap();
        for command in ["cat >/dev/null; echo welcome", "cat >/dev/null; echo sshore:added; exit 1"] {
            assert_ne!(key.install(Command::new("sh").args(["-c", command])).unwrap(), 0);
        }
    }
}
