pub mod askpass;
pub mod config;
pub mod edit;
pub mod effective;
pub mod handover;
pub mod hosts;
pub mod keyring;
pub mod keys;
pub mod launch;
pub mod paths;
pub mod settings;
pub mod ssh;
pub mod store;
pub mod sync;
pub mod upload;

/// Only compare syntax with an installed OpenSSH that implements it.
/// Both OpenSSH_X.YpZ and OpenSSH_for_Windows_X.YpZ report on stderr.
#[cfg(test)]
fn openssh_version() -> Option<(u32, u32)> {
    let output = std::process::Command::new("ssh").arg("-V").output().ok()?;
    let banner = String::from_utf8_lossy(&output.stderr);
    let version = banner.split_whitespace().next()?.rsplit('_').next()?;
    let (major, minor) = version.split_once('.')?;
    Some((major.parse().ok()?, minor.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?))
}
