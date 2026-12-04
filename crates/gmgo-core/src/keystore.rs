//! Where the master key lives.
//!
//! The vault file is useless without the master key, so the key must live
//! somewhere another program running as the same user cannot simply `cat`:
//!
//! * macOS: the login Keychain (`gmgo_platform::KeychainKeyStore`). The item's
//!   ACL trusts only the gmgo binary that created it; any other process
//!   (`security find-generic-password`, a script, an agent) triggers a macOS
//!   prompt the user has to approve.
//! * [`FileKeyStore`]: a 0600 file next to the vault. **Development / Linux
//!   only** – it protects against other users, not against your own programs.

use std::path::PathBuf;

use crate::crypto::MasterKey;
use crate::{Error, Result};

pub struct LoadedKey {
    pub key: MasterKey,
    pub created: bool,
}

pub trait KeyStore: Send + Sync {
    fn load_or_create(&self) -> Result<LoadedKey>;
    /// Human-readable description, for `gmgo status` and errors.
    fn describe(&self) -> String;
    /// How to remove the stored key, to start over with an empty vault.
    fn reset_hint(&self) -> String {
        "remove the stored master key".into()
    }
    /// Whether the key is protected from same-user processes by the OS
    /// (e.g. Keychain ACL). If so, a daemon starts only with the OS approver
    /// (Touch ID) or `deny`: the person answers each prompt in the OS sheet,
    /// never in a terminal or by an automatic yes.
    fn is_os_protected(&self) -> bool {
        false
    }
}

pub struct FileKeyStore {
    pub path: PathBuf,
}

impl FileKeyStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl KeyStore for FileKeyStore {
    fn load_or_create(&self) -> Result<LoadedKey> {
        match std::fs::read_to_string(&self.path) {
            Ok(s) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::metadata(&self.path)?.permissions().mode();
                    if mode & 0o077 != 0 {
                        return Err(Error::KeyStore(format!(
                            "{} is accessible by other users (mode {:o}); run chmod 600",
                            self.path.display(),
                            mode & 0o777
                        )));
                    }
                }
                Ok(LoadedKey {
                    key: MasterKey::from_base64(&s)?,
                    created: false,
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = MasterKey::generate();
                if let Some(dir) = self.path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                crate::paths::write_private_atomic(&self.path, key.to_base64().as_bytes())?;
                Ok(LoadedKey { key, created: true })
            }
            Err(e) => Err(e.into()),
        }
    }

    fn describe(&self) -> String {
        format!("file {} (development only)", self.path.display())
    }

    fn reset_hint(&self) -> String {
        format!("delete {}", self.path.display())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_then_reloads_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let ks = FileKeyStore::new(dir.path().join("master.key"));
        let a = ks.load_or_create().unwrap();
        let b = ks.load_or_create().unwrap();
        assert!(a.created && !b.created);
        assert_eq!(a.key.as_bytes(), b.key.as_bytes());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_world_readable_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("master.key");
        let ks = FileKeyStore::new(&p);
        ks.load_or_create().unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(ks.load_or_create().is_err());
    }
}
