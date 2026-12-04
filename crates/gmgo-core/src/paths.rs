//! Filesystem layout. Everything lives under `$GMGO_HOME` (default `~/.gmgo`).

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Paths {
    pub home: PathBuf,
}

impl Paths {
    pub fn from_env() -> Self {
        let home = std::env::var_os("GMGO_HOME")
            .map(PathBuf::from)
            .or_else(|| dirs::home_dir().map(|h| h.join(".gmgo")))
            .unwrap_or_else(|| PathBuf::from(".gmgo"));
        Self { home }
    }

    pub fn at(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into() }
    }

    pub fn vault(&self) -> PathBuf {
        self.home.join("vault.json")
    }
    pub fn audit_log(&self) -> PathBuf {
        self.home.join("audit.log")
    }
    pub fn socket(&self) -> PathBuf {
        self.home.join("gmgo.sock")
    }
    /// Only used by the file keystore (development / Linux).
    pub fn key_file(&self) -> PathBuf {
        self.home.join("master.key")
    }

    pub fn ensure_home(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.home)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.home, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
}

/// Write `data` to `path` atomically (temp file + rename) with 0600
/// permissions. The temp file has an unpredictable name and is created
/// fresh (never through an existing file or symlink).
pub fn write_private_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("gmgo"),
        hex::encode(crate::crypto::random_bytes::<8>())
    ));
    let result = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        // Make the rename durable where the OS allows it; the write already
        // succeeded, so a directory that cannot be synced is not an error.
        #[cfg(unix)]
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}
