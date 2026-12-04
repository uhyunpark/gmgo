//! Append-only audit log, one JSON object per line.
//!
//! Each entry carries an HMAC over itself and the previous entry's MAC,
//! keyed with [`AuditKey`] (derived from the vault's master key). Editing,
//! removing or reordering entries, or rewriting the whole file, is detectable
//! with [`verify`]: recomputing the chain needs the key. (Truncating the
//! tail is not detectable from the file alone; that needs an external
//! anchor.) Values are never logged.
//!
//! Entries written before keyed MACs (`v` absent) use a plain SHA-256 chain
//! and are reported as `unkeyed`; they may only precede keyed ones.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use zeroize::Zeroizing;

use crate::crypto::MasterKey;
use crate::{now, Result};

/// Key for the audit chain's MACs. Derived from the master key, so the log
/// needs no key of its own, and an edited file can't be re-signed without it.
#[derive(Clone)]
pub struct AuditKey(Zeroizing<[u8; 32]>);

impl AuditKey {
    pub fn derive(master: &MasterKey) -> Self {
        Self(Zeroizing::new(hmac_sha256(
            master.as_bytes(),
            b"gmgo audit log key v1",
        )))
    }

    fn mac(&self, msg: &[u8]) -> String {
        hex::encode(hmac_sha256(&self.0[..], msg))
    }
}

/// HMAC-SHA-256 (RFC 2104).
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; BLOCK]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK]);
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = Sha256::new()
        .chain_update(&ipad[..])
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(&opad[..])
        .chain_update(inner)
        .finalize()
        .into()
}

/// Format of entries with a keyed MAC.
const KEYED: u8 = 2;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// e.g. `proxy`, `secret.create`, `token.issue`, `run.inject`, `approval`
    pub action: String,
    /// `allowed`, `denied`, `error`, or an HTTP status for proxied requests.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AuditEvent {
    pub fn new(action: impl Into<String>, outcome: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            outcome: outcome.into(),
            ..Default::default()
        }
    }
    pub fn actor(mut self, a: impl Into<String>) -> Self {
        self.actor = Some(a.into());
        self
    }
    pub fn secret(mut self, s: impl Into<String>) -> Self {
        self.secret = Some(s.into());
        self
    }
    pub fn token(mut self, t: impl Into<String>) -> Self {
        self.token = Some(t.into());
        self
    }
    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = Some(d.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// 2: `hash` is an HMAC with the [`AuditKey`]; absent: legacy SHA-256.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub v: u8,
    pub seq: u64,
    pub ts: u64,
    #[serde(flatten)]
    pub event: AuditEvent,
    pub prev: String,
    pub hash: String,
}

fn is_zero(v: &u8) -> bool {
    *v == 0
}

impl AuditEntry {
    fn compute_hash(&self, key: &AuditKey) -> String {
        let mut unhashed = self.clone();
        unhashed.hash = String::new();
        let bytes = serde_json::to_vec(&unhashed).expect("audit entry serializes");
        if self.v >= KEYED {
            key.mac(&bytes)
        } else {
            hex::encode(Sha256::digest(bytes))
        }
    }
}

pub struct AuditLog {
    path: PathBuf,
    key: AuditKey,
    last_hash: String,
    next_seq: u64,
}

impl AuditLog {
    pub fn open(path: impl Into<PathBuf>, key: AuditKey) -> Result<Self> {
        let path = path.into();
        let (mut last_hash, mut next_seq) = (GENESIS.to_string(), 0);
        if let Some(last) = read_entries(&path)?.pop() {
            last_hash = last.hash;
            next_seq = last.seq + 1;
        }
        Ok(Self {
            path,
            key,
            last_hash,
            next_seq,
        })
    }

    pub fn verify(&self) -> Result<VerifyReport> {
        verify(&self.path, &self.key)
    }

    pub fn append(&mut self, event: AuditEvent) -> Result<AuditEntry> {
        let mut entry = AuditEntry {
            v: KEYED,
            seq: self.next_seq,
            ts: now(),
            event,
            prev: self.last_hash.clone(),
            hash: String::new(),
        };
        entry.hash = entry.compute_hash(&self.key);
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');

        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).read(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Not through a symlink (e.g. one pointing at /dev/null).
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&self.path)?;
        let len = cut_torn_line(&mut f)?;
        if let Err(e) = f.write_all(&line) {
            // Half a line would make every later read of the log fail.
            let _ = f.set_len(len);
            return Err(e.into());
        }

        self.last_hash = entry.hash.clone();
        self.next_seq += 1;
        Ok(entry)
    }

    /// Every entry, oldest first.
    pub fn entries(&self) -> Result<Vec<AuditEntry>> {
        read_entries(&self.path)
    }

    /// The last `n` entries, oldest first.
    pub fn tail(&self, n: usize) -> Result<Vec<AuditEntry>> {
        let mut all = read_entries(&self.path)?;
        let start = all.len().saturating_sub(n);
        Ok(all.split_off(start))
    }
}

/// Drop a last line a crash cut short (it was never an entry), so the next
/// one starts on a line of its own. Returns the file's length after.
fn cut_torn_line(f: &mut std::fs::File) -> std::io::Result<u64> {
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(0);
    }
    let mut last = [0u8; 1];
    f.seek(SeekFrom::End(-1))?;
    f.read_exact(&mut last)?;
    if last[0] == b'\n' {
        return Ok(len);
    }
    let mut all = Vec::new();
    f.seek(SeekFrom::Start(0))?;
    f.read_to_end(&mut all)?;
    let keep = all.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1) as u64;
    f.set_len(keep)?;
    Ok(keep)
}

/// Every entry in the file. A last line without its newline is a write a
/// crash cut short, not an entry: it is left out rather than make the log
/// unreadable (and so the daemon unable to start).
fn read_entries(path: &Path) -> Result<Vec<AuditEntry>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };
    let torn = !text.is_empty() && !text.ends_with('\n');
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out = vec![];
    for (i, line) in lines.iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str(line) {
            Ok(e) => out.push(e),
            Err(_) if torn && i == lines.len() - 1 => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub entries: u64,
    pub ok: bool,
    /// Entries from before keyed MACs: their chain proves order but not who
    /// wrote them (anyone could have rewritten them).
    #[serde(default)]
    pub unkeyed: u64,
    /// First broken sequence number, if any.
    pub broken_at: Option<u64>,
    pub reason: Option<String>,
}

pub fn verify(path: &Path, key: &AuditKey) -> Result<VerifyReport> {
    let entries = read_entries(path)?;
    let mut prev = GENESIS.to_string();
    let (mut unkeyed, mut keyed_seen) = (0, false);
    for (i, e) in entries.iter().enumerate() {
        let fail = |reason: &str, unkeyed: u64| VerifyReport {
            entries: entries.len() as u64,
            ok: false,
            unkeyed,
            broken_at: Some(e.seq),
            reason: Some(reason.to_string()),
        };
        if e.seq != i as u64 {
            return Ok(fail("sequence gap (entry removed or reordered)", unkeyed));
        }
        if e.prev != prev {
            return Ok(fail("chain link mismatch", unkeyed));
        }
        if e.v >= KEYED {
            keyed_seen = true;
        } else if keyed_seen {
            return Ok(fail("unkeyed entry after keyed ones (rewritten)", unkeyed));
        } else {
            unkeyed += 1;
        }
        if e.compute_hash(key) != e.hash {
            return Ok(fail("entry content was modified", unkeyed));
        }
        prev = e.hash.clone();
    }
    Ok(VerifyReport {
        entries: entries.len() as u64,
        ok: true,
        unkeyed,
        broken_at: None,
        reason: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> AuditKey {
        AuditKey::derive(&MasterKey::from_bytes(&[7u8; 32]).unwrap())
    }

    #[test]
    fn hmac_matches_rfc4231() {
        // RFC 4231 test case 2.
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn a_line_cut_short_by_a_crash_does_not_break_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.log");
        let mut log = AuditLog::open(&p, key()).unwrap();
        log.append(AuditEvent::new("lock", "ok")).unwrap();
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(br#"{"v":2,"seq":1,"ts":1,"act"#).unwrap();
        drop(f);
        let mut log = AuditLog::open(&p, key()).unwrap();
        assert_eq!(log.entries().unwrap().len(), 1);
        log.append(AuditEvent::new("lock", "ok")).unwrap();
        assert_eq!(log.entries().unwrap().len(), 2);
        assert!(verify(&p, &key()).unwrap().ok);
        // Anything else that doesn't parse is still an error.
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, format!("garbage\n{text}")).unwrap();
        assert!(log.entries().is_err());
    }

    #[test]
    fn a_rewritten_log_does_not_verify_without_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.log");
        let mut log = AuditLog::open(&p, key()).unwrap();
        log.append(AuditEvent::new("reveal", "allowed").secret("db"))
            .unwrap();
        log.append(AuditEvent::new("lock", "ok")).unwrap();
        // Drop the reveal and recompute the chain with plain SHA-256, still
        // marked keyed: without the key, the MACs cannot be valid.
        let mut entries = read_entries(&p).unwrap();
        entries.remove(0);
        let (mut prev, mut text) = (GENESIS.to_string(), String::new());
        for (i, mut e) in entries.into_iter().enumerate() {
            e.seq = i as u64;
            e.prev = prev.clone();
            e.hash = String::new();
            e.hash = hex::encode(Sha256::digest(serde_json::to_vec(&e).unwrap()));
            prev = e.hash.clone();
            text.push_str(&serde_json::to_string(&e).unwrap());
            text.push('\n');
        }
        std::fs::write(&p, &text).unwrap();
        assert!(!verify(&p, &key()).unwrap().ok);
        // ... nor with another key.
        let other = AuditKey::derive(&MasterKey::from_bytes(&[8u8; 32]).unwrap());
        std::fs::remove_file(&p).unwrap();
        let mut log = AuditLog::open(&p, key()).unwrap();
        log.append(AuditEvent::new("a", "ok")).unwrap();
        assert!(verify(&p, &key()).unwrap().ok);
        assert!(!verify(&p, &other).unwrap().ok);
    }

    #[cfg(unix)]
    #[test]
    fn appends_do_not_follow_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.log");
        std::os::unix::fs::symlink("/dev/null", &p).unwrap();
        let mut log = AuditLog::open(&p, key()).unwrap();
        assert!(log.append(AuditEvent::new("a", "ok")).is_err());
    }

    #[test]
    fn chain_and_tamper_detection() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.log");
        {
            let mut log = AuditLog::open(&p, key()).unwrap();
            log.append(AuditEvent::new("a", "allowed").secret("openai"))
                .unwrap();
            log.append(AuditEvent::new("b", "denied")).unwrap();
        }
        // reopen continues the chain
        let mut log = AuditLog::open(&p, key()).unwrap();
        log.append(AuditEvent::new("c", "allowed")).unwrap();
        assert_eq!(log.tail(10).unwrap().len(), 3);
        assert_eq!(log.tail(1).unwrap()[0].event.action, "c");
        assert!(verify(&p, &key()).unwrap().ok);

        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, text.replace("\"denied\"", "\"allowed\"")).unwrap();
        let r = verify(&p, &key()).unwrap();
        assert!(!r.ok);
        assert_eq!(r.broken_at, Some(1));

        let lines: Vec<&str> = text.lines().collect();
        std::fs::write(&p, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert!(!verify(&p, &key()).unwrap().ok);
    }
}
