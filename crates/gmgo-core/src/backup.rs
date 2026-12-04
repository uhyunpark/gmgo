//! Portable, passphrase-encrypted backups.
//!
//! The vault's master key lives in the Keychain, so a lost Mac (or a wiped
//! Keychain) would otherwise mean lost keys — and many API keys can only be
//! viewed once when they are issued. A backup is independent of the master
//! key: it is sealed with a key derived from a passphrase (Argon2id) and can
//! be restored on any machine.
//!
//! Tokens are deliberately not included: they are short-lived and tied to
//! the machine's proxy.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, KEY_LEN};
use crate::model::SecretRecord;
use crate::{now, Error, Result};

pub const FORMAT: &str = "gmgo-backup";
pub const VERSION: u32 = 1;
pub const MIN_PASSPHRASE_CHARS: usize = 12;
const AAD: &[u8] = b"gmgo-backup-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// ~64 MiB, 3 passes: a fraction of a second on a laptop, expensive to brute-force.
    pub const DEFAULT: KdfParams = KdfParams {
        m_cost: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    };
    /// Fast parameters for tests only.
    pub const TESTING: KdfParams = KdfParams {
        m_cost: 1024,
        t_cost: 1,
        p_cost: 1,
    };

    fn validate(&self) -> Result<()> {
        // Refuse absurd values from a crafted file (DoS: the file is opened
        // before anyone approves the import) and weak ones. 256 MiB at most.
        if !(1024..=256 * 1024).contains(&self.m_cost)
            || !(1..=10).contains(&self.t_cost)
            || !(1..=8).contains(&self.p_cost)
        {
            return Err(Error::Backup(
                "backup has unsupported key-derivation parameters".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Kdf {
    pub alg: String,
    #[serde(flatten)]
    pub params: KdfParams,
    pub salt: String,
}

/// The file written to disk (`*.gmgo`). Everything except `created_at` and
/// `secrets` (a count) is opaque without the passphrase.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupFile {
    pub format: String,
    pub version: u32,
    pub created_at: u64,
    /// Number of secrets inside (shown before decrypting).
    pub secrets: usize,
    pub kdf: Kdf,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Serialize, Deserialize)]
struct Payload {
    secrets: Vec<SecretRecord>,
}

fn derive(passphrase: &str, salt: &[u8], p: KdfParams) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let params = Params::new(p.m_cost, p.t_cost, p.p_cost, Some(KEY_LEN))
        .map_err(|e| Error::Backup(format!("kdf params: {e}")))?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| Error::Backup(format!("kdf: {e}")))?;
    Ok(out)
}

pub fn check_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(Error::Backup(format!(
            "backup passphrase must be at least {MIN_PASSPHRASE_CHARS} characters"
        )));
    }
    Ok(())
}

pub fn seal(secrets: Vec<SecretRecord>, passphrase: &str, params: KdfParams) -> Result<BackupFile> {
    check_passphrase(passphrase)?;
    params.validate()?;
    let salt = crypto::random_bytes::<16>();
    let key = derive(passphrase, &salt, params)?;
    let count = secrets.len();
    let plain = Zeroizing::new(serde_json::to_vec(&Payload { secrets })?);
    let (nonce, ct) = crypto::seal_raw(&key, AAD, &plain)?;
    Ok(BackupFile {
        format: FORMAT.into(),
        version: VERSION,
        created_at: now(),
        secrets: count,
        kdf: Kdf {
            alg: "argon2id".into(),
            params,
            salt: B64.encode(salt),
        },
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ct),
    })
}

pub fn open(file: &BackupFile, passphrase: &str) -> Result<Vec<SecretRecord>> {
    if file.format != FORMAT {
        return Err(Error::Backup("not a gmgo backup file".into()));
    }
    if file.version != VERSION || file.kdf.alg != "argon2id" {
        return Err(Error::UnsupportedVersion(file.version));
    }
    file.kdf.params.validate()?;
    let bad = || Error::Backup("corrupted backup file".into());
    let salt = B64.decode(&file.kdf.salt).map_err(|_| bad())?;
    let nonce = B64.decode(&file.nonce).map_err(|_| bad())?;
    let ct = B64.decode(&file.ciphertext).map_err(|_| bad())?;
    let key = derive(passphrase, &salt, file.kdf.params)?;
    let plain = crypto::open_raw(&key, AAD, &nonce, &ct)
        .map_err(|_| Error::Backup("wrong backup passphrase (or the file was modified)".into()))?;
    let payload: Payload = serde_json::from_slice(&plain)?;
    Ok(payload.secrets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{SecretKind, SecretMeta};

    fn rec(name: &str, v: &str) -> SecretRecord {
        SecretRecord {
            meta: SecretMeta {
                name: name.into(),
                kind: SecretKind::Env,
                info: Default::default(),
                created_at: 1,
                updated_at: 2,
                used_as: Vec::new(),
            },
            value: Zeroizing::new(v.into()),
        }
    }

    #[test]
    fn roundtrip_and_wrong_passphrase() {
        let pass = "correct horse battery";
        let f = seal(
            vec![rec("a", "value-a"), rec("b", "value-b")],
            pass,
            KdfParams::TESTING,
        )
        .unwrap();
        assert_eq!(f.secrets, 2);
        let text = serde_json::to_string(&f).unwrap();
        assert!(!text.contains("value-a") && !text.contains("\"a\""));

        let back = open(&serde_json::from_str(&text).unwrap(), pass).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[1].value.as_str(), "value-b");

        assert!(open(&f, "wrong passphrase!!").is_err());
        assert!(seal(vec![], "short", KdfParams::TESTING).is_err());

        for m_cost in [u32::MAX, 512 * 1024] {
            let mut evil = f.clone();
            evil.kdf.params.m_cost = m_cost;
            assert!(
                open(&evil, pass).is_err(),
                "kdf memory above 256 MiB must be refused"
            );
        }
    }
}
