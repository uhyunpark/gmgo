//! Authenticated encryption for the vault file.
//!
//! XChaCha20-Poly1305 with a random 192-bit nonce per write, so nonce reuse
//! is not a practical concern even across many saves.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
    XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Error, Result};

pub const KEY_LEN: usize = 32;

/// The vault master key. Zeroed on drop, never printed.
#[derive(Clone)]
pub struct MasterKey(Zeroizing<[u8; KEY_LEN]>);

impl MasterKey {
    pub fn generate() -> Self {
        let key = XChaCha20Poly1305::generate_key(&mut OsRng);
        let mut bytes = [0u8; KEY_LEN];
        bytes.copy_from_slice(&key);
        Self(Zeroizing::new(bytes))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != KEY_LEN {
            return Err(Error::KeyStore(format!(
                "master key must be {KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut b = [0u8; KEY_LEN];
        b.copy_from_slice(bytes);
        Ok(Self(Zeroizing::new(b)))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Base64 form, for storing in a keychain item.
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(B64.encode(self.0.as_ref()))
    }

    pub fn from_base64(s: &str) -> Result<Self> {
        let bytes = Zeroizing::new(
            B64.decode(s.trim())
                .map_err(|e| Error::KeyStore(format!("bad base64 master key: {e}")))?,
        );
        Self::from_bytes(&bytes)
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Sealed {
    pub version: u32,
    pub alg: String,
    pub nonce: String,
    pub ciphertext: String,
}

pub const VAULT_VERSION: u32 = 1;
const ALG: &str = "xchacha20poly1305";

fn aad(version: u32) -> Vec<u8> {
    format!("gmgo-vault-v{version}").into_bytes()
}

pub fn seal(key: &MasterKey, plaintext: &[u8]) -> Result<Sealed> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad(VAULT_VERSION),
            },
        )
        .map_err(|_| Error::Decrypt)?;
    Ok(Sealed {
        version: VAULT_VERSION,
        alg: ALG.into(),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ct),
    })
}

pub fn open(key: &MasterKey, sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.version != VAULT_VERSION || sealed.alg != ALG {
        return Err(Error::UnsupportedVersion(sealed.version));
    }
    let nonce_bytes = B64.decode(&sealed.nonce).map_err(|_| Error::Decrypt)?;
    if nonce_bytes.len() != 24 {
        return Err(Error::Decrypt);
    }
    let ct = B64.decode(&sealed.ciphertext).map_err(|_| Error::Decrypt)?;
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ct,
                aad: &aad(sealed.version),
            },
        )
        .map_err(|_| Error::Decrypt)?;
    Ok(Zeroizing::new(pt))
}

/// Encrypt with a raw 32-byte key and caller-chosen AAD. Returns (nonce, ciphertext).
pub fn seal_raw(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Decrypt)?;
    Ok((nonce.to_vec(), ct))
}

pub fn open_raw(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if nonce.len() != 24 {
        return Err(Error::Decrypt);
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::Decrypt)?;
    Ok(Zeroizing::new(pt))
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    use chacha20poly1305::aead::rand_core::RngCore;
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let k = MasterKey::generate();
        let s = seal(&k, b"hello").unwrap();
        assert_eq!(&open(&k, &s).unwrap()[..], b"hello");
    }

    #[test]
    fn wrong_key_fails() {
        let s = seal(&MasterKey::generate(), b"hello").unwrap();
        assert!(matches!(
            open(&MasterKey::generate(), &s),
            Err(Error::Decrypt)
        ));
    }

    #[test]
    fn tamper_fails() {
        let k = MasterKey::generate();
        let mut s = seal(&k, b"hello").unwrap();
        let mut ct = B64.decode(&s.ciphertext).unwrap();
        ct[0] ^= 1;
        s.ciphertext = B64.encode(ct);
        assert!(open(&k, &s).is_err());
    }

    #[test]
    fn base64_roundtrip() {
        let k = MasterKey::generate();
        let k2 = MasterKey::from_base64(&k.to_base64()).unwrap();
        assert_eq!(k.as_bytes(), k2.as_bytes());
    }
}
