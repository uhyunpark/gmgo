use std::sync::mpsc;

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};

use gmgo_core::crypto::MasterKey;
use gmgo_core::keystore::{KeyStore, LoadedKey};
use gmgo_core::paths::Paths;
use gmgo_core::{Error, Result};

const SERVICE: &str = "dev.gmgo.master-key";
/// errSecItemNotFound
const ITEM_NOT_FOUND: i32 = -25300;

/// Master key stored as a generic password in the login Keychain.
///
/// The item's ACL trusts the binary that created it, so other processes
/// (`security find-generic-password` among them) get a macOS prompt instead
/// of silent access.
pub struct KeychainKeyStore {
    account: String,
}

impl KeychainKeyStore {
    pub fn new(paths: &Paths) -> Self {
        // One key per GMGO_HOME so test vaults never touch the real key.
        Self {
            account: paths.home.display().to_string(),
        }
    }
}

impl KeyStore for KeychainKeyStore {
    fn load_or_create(&self) -> Result<LoadedKey> {
        use security_framework::passwords::{get_generic_password, set_generic_password};
        match get_generic_password(SERVICE, &self.account) {
            Ok(bytes) => {
                let s = String::from_utf8(bytes)
                    .map_err(|_| Error::KeyStore("keychain item is not utf-8".into()))?;
                Ok(LoadedKey {
                    key: MasterKey::from_base64(&s)?,
                    created: false,
                })
            }
            Err(e) if e.code() == ITEM_NOT_FOUND => {
                let key = MasterKey::generate();
                set_generic_password(SERVICE, &self.account, key.to_base64().as_bytes())
                    .map_err(|e| Error::KeyStore(format!("could not write keychain item: {e}")))?;
                Ok(LoadedKey { key, created: true })
            }
            Err(e) => Err(Error::KeyStore(format!("keychain: {e}"))),
        }
    }

    fn describe(&self) -> String {
        format!("macOS Keychain ({SERVICE} / {})", self.account)
    }

    fn reset_hint(&self) -> String {
        format!(
            "run: security delete-generic-password -s {SERVICE} -a '{}'",
            self.account
        )
    }

    fn is_os_protected(&self) -> bool {
        true
    }
}

pub fn can_authenticate() -> bool {
    // SAFETY: LAContext::new and canEvaluatePolicy_error document no
    // preconditions.
    unsafe {
        let ctx = LAContext::new();
        ctx.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthentication)
            .is_ok()
    }
}

pub fn authenticate(reason: &str) -> std::result::Result<bool, String> {
    let (tx, rx) = mpsc::channel::<bool>();
    // SAFETY: LAContext::new and canEvaluatePolicy_error document no
    // preconditions. evaluatePolicy needs a sendable reply block, and this
    // one only sends on an mpsc::Sender, which is Send.
    unsafe {
        let ctx = LAContext::new();
        if let Err(e) = ctx.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthentication) {
            return Err(format!(
                "authentication unavailable: {}",
                e.localizedDescription()
            ));
        }
        let reason = NSString::from_str(reason);
        let block = RcBlock::new(move |ok: Bool, _err: *mut NSError| {
            let _ = tx.send(ok.as_bool());
        });
        // The reply block runs on a private LocalAuthentication queue, so
        // blocking this thread on the channel does not deadlock.
        ctx.evaluatePolicy_localizedReason_reply(
            LAPolicy::DeviceOwnerAuthentication,
            &reason,
            &block,
        );
    }
    rx.recv()
        .map_err(|_| "authentication prompt was dropped".to_string())
}
