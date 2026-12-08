//! Recently deleted secrets and the values a secret had before: kept for
//! [`KEEP_SECS`] so a mistake can be undone, then purged. Only the app
//! reaches them; a backup carries neither.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::Vault;
use crate::bindings::Binding;
use crate::crypto;
use crate::model::{SecretKind, SecretRecord};
use crate::{now, Error, Result};

pub const KEEP_SECS: u64 = 30 * 86_400;
/// Earlier values kept per secret: a key rotated daily keeps a month of
/// them at most anyway.
const MAX_EARLIER: usize = 10;

#[derive(Clone, Serialize, Deserialize)]
pub struct EarlierValue {
    pub id: String,
    pub value: Zeroizing<String>,
    pub replaced_at: u64,
}

impl std::fmt::Debug for EarlierValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EarlierValue")
            .field("id", &self.id)
            .field("replaced_at", &self.replaced_at)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletedSecret {
    pub id: String,
    pub record: SecretRecord,
    pub deleted_at: u64,
    /// The folders that used it, put back on restore where still free.
    #[serde(default)]
    pub bindings: Vec<(String, String, Binding)>,
    #[serde(default)]
    pub earlier: Vec<EarlierValue>,
}

/// A deleted secret as the app lists it: no value.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletedView {
    pub id: String,
    pub name: String,
    pub kind: SecretKind,
    pub deleted_at: u64,
    pub purge_at: u64,
}

/// An earlier value as the app lists it: no value.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EarlierView {
    pub id: String,
    pub replaced_at: u64,
    pub purge_at: u64,
}

pub(super) fn new_id(prefix: &str) -> String {
    let b: [u8; 6] = crypto::random_bytes();
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{prefix}_{hex}")
}

impl Vault {
    /// Keep `value` as one of `name`'s earlier values (newest first).
    pub(super) fn keep_earlier(&mut self, name: &str, value: Zeroizing<String>) {
        let list = self.data.earlier.entry(name.to_string()).or_default();
        list.insert(
            0,
            EarlierValue {
                id: new_id("val"),
                value,
                replaced_at: now(),
            },
        );
        list.truncate(MAX_EARLIER);
    }

    /// Something kept longer than [`KEEP_SECS`] waits to be purged.
    pub fn has_expired(&self) -> bool {
        let cutoff = now().saturating_sub(KEEP_SECS);
        self.data.deleted.iter().any(|d| d.deleted_at <= cutoff)
            || self
                .data
                .earlier
                .values()
                .flatten()
                .any(|e| e.replaced_at <= cutoff)
    }

    /// Drop what has been kept longer than [`KEEP_SECS`]. True when
    /// something went, so the caller saves.
    pub fn purge_expired(&mut self) -> bool {
        let cutoff = now().saturating_sub(KEEP_SECS);
        let before =
            self.data.deleted.len() + self.data.earlier.values().map(Vec::len).sum::<usize>();
        self.data.deleted.retain(|d| d.deleted_at > cutoff);
        for list in self.data.earlier.values_mut() {
            list.retain(|e| e.replaced_at > cutoff);
        }
        self.data.earlier.retain(|_, l| !l.is_empty());
        let after =
            self.data.deleted.len() + self.data.earlier.values().map(Vec::len).sum::<usize>();
        before != after
    }

    /// [`Self::purge_expired`], saved when something went.
    pub fn purge_expired_and_save(&mut self) -> Result<()> {
        if self.purge_expired() {
            self.save()?;
        }
        Ok(())
    }

    pub fn deleted(&self) -> Vec<DeletedView> {
        let mut v: Vec<DeletedView> = self
            .data
            .deleted
            .iter()
            .map(|d| DeletedView {
                id: d.id.clone(),
                name: d.record.meta.name.clone(),
                kind: d.record.meta.kind.clone(),
                deleted_at: d.deleted_at,
                purge_at: d.deleted_at + KEEP_SECS,
            })
            .collect();
        v.sort_by_key(|d| std::cmp::Reverse(d.deleted_at));
        v
    }

    /// Put a deleted secret back, with its projects and the folders that
    /// used it where no other secret took them. Its tokens and approvals
    /// stay gone: agents ask again. A name taken since stops it.
    pub fn restore_deleted(&mut self, id: &str) -> Result<String> {
        let i = self
            .data
            .deleted
            .iter()
            .position(|d| d.id == id)
            .ok_or_else(|| Error::InvalidConfig(format!("nothing deleted is kept as {id}")))?;
        let name = self.data.deleted[i].record.meta.name.clone();
        if self.data.secrets.contains_key(&name) {
            return Err(Error::InvalidConfig(format!(
                "{name} exists again: rename or delete that one first"
            )));
        }
        let before = self.data.clone();
        let d = self.data.deleted.remove(i);
        for (folder, var, b) in d.bindings {
            let vars = self.data.bindings.entry(folder).or_default();
            vars.entry(var).or_insert(b);
        }
        if !d.earlier.is_empty() {
            self.data.earlier.insert(name.clone(), d.earlier);
        }
        self.data.secrets.insert(name.clone(), d.record);
        self.save_or_undo(before)?;
        Ok(name)
    }

    /// Remove a deleted secret for good.
    pub fn purge_deleted(&mut self, id: &str) -> Result<String> {
        let i = self
            .data
            .deleted
            .iter()
            .position(|d| d.id == id)
            .ok_or_else(|| Error::InvalidConfig(format!("nothing deleted is kept as {id}")))?;
        let before = self.data.clone();
        let d = self.data.deleted.remove(i);
        self.save_or_undo(before)?;
        Ok(d.record.meta.name)
    }

    pub fn earlier_values(&self, name: &str) -> Vec<EarlierView> {
        self.data
            .earlier
            .get(name)
            .map(|l| {
                l.iter()
                    .map(|e| EarlierView {
                        id: e.id.clone(),
                        replaced_at: e.replaced_at,
                        purge_at: e.replaced_at + KEEP_SECS,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn earlier_value(&self, name: &str, id: &str) -> Result<Zeroizing<String>> {
        self.data
            .earlier
            .get(name)
            .and_then(|l| l.iter().find(|e| e.id == id))
            .map(|e| e.value.clone())
            .ok_or_else(|| Error::InvalidConfig(format!("{name} has no earlier value {id}")))
    }

    /// Make an earlier value the current one again; the current one becomes
    /// an earlier value in its place.
    pub fn restore_earlier(&mut self, name: &str, id: &str) -> Result<()> {
        let before = self.data.clone();
        let list = self
            .data
            .earlier
            .get_mut(name)
            .ok_or_else(|| Error::InvalidConfig(format!("{name} has no earlier value {id}")))?;
        let i = list
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| Error::InvalidConfig(format!("{name} has no earlier value {id}")))?;
        let old = list.remove(i);
        let rec = self
            .data
            .secrets
            .get_mut(name)
            .ok_or_else(|| Error::SecretNotFound(name.to_string()))?;
        let current = std::mem::replace(&mut rec.value, old.value);
        rec.meta.updated_at = now();
        self.keep_earlier(name, current);
        self.save_or_undo(before)
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use crate::crypto::MasterKey;
    use crate::model::SecretKind;
    use crate::vault::Vault;

    fn v(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_string())
    }

    #[test]
    fn a_deleted_secret_comes_back_with_its_folder_and_earlier_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let key = MasterKey::generate();
        let mut vault = Vault::open_or_create(path.clone(), key.clone()).unwrap();
        vault
            .put_secret("db", SecretKind::Env, v("first"), None)
            .unwrap();
        vault
            .put_secret("db", SecretKind::Env, v("second"), None)
            .unwrap();
        // The same value again keeps nothing.
        vault
            .put_secret("db", SecretKind::Env, v("second"), None)
            .unwrap();
        let earlier = vault.earlier_values("db");
        assert_eq!(earlier.len(), 1);
        assert_eq!(
            vault.earlier_value("db", &earlier[0].id).unwrap().as_str(),
            "first"
        );
        vault.bind("/w/app", "DB_PASS", "db", None).unwrap();

        vault.remove_secret("db").unwrap();
        assert!(!vault.contains_secret("db"));
        assert!(vault.resolve("/w/app", "DB_PASS").is_none());
        assert!(vault.earlier_values("db").is_empty());
        let gone = vault.deleted();
        assert_eq!(gone.len(), 1);
        // Neither a backup nor the import's same-value match sees it.
        assert!(vault.export_secrets().is_empty());
        assert!(vault.find_by_value("second").is_none());

        // A name taken since stops the restore.
        vault
            .put_secret("db", SecretKind::Env, v("other"), None)
            .unwrap();
        assert!(vault.restore_deleted(&gone[0].id).is_err());
        vault.remove_secret("db").unwrap();
        let first = vault
            .deleted()
            .into_iter()
            .find(|d| d.id == gone[0].id)
            .unwrap();
        assert_eq!(vault.restore_deleted(&first.id).unwrap(), "db");

        // Back with its value, folder and earlier value, after a reopen too.
        drop(vault);
        let vault = Vault::open_or_create(path, key).unwrap();
        assert_eq!(vault.secret("db").unwrap().value.as_str(), "second");
        assert_eq!(
            vault.resolve("/w/app", "DB_PASS").unwrap().binding.secret,
            "db"
        );
        assert_eq!(vault.earlier_values("db").len(), 1);
        // The other "db", deleted to make room, waits in its place.
        assert_eq!(vault.deleted().len(), 1);
    }

    #[test]
    fn what_was_kept_past_30_days_goes() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::open_or_create(dir.path().join("vault.json"), MasterKey::generate()).unwrap();
        vault
            .put_secret("k", SecretKind::Env, v("one"), None)
            .unwrap();
        vault
            .put_secret("k", SecretKind::Env, v("two"), None)
            .unwrap();
        vault
            .put_secret("gone", SecretKind::Env, v("x"), None)
            .unwrap();
        vault.remove_secret("gone").unwrap();
        assert!(!vault.has_expired());
        let old = crate::now() - super::KEEP_SECS;
        vault.data.deleted[0].deleted_at = old;
        vault.data.earlier.get_mut("k").unwrap()[0].replaced_at = old;
        assert!(vault.has_expired());
        vault.purge_expired_and_save().unwrap();
        assert!(vault.deleted().is_empty());
        assert!(vault.earlier_values("k").is_empty());
        assert!(!vault.has_expired());
    }

    #[test]
    fn restoring_an_earlier_value_keeps_the_current_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::open_or_create(dir.path().join("vault.json"), MasterKey::generate()).unwrap();
        vault
            .put_secret("k", SecretKind::Env, v("one"), None)
            .unwrap();
        vault
            .put_secret("k", SecretKind::Env, v("two"), None)
            .unwrap();
        let id = vault.earlier_values("k")[0].id.clone();
        vault.restore_earlier("k", &id).unwrap();
        assert_eq!(vault.secret("k").unwrap().value.as_str(), "one");
        let now_earlier = vault.earlier_values("k");
        assert_eq!(now_earlier.len(), 1);
        assert_eq!(
            vault
                .earlier_value("k", &now_earlier[0].id)
                .unwrap()
                .as_str(),
            "two"
        );
    }
}
