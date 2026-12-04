//! Backup export (app only) and import (always asks).

use gmgo_core::audit::AuditEvent;
use gmgo_core::backup;
use gmgo_core::proto::*;
use zeroize::Zeroizing;

use crate::approval::Requester;
use crate::gate::Ask;
use crate::state::{err, invalid, Daemon};

impl Daemon {
    pub(crate) async fn export_backup(
        &self,
        passphrase: Zeroizing<String>,
        who: &Requester,
    ) -> Response {
        // A backup holds every value, sealed with the passphrase sent with
        // the request; from a socket client it would go to that process, and
        // values stay out of an agent's context. Only the app exports.
        if !matches!(who, Requester::Gui | Requester::Internal) {
            return Response::err(
                ErrorCode::Denied,
                "backups are exported from the gmgo app (Backup tab), where you choose the passphrase",
            );
        }
        if let Err(e) = backup::check_passphrase(&passphrase) {
            return err(e);
        }
        let count = self.vault().list_secrets().len();
        if count == 0 {
            return invalid("there are no secrets to back up yet");
        }
        let ask = Ask::new(
            "export_backup",
            format!("Export an encrypted backup of {count} secrets"),
            vec![
                "The backup is encrypted with the passphrase that was entered.".into(),
                "Anyone with the file AND the passphrase can read every secret.".into(),
            ],
            &[],
        );
        if let Err(r) = self.approve(ask, who).await {
            return r;
        }
        let records = self.vault().export_secrets();
        let kdf = self.config.backup_kdf;
        let sealed =
            tokio::task::spawn_blocking(move || backup::seal(records, &passphrase, kdf)).await;
        match sealed {
            Ok(Ok(file)) => {
                self.audit(
                    AuditEvent::new("backup.export", "ok")
                        .actor(who.label())
                        .detail(format!("{} secrets", file.secrets)),
                );
                Response::ok(&ExportBackupResult { backup: file })
            }
            Ok(Err(e)) => err(e),
            Err(e) => Response::err(ErrorCode::Internal, e.to_string()),
        }
    }

    pub(crate) async fn import_backup(
        &self,
        file: backup::BackupFile,
        passphrase: Zeroizing<String>,
        overwrite: bool,
        who: &Requester,
    ) -> Response {
        let Ok(_one_at_a_time) = self.importing.try_lock() else {
            return Response::err(ErrorCode::Invalid, "another backup import is running");
        };
        // Decrypt and validate before asking the user anything.
        let opened = tokio::task::spawn_blocking(move || backup::open(&file, &passphrase)).await;
        let records = match opened {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return err(e),
            Err(e) => return Response::err(ErrorCode::Internal, e.to_string()),
        };
        let plan = match self.vault().plan_import(&records, overwrite) {
            Ok(p) => p,
            Err(e) => return err(e),
        };
        // Always ask, even when nothing would change: answering "nothing to
        // do" without a prompt would tell the caller its guessed values match.
        let mut details = vec![];
        if !plan.added.is_empty() {
            details.push(format!("Add: {}", plan.added.join(", ")));
        }
        if !plan.updated.is_empty() {
            details.push(format!(
                "Replace with the backup's version: {}",
                plan.updated.join(", ")
            ));
        }
        if !plan.skipped.is_empty() {
            details.push(format!("Keep as is: {}", plan.skipped.join(", ")));
        }
        let n = plan.added.len() + plan.updated.len();
        let title = format!("Restore {n} secrets from a backup");
        let ask = Ask::new("import_backup", title, details, &[]);
        if let Err(r) = self.approve(ask, who).await {
            return r;
        }
        let res = self
            .vault_mut()
            .import(records, overwrite, self.config.home.as_deref());
        match res {
            Ok(report) => {
                self.audit(
                    AuditEvent::new("backup.import", "ok")
                        .actor(who.label())
                        .detail(format!(
                            "added={} replaced={} kept={}",
                            report.added.join(","),
                            report.updated.join(","),
                            report.skipped.join(",")
                        )),
                );
                Response::ok(&report)
            }
            Err(e) => err(e),
        }
    }
}
