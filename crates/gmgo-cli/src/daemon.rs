//! `gmgo daemon`: run the proxy and socket in the foreground.

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{bail, Result};
use gmgo_core::paths::Paths;
use gmgo_daemon::approval::{self, Approver};

use crate::cli::*;

pub(crate) fn run_daemon(paths: Paths, args: DaemonArgs) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let kind = args.approver.unwrap_or_else(|| {
        if gmgo_platform::authentication_available() {
            ApproverKind::System
        } else if std::io::stdin().is_terminal() {
            ApproverKind::Tty
        } else {
            ApproverKind::Deny
        }
    });
    let keystore = gmgo_platform::default_keystore(&paths);
    if keystore.is_os_protected() && !matches!(kind, ApproverKind::System | ApproverKind::Deny) {
        // With the key in the Keychain, the person answers each prompt in the
        // OS sheet; a terminal or automatic approver would answer for them.
        bail!(
            "with the master key in the {} only the `system` (Touch ID) or `deny` approver is allowed.\n\
             For tests use a throwaway vault: GMGO_KEYSTORE=file GMGO_HOME=/tmp/gmgo-test gmgo daemon ...",
            keystore.describe()
        );
    }
    if matches!(kind, ApproverKind::InsecureAuto)
        && std::env::var("GMGO_ALLOW_INSECURE_AUTO").as_deref() != Ok("1")
    {
        bail!("--approver insecure-auto also requires GMGO_ALLOW_INSECURE_AUTO=1 (tests only)");
    }
    let timeout = std::time::Duration::from_secs(args.approval_timeout);
    let approver: Arc<dyn Approver> = match kind {
        ApproverKind::System => {
            Arc::new(approval::WithTimeout(approval::SystemAuthApprover, timeout))
        }
        ApproverKind::Tty => Arc::new(approval::WithTimeout(approval::TtyApprover::new(), timeout)),
        ApproverKind::Deny => Arc::new(approval::DenyAll),
        ApproverKind::InsecureAuto => {
            eprintln!("WARNING: --approver insecure-auto approves everything; any local process can read your secrets.");
            Arc::new(approval::AutoApprove)
        }
    };

    let mut cfg = gmgo_daemon::Config::new(paths.clone());
    cfg.proxy_addr = SocketAddr::from(([127, 0, 0, 1], args.port));
    cfg.allow_insecure_loopback = args.allow_insecure_loopback;
    let daemon = gmgo_daemon::Daemon::open(cfg, keystore.as_ref(), approver)?;

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        gmgo_daemon::serve(daemon, async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        })
        .await
    })
}
