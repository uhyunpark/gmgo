//! The gmgo daemon.
//!
//! One process owns the decrypted vault and exposes two local endpoints:
//!
//! * a **reverse proxy** on `127.0.0.1:<port>` – agents call
//!   `http://127.0.0.1:<port>/<secret>/<host>/...` with a `gmgo_...` token;
//!   the proxy checks the token's scope, swaps in the real key and forwards
//!   to the host the call names over HTTPS ([`proxy`]);
//! * a **Unix socket** for the CLI/app ([`ipc`]); sensitive operations wait
//!   for an [`approval::Approver`] (Touch ID on macOS).
//!
//! The Tauri app embeds this crate directly, so "the daemon" is just the app
//! running in the menu bar; `gmgo daemon` runs the same thing headless.

pub mod access;
pub mod approval;
mod away;
mod backups;
mod bind;
mod capture;
mod gate;
mod history;
pub mod import;
pub mod ipc;
pub mod projects;
pub mod proxy;
mod run;
pub mod scrub;
mod secrets;
pub mod state;
mod text;
mod tokens;

pub use approval::{ApprovalRequest, Approver, Decision, Requester};
pub use state::{Config, Daemon};

use std::sync::Arc;

/// Bind the proxy and the socket and serve until `shutdown` resolves.
pub async fn serve(
    daemon: Arc<Daemon>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let tcp = tokio::net::TcpListener::bind(daemon.config().proxy_addr)
        .await
        .map_err(|e| anyhow::anyhow!("cannot listen on {}: {e}", daemon.config().proxy_addr))?;
    let unix = ipc::bind(&daemon.config().paths.socket()).await?;

    let (tx, rx) = tokio::sync::watch::channel(false);
    let proxy = tokio::spawn(proxy::serve(daemon.clone(), tcp, wait_for(rx.clone())));
    let ipc = tokio::spawn(ipc::serve(daemon.clone(), unix, wait_for(rx.clone())));
    let pruner = tokio::spawn({
        let d = daemon.clone();
        let mut rx = rx.clone();
        async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(300));
            let mut runs = tokio::time::interval(std::time::Duration::from_secs(10));
            loop {
                tokio::select! {
                    _ = tick.tick() => d.prune_expired(),
                    _ = runs.tick() => {
                        let d = d.clone();
                        let _ = tokio::task::spawn_blocking(move || d.end_orphaned_tokens()).await;
                    }
                    _ = rx.changed() => break,
                }
            }
        }
    });

    shutdown.await;
    let _ = tx.send(true);
    let _ = tokio::join!(proxy, ipc, pruner);
    let _ = std::fs::remove_file(daemon.config().paths.socket());
    Ok(())
}

async fn wait_for(mut rx: tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}
