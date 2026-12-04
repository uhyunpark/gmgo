//! Unix-socket server for the CLI (JSON lines, see `gmgo_core::proto`).
//!
//! The socket is created 0600 inside the 0700 `~/.gmgo`, and every peer's
//! uid is checked, so only the owning user can connect. *Which* of the user's
//! processes may do sensitive things is decided per request by the approver.

use std::path::Path;
use std::sync::Arc;

use gmgo_core::proto::{ErrorCode, Request, Response};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::approval::{AgentInfo, Requester};
use crate::state::Daemon;

const MAX_LINE: usize = 1024 * 1024;

pub async fn bind(path: &Path) -> anyhow::Result<UnixListener> {
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            anyhow::bail!(
                "another gmgo daemon is already listening on {}",
                path.display()
            );
        }
        std::fs::remove_file(path)?;
    }
    let l = UnixListener::bind(path)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

pub async fn serve(
    d: Arc<Daemon>,
    listener: UnixListener,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) {
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let d = d.clone();
                    // A client that hangs up mid-request is nothing to report.
                    tokio::spawn(async move {
                        let _ = connection(d, stream).await;
                    });
                }
                Err(e) => tracing::warn!("ipc accept failed: {e}"),
            }
        }
    }
}

async fn requester(stream: &UnixStream) -> Result<Requester, String> {
    let cred = stream
        .peer_cred()
        .map_err(|e| format!("cannot read peer credentials: {e}"))?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    if cred.uid() != me {
        return Err(format!("peer uid {} is not the daemon owner", cred.uid()));
    }
    let pid = cred.pid().and_then(|p| u32::try_from(p).ok());
    let info = tokio::task::spawn_blocking(move || {
        let command = pid.and_then(gmgo_platform::describe_process);
        let parent = pid
            .and_then(gmgo_platform::parent_pid)
            .and_then(gmgo_platform::describe_process);
        let agent = pid.and_then(gmgo_platform::find_agent).map(|p| AgentInfo {
            pid: p.pid,
            started: p.started,
            command: p.command,
        });
        (command, parent, agent)
    })
    .await
    .unwrap_or((None, None, None));
    Ok(Requester::Process {
        pid,
        command: info.0,
        parent: info.1,
        agent: info.2,
    })
}

async fn connection(d: Arc<Daemon>, stream: UnixStream) -> std::io::Result<()> {
    let who = match requester(&stream).await {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!("rejected ipc peer: {e}");
            return Ok(());
        }
    };
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    loop {
        line.clear();
        let n = (&mut reader)
            .take(MAX_LINE as u64 + 1)
            .read_line(&mut line)
            .await?;
        if n == 0 {
            return Ok(());
        }
        let resp = if n > MAX_LINE {
            Response::err(ErrorCode::Invalid, "request too large")
        } else {
            match serde_json::from_str::<Request>(line.trim_end()) {
                Ok(req) => {
                    // If the caller goes away while we wait (e.g. for an
                    // approval), drop the request so the popup disappears.
                    let fut = d.handle(req, who.clone());
                    tokio::pin!(fut);
                    let mut peer_sent_more = false;
                    loop {
                        tokio::select! {
                            r = &mut fut => break r,
                            buf = reader.fill_buf(), if !peer_sent_more => match buf {
                                Ok([]) => return Ok(()),
                                Ok(_) => peer_sent_more = true,
                                Err(e) => return Err(e),
                            },
                        }
                    }
                }
                Err(e) => Response::err(ErrorCode::Invalid, format!("bad request: {e}")),
            }
        };
        let mut out = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
        out.push(b'\n');
        w.write_all(&out).await?;
        if n > MAX_LINE {
            return Ok(());
        }
    }
}
