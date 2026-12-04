//! Blocking client for the daemon socket.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use gmgo_core::proto::{ErrorCode, Request, Response};
use serde::de::DeserializeOwned;

pub struct Client {
    path: PathBuf,
}

impl Client {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn call_value(&self, req: &Request) -> Result<serde_json::Value> {
        self.call(req)
    }

    pub fn call<T: DeserializeOwned>(&self, req: &Request) -> Result<T> {
        let mut s = UnixStream::connect(&self.path).map_err(|e| {
            anyhow!(
                "cannot reach the gmgo daemon at {} ({e}).\nStart the gmgo app, or run `gmgo daemon` in another terminal.",
                self.path.display()
            )
        })?;
        let mut line = serde_json::to_vec(req)?;
        line.push(b'\n');
        s.write_all(&line)?;
        let mut out = String::new();
        BufReader::new(s)
            .read_line(&mut out)
            .context("reading daemon response")?;
        if out.is_empty() {
            return Err(anyhow!("daemon closed the connection"));
        }
        let resp: Response = serde_json::from_str(&out).context("decoding daemon response")?;
        resp.into_result().map_err(|(code, msg)| match code {
            ErrorCode::Denied => anyhow!("denied: {msg}"),
            ErrorCode::Pending => anyhow::Error::new(Pending(msg)),
            _ => anyhow!("{msg}"),
        })
    }
}

/// The request waits in gmgo's queue for the user; send it again later.
/// `gmgo` exits with [`Pending::EXIT_CODE`] so scripts and agents can tell.
#[derive(Debug)]
pub struct Pending(pub String);

impl Pending {
    /// EX_TEMPFAIL: "temporary failure, try again later".
    pub const EXIT_CODE: i32 = 75;
}

impl std::fmt::Display for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Pending {}
