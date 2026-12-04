//! `gmgo run`: a command with secrets injected after approval.

use std::collections::BTreeMap;
use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, ErrorKind, IsTerminal, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use anyhow::{anyhow, Context, Result};
use gmgo_core::proto::*;
use gmgo_daemon::scrub::Scrubber;
use gmgo_daemon::state::{parse_env_binding, parse_file_binding};
use zeroize::Zeroizing;

use crate::cli::*;
use crate::client::Client;
use crate::token::{parse_rules, parse_ttl};

#[allow(
    clippy::exit,
    reason = "gmgo run exits with the child's status, once the values holding a secret are dropped"
)]
pub(crate) fn run_cmd(client: &Client, a: RunArgs) -> Result<()> {
    let env: Vec<EnvBinding> = a.env.iter().map(|s| parse_env_binding(s)).collect();
    let files: Vec<EnvBinding> = a.file.iter().map(|s| parse_file_binding(s)).collect();
    let ttl_secs = parse_ttl(&a.ttl)?;
    let rules = parse_rules(&a.allow)?;
    let PrepareRunResult {
        env: values,
        files: file_values,
        mask,
        token_id,
        by_agent,
    } = client.call(&Request::PrepareRun {
        env: env.clone(),
        files: files.clone(),
        proxy: a.proxy,
        command: a.command.clone(),
        ttl_secs,
        rules,
        cwd: crate::folder::here(),
        address: a.upstream.map(|upstream| ApiAddress {
            upstream,
            header: None,
        }),
    })?;
    let mut token = RunToken {
        client,
        id: token_id,
    };

    // The secret values (not the proxy token, which the agent may see). A
    // templated variable is masked by the values inside it, so the text
    // around them (a host, a user name) still reads.
    let plain = |b: &&EnvBinding| b.template.is_none();
    let needles: Vec<Zeroizing<Vec<u8>>> = env
        .iter()
        .filter(plain)
        .filter_map(|b| values.get(&b.var))
        .chain(
            files
                .iter()
                .filter(plain)
                .filter_map(|b| file_values.get(&b.var)),
        )
        .chain(&mask)
        .map(|v| Zeroizing::new(v.trim().as_bytes().to_vec()))
        .collect();
    drop(mask);
    // A terminal means a person is watching, and interactive programs need
    // the terminal itself; pipes capture output, so scrub that. An agent's
    // terminal is a pseudo-terminal it reads: scrub that too.
    let scrub = !Scrubber::new(needles.iter().cloned()).is_empty();
    let scrub_out = scrub && (by_agent || !io::stdout().is_terminal());
    let scrub_err = scrub && (by_agent || !io::stderr().is_terminal());

    let key_files = KeyFiles::serve(&files, file_values)?;
    let mut cmd = std::process::Command::new(&a.command[0]);
    cmd.args(&a.command[1..]);
    for (k, v) in &values {
        cmd.env(k, v.as_str());
    }
    for (var, path) in &key_files.paths {
        cmd.env(var, path);
    }
    if scrub_out {
        cmd.stdout(Stdio::piped());
    }
    if scrub_err {
        cmd.stderr(Stdio::piped());
    }
    let spawned = cmd.spawn();
    drop(values);

    let status = match spawned {
        Ok(mut child) => {
            // Let Ctrl-C reach the child only, so gmgo survives to revoke the token.
            // SAFETY: setting a signal disposition to SIG_IGN is always sound.
            unsafe {
                libc::signal(libc::SIGINT, libc::SIG_IGN);
                libc::signal(libc::SIGQUIT, libc::SIG_IGN);
            }
            let pumps = [
                child.stdout.take().map(|r| pump(r, io::stdout(), &needles)),
                child.stderr.take().map(|r| pump(r, io::stderr(), &needles)),
            ];
            let status = child.wait();
            for p in pumps.into_iter().flatten() {
                let _ = p.join();
            }
            status.map_err(anyhow::Error::from)
        }
        Err(e) => Err(anyhow!("cannot start {:?}: {e}", a.command[0])),
    };
    drop(key_files);
    drop(needles);

    // Here, not when `token` drops: exit() below runs no destructors.
    token.revoke();

    let status = status?;
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            std::process::exit(128 + sig);
        }
    }
    std::process::exit(status.code().unwrap_or(1));
}

/// The run's proxy token, revoked on every way out of `gmgo run`, an error
/// before the command started included.
struct RunToken<'a> {
    client: &'a Client,
    id: Option<String>,
}

impl RunToken<'_> {
    fn revoke(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        let req = Request::RevokeToken { id: id.clone() };
        if let Err(e) = self.client.call::<serde_json::Value>(&req) {
            eprintln!("gmgo: warning: could not revoke run token {id}: {e:#}");
        }
    }
}

impl Drop for RunToken<'_> {
    fn drop(&mut self) {
        self.revoke();
    }
}

fn pump(
    from: impl Read + Send + 'static,
    to: impl Write + Send + 'static,
    needles: &[Zeroizing<Vec<u8>>],
) -> JoinHandle<()> {
    let scrubber = Scrubber::new(needles.iter().cloned());
    std::thread::spawn(move || {
        let _ = copy_scrubbed(from, to, scrubber);
    })
}

/// Copy a child's output, replacing the secret values in it. Stops when the
/// other end is closed (`gmgo run … | head`), so the child then sees a
/// closed pipe as it would without gmgo in between.
fn copy_scrubbed(mut from: impl Read, mut to: impl Write, mut s: Scrubber) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        to.write_all(&s.push(&buf[..n]))?;
        to.flush()?;
    }
    to.write_all(&s.finish())?;
    to.flush()
}

/// `--file` values, each served through a named pipe in a private directory
/// while the command runs. Nothing reaches the disk: a pipe has no contents
/// of its own. Every open reads the whole value, because a program may read
/// its key file more than once (to check an argument, then to use it).
struct KeyFiles {
    dir: Option<PathBuf>,
    paths: Vec<(String, PathBuf)>,
    stop: Arc<AtomicBool>,
}

impl KeyFiles {
    fn serve(
        bindings: &[EnvBinding],
        mut values: BTreeMap<String, Zeroizing<String>>,
    ) -> Result<Self> {
        let mut me = Self {
            dir: None,
            paths: Vec::new(),
            stop: Arc::new(AtomicBool::new(false)),
        };
        if bindings.is_empty() {
            return Ok(me);
        }
        let dir = private_dir()?;
        me.dir = Some(dir.clone());
        for b in bindings {
            let value = values
                .remove(&b.var)
                .ok_or_else(|| anyhow!("the daemon sent no value for ${}", b.var))?;
            // The variable, not the secret: one secret may go to two variables.
            let path = dir.join(&b.var);
            mkfifo(&path).with_context(|| format!("cannot create {}", path.display()))?;
            let (p, stop) = (path.clone(), me.stop.clone());
            std::thread::spawn(move || serve_fifo(&p, value.as_bytes(), &stop));
            me.paths.push((b.var.clone(), path));
        }
        Ok(me)
    }
}

impl Drop for KeyFiles {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn serve_fifo(path: &Path, value: &[u8], stop: &AtomicBool) {
    let next = path.with_extension("next");
    loop {
        // Blocks until the command opens the file.
        let Ok(mut f) = OpenOptions::new().write(true).open(path) else {
            return;
        };
        if stop.load(Ordering::SeqCst) {
            return;
        }
        // Swap in a fresh pipe before writing. Reopening this one while the
        // reader still holds it would append a second copy to its read.
        let renewed = mkfifo(&next).and_then(|()| std::fs::rename(&next, path));
        let _ = f.write_all(value);
        drop(f);
        if renewed.is_err() {
            return;
        }
    }
}

fn private_dir() -> Result<PathBuf> {
    let base = std::env::temp_dir();
    for attempt in 0..16u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir = base.join(format!(
            "gmgo-run-{}-{nanos:x}{attempt}",
            std::process::id()
        ));
        // `create` fails on anything already there, so another user cannot
        // plant a directory or link in a shared temp dir for us to use.
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).context("cannot create a private directory for --file"),
        }
    }
    Err(anyhow!("cannot create a private directory for --file"))
}

fn mkfifo(path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(ErrorKind::InvalidInput))?;
    // SAFETY: `c` is a valid NUL-terminated string that outlives the call.
    if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn needles(v: &[&str]) -> Scrubber {
        Scrubber::new(v.iter().map(|n| Zeroizing::new(n.as_bytes().to_vec())))
    }

    #[test]
    fn output_is_scrubbed() {
        let mut out = Vec::new();
        let input = io::Cursor::new(b"key is [12,34,56,78] ok\n".to_vec());
        copy_scrubbed(input, &mut out, needles(&["[12,34,56,78]"])).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "key is [REDACTED-by-gmgo] ok\n"
        );
    }

    #[test]
    fn key_file_reads_whole_value_every_time() {
        let b = EnvBinding {
            var: "KEYPAIR".into(),
            secret: "solana".into(),
            template: None,
        };
        let values = BTreeMap::from([("KEYPAIR".to_string(), Zeroizing::new("[1,2,3]".into()))]);
        let files = KeyFiles::serve(&[b], values).unwrap();
        let (var, path) = &files.paths[0];
        assert_eq!(var, "KEYPAIR");
        for _ in 0..3 {
            assert_eq!(std::fs::read_to_string(path).unwrap(), "[1,2,3]");
        }
        use std::os::unix::fs::PermissionsExt;
        let dir = files.dir.clone().unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        drop(files);
        assert!(!dir.exists());
    }
}
