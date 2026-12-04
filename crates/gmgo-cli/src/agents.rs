//! `gmgo agents`: register gmgo's MCP server with the agents on this machine.

use anyhow::{anyhow, bail, Result};
use gmgo_platform::agents::{manual_entry, manual_words, AgentStatus, Agents, Search};

use crate::cli::AgentsCmd;

fn agents() -> Result<(Agents, std::path::PathBuf)> {
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .ok_or_else(|| anyhow!("HOME is not set"))?;
    let path = std::env::var_os("PATH");
    let search = Search::new(&home, path.as_deref());
    // This very binary, by full path: an agent started from the Dock may not
    // have the terminal's PATH and would not find a bare `gmgo`.
    let gmgo = std::env::current_exe()?.canonicalize()?;
    Ok((Agents::new(home, search, gmgo.clone()), gmgo))
}

pub(crate) fn agents_cmd(cmd: Option<AgentsCmd>) -> Result<()> {
    let (agents, gmgo) = agents()?;
    match cmd {
        None => {
            let found = agents.scan();
            list(&found);
            if found.iter().any(|a| !a.connected || a.outdated) {
                println!("\nConnect them: gmgo agents connect");
            }
            other_agent_hint(&gmgo);
            Ok(())
        }
        Some(AgentsCmd::Connect { ids }) => {
            let ids = if ids.is_empty() {
                let found = agents.scan();
                if found.is_empty() {
                    println!("No agents found.");
                    other_agent_hint(&gmgo);
                    return Ok(());
                }
                found
                    .into_iter()
                    .filter(|a| (!a.connected || a.outdated) && a.problem.is_none())
                    .map(|a| a.id.to_string())
                    .collect()
            } else {
                ids
            };
            if ids.is_empty() {
                println!("Every agent found already knows gmgo.");
                return Ok(());
            }
            each(&ids, "connected", |id| {
                agents.connect(id)?;
                // Say what changed on this machine, so it can be undone by hand.
                Ok(agents
                    .changed_by(id)
                    .map(|w| format!(" ({w})"))
                    .unwrap_or_default())
            })?;
            println!("Restart each agent, or start a new session in it, to use gmgo.");
            Ok(())
        }
        Some(AgentsCmd::Disconnect { ids }) => each(&ids, "disconnected", |id| {
            agents.disconnect(id).map(|()| String::new())
        }),
    }
}

fn each(ids: &[String], done: &str, f: impl Fn(&str) -> Result<String, String>) -> Result<()> {
    let mut failed = 0;
    for id in ids {
        match f(id) {
            Ok(how) => println!("{id}: {done}{how}"),
            Err(e) => {
                eprintln!("{id}: {e}");
                failed += 1;
            }
        }
    }
    if failed > 0 {
        bail!("{failed} of {} failed", ids.len());
    }
    Ok(())
}

fn list(found: &[AgentStatus]) {
    if found.is_empty() {
        println!("No agents found.");
        return;
    }
    let width = found.iter().map(|a| a.name.len()).max().unwrap_or(0);
    for a in found {
        let state = match (&a.problem, a.connected) {
            (Some(p), _) => format!("can't tell: {p}"),
            (None, true) if a.outdated => "connected to another gmgo: connect again".into(),
            (None, true) => "connected".into(),
            (None, false) => "not connected".into(),
        };
        println!("  {:<width$}  {:<14} {state}", a.name, a.id);
    }
}

fn other_agent_hint(gmgo: &std::path::Path) {
    println!(
        "\nAnother agent? Add this server to its MCP settings:\n  {}\n  ({})",
        manual_entry(gmgo),
        manual_words(gmgo)
    );
}
