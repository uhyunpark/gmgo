//! `gmgo annotate`: agent-safe details (see `gmgo_core::annotate`).

use anyhow::{anyhow, bail, Result};
use gmgo_core::annotate;
use gmgo_core::proto::*;

use crate::cli::AnnotateArgs;
use crate::client::Client;

pub(crate) fn annotate_cmd(client: &Client, a: AnnotateArgs) -> Result<()> {
    let AnnotateArgs {
        name,
        projects,
        remove_projects,
        tags,
        untags,
        account,
        expires,
        json,
    } = a;
    let expires_at = match expires.as_deref() {
        None => None,
        Some(d) => Some(
            gmgo_core::time::parse_date(d)
                .ok_or_else(|| anyhow!("--expires must look like 2027-01-31"))?,
        ),
    };
    let annotation = annotate::Annotation {
        account,
        expires_at,
        add_tags: tags,
        remove_tags: untags,
        add_projects: projects,
        remove_projects,
    };
    if annotation.is_empty() {
        bail!("nothing to record: pass --project, --tag, --account or --expires");
    }
    let r: annotate::AnnotateReport = client.call(&Request::AnnotateSecret { name, annotation })?;
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        for a in &r.applied {
            println!("{a}");
        }
        for sk in &r.skipped {
            println!("skipped: {sk}");
        }
    }
    Ok(())
}
