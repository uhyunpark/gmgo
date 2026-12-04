# Using gmgo

## Keys and passwords

A secret is a name and a value. An **API key** is used through gmgo's proxy; anything else (a
database password, a service account's JSON) is a **password**, handed to one command you approve.
An API key goes to a command the same way when the command needs the key itself, such as
`wrangler secret put` uploading it to Cloudflare.

Tell an agent which key to use, by its name or its project's; it asks you when unsure. Each call it
makes names the API's host after the key (`127.0.0.1:7171/openai/api.openai.com/v1/models`), and
gmgo puts the key in.

**Import from project** brings in the keys from a project's `.env` files. You review each value,
masked, before anything is stored; the files are not changed.

## Agents

**Agent access** connects the coding agents on your Mac with one click; restart them afterwards.
They learn to use gmgo from gmgo itself and never receive a value.

Agents can add projects and tags to a key, or fill in an empty account or expiry. They can't change
what you entered, and the app marks what they added.

## Approvals

- **A token or a command:** *Once*, *1 day* or *Always* (until Lock). A remembered approval covers
  the same agent asking for the same keys again.
- **Copy and reveal in the app:** one Touch ID lasts 10 minutes.
- **A request while you're away** waits up to 12 hours in **Agent access**.
- **Allow all…** in **Agent access** approves every token and command for 1, 4 or 8 hours, so agents
  left working don't stop to ask. Copy, reveal and changes still ask. The tokens it gave end with it,
  and **Agent access** then lists what it let through. A locked screen doesn't end it, and ends
  agents' sessions only after it; Lock ends it.
- **Lock** forgets remembered approvals, ends Allow all and ends the agents' tokens.

## Quick access

**⌘⌥G** searches from anywhere; **Enter** copies. The clipboard clears itself after 30 seconds.

## Backups

Save a backup, locked with a passphrase, and restore it in **Settings** or with
`gmgo backup import FILE`.
