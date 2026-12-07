<p align="center">
  <img src="app/src-tauri/icons/128x128@2x.png" width="88" height="88" alt="gmgo app icon" />
</p>

<h1 align="center">gmgo</h1>

<p align="center">A local secret vault for you and your agents.</p>

<p align="center">
  <a href="#install"><strong>Install</strong></a> ·
  <a href="docs/guide.md">Guide</a> ·
  <a href="docs/cli.md">CLI</a> ·
  <a href="docs/SECURITY.md">Security</a>
</p>

gmgo is a vault for the API keys and passwords you use while building with coding agents. It runs
on your Mac, with no account, no server and no subscription.

Agents use your keys through gmgo, after you approve. An API call goes through a local proxy that
adds the key, so the agent only ever holds a short-lived token. A password goes to the one command
you approved. Either way, the agent never needs the value itself: not in its prompt, its transcript
or a `.env` file.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/approve-dark.png" />
  <img src="docs/images/approve-light.png" alt="An agent asks for a proxy token for openai, and gmgo asks you to allow it once, for a day or always" />
</picture>

## What you get

- **API keys stay behind a proxy.** An agent gets a `gmgo_` token; the proxy puts the real key in
  and blanks it out of anything the API sends back.
- **Passwords go to one approved command,** and to nothing else. So does a key a command uploads.
- **One decision per task.** The popup names the agent and what it wants to run. Allow it once or
  for a set time, and confirm with Touch ID.
- **Nothing to teach your agents.** One click connects gmgo to Claude Code, Codex, Cursor and the
  other agents on your Mac. They see your keys' names, never the values.
- **A vault you use yourself.** ⌘⌥G searches from anywhere and copies; the clipboard clears itself.
  gmgo warns before a key expires and shows the projects that use each key.
- **A record of everything.** Every approval, token, API call and run is logged on your Mac, without
  values.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/secrets-dark.png" />
  <img src="docs/images/secrets-light.png" alt="The Secrets list: each key with its account, its projects and when it expires" />
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/agents-dark.png" />
  <img src="docs/images/agents-light.png" alt="Agent access: the connected agents, who holds a token, and Allow all on for the next hours" />
</picture>

## How it works

```mermaid
%%{init: {'sequence': {'mirrorActors': false}}}%%
sequenceDiagram
    autonumber
    participant Agent
    participant gmgo
    participant You
    participant API as api.openai.com
    Agent->>gmgo: Ask for "openai", saying why
    gmgo->>You: Allow claude a token for openai?
    You-->>gmgo: Allow, with Touch ID
    gmgo-->>Agent: gmgo_ token
    Agent->>gmgo: Call 127.0.0.1:7171/openai/… with the token
    gmgo->>API: The same call, with the real key
    API-->>gmgo: Response
    gmgo-->>Agent: Response, the key blanked out
```

1. The agent lists your keys by name through gmgo's MCP server and asks for one, saying why.
2. You see who asks and for what, and allow or deny.
3. The agent gets a token that works only through gmgo on this Mac, and only until it expires or is
   revoked. For a password, its command gets the value and the agent gets the command's output.

[Architecture](docs/ARCHITECTURE.md) has the request flows.

## Install

gmgo runs on macOS 12 or later. With Rust 1.90 or later and [bun](https://bun.sh):

```sh
bun install
bun run app:build    # gmgo.app and a .dmg
bun run check        # every check CI runs, before a pull request
```

## Quick start

1. Open gmgo and add a key with **New secret**, or bring in your projects' keys with **Import from
   project**.
2. Open **Agent access** and choose **Connect all**. Then restart your agents.
3. Ask an agent to do something that needs the key, and approve the popup.

## What gmgo doesn't do

gmgo keeps keys out of agents' context and files. It is not a sandbox. A command you approve can
misuse the value it is given, and a program running as you can do what you can do. Read
[the security model](docs/SECURITY.md) before you rely on gmgo.

## License

gmgo's source is public under the [PolyForm Noncommercial License 1.0.0](LICENSE): free for personal
and other noncommercial use. Using it for work needs a commercial license, which isn't on sale yet.
The fonts and icons it includes keep their own licenses ([notices](THIRD_PARTY_NOTICES.md)).
