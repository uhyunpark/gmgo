# Architecture

One process, the daemon, holds the unlocked vault. It runs inside the app, or alone as
`gmgo daemon`, and has two local doors:

- `http://127.0.0.1:7171/<secret>/<host>/…`: the proxy, for agents with a `gmgo_` token.
- `~/.gmgo/gmgo.sock`: the socket, for the CLI and the MCP server. Sensitive requests wait for an
  approval in the app.

The vault (`~/.gmgo/vault.json`) is encrypted, with its key in the macOS Keychain. The activity log
is `~/.gmgo/audit.log`.

## A proxied call

```text
agent ──GET 127.0.0.1:7171/openai/api.openai.com/v1/models──▶ proxy
          Authorization: Bearer gmgo_…
proxy:  check the token  →  put the real key in  →  send to https://api.openai.com/v1/models
        stream the answer back with the key blanked out, and log the call
```

The name in the path is the one the agent asked for. If the person gave another key in the prompt,
the token maps that name to it, and the call carries the key given.

## A run

```text
gmgo run --env PGPASSWORD=db-pass -- psql …
  CLI ──▶ daemon ──▶ approval in the app ──▶ CLI starts psql with the value, then exits
```

The socket carries one JSON object per line; the messages are in `crates/gmgo-core/src/proto.rs`.
