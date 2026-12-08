# CLI reference

`gmgo <command> --help` has the details. ✅ means the command asks for approval.

| Command | | What it does |
|---|---|---|
| `gmgo secret add NAME` | | Store an API key, or a password with `--plain` |
| `gmgo secret ls` | | List names, accounts, projects and expiry, never values |
| `gmgo secret edit NAME` | ✅ | Change a secret's details |
| `gmgo secret rotate NAME` | ✅ | Replace the value |
| `gmgo secret show NAME` | ✅ | Print the value |
| `gmgo secret rm NAME` | ✅ | Delete (kept 30 days in the app's Recently deleted) |
| `gmgo run -e VAR=NAME -- cmd` | ✅ | Run a command with a secret's value in its environment |
| `gmgo run -p NAME -- cmd` | ✅ | Run a command with a proxy token for an API key |
| `gmgo token issue -s NAME` | ✅ | Issue a proxy token |
| `gmgo token ls` / `revoke ID` | | List or revoke tokens |
| `gmgo backup import FILE` | ✅ | Restore a backup |
| `gmgo approvals` | | Remembered approvals and waiting requests |
| `gmgo agents [connect]` | | The coding agents on this Mac, and connecting gmgo to them |
| `gmgo lock` | | End the work session |
| `gmgo audit [--verify]` | | Show the log, or check that nobody edited it |
| `gmgo status` | | Whether gmgo is running |
| `gmgo mcp` | | The MCP server agents run |
| `gmgo daemon` | | Run gmgo without the app |

`GMGO_HOME` moves `~/.gmgo`, and `GMGO_PORT` the proxy's port (7171).
