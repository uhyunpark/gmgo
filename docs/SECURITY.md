# Security model

Agents run as your user and can read what you can. What they can't do is approve for you: gmgo asks
you in the app, with Touch ID, before it hands out a value or gives new access.

## What gmgo protects

- An agent holds only a `gmgo_` token, never the key. The token works only on this Mac, for the keys
  you allowed, until it expires or you revoke it.
- The key is blanked out of anything an API sends back.
- The vault is encrypted, with its key in the macOS Keychain.
- Every approval, token and call is logged, without values.

## What it doesn't

- A value you approve for a command (a password, or a key it uploads) is that command's to use.
- While Allow all is on, nobody sees the command a value goes to before it runs. The list of what
  it let through comes after.
- "1 day" and "Always" trust a program by its name. Use *Once* when unsure.
- A token works for whoever gets hold of it until it expires.
- For 10 minutes after a Touch ID, anyone at your Mac can copy from the gmgo window.
- A deleted secret and a replaced value stay in the vault, encrypted, for 30 days. **Delete now**
  in Recently deleted removes a deleted one at once.
- Notes, tags, accounts and projects are not secret.
- Known gaps: an old copy of the vault put back brings back what you revoked, and the Keychain gives
  gmgo its key without asking you.

## Reporting

Report a vulnerability privately through the repository's **Security** tab. Anything else goes in an
issue.
