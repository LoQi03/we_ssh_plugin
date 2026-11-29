# SSH plugin for WorkflowEngine

Adds an **SSH Command** element (`ssh-run-command`) to WorkflowEngine: it connects to a server over SSH, checks the
server's host key against a pinned fingerprint, logs in with a private key or a password, runs one command and
returns its output and exit code. Built on [SSH.NET](https://github.com/sshnet/SSH.NET).

| | |
| --- | --- |
| Plugin id | `ssh` |
| Element types | `ssh-run-command` |
| Plugin SDK | `WorkflowEngine.Abstraction` 1.1.0 (works on hosts with SDK 1.1.0 or newer) |

> **Read [Security](#security) before you enable this plugin.** A workflow step that can run shell commands on
> your servers is as powerful as the account it logs in with.

## Use it in a workflow

1. **Create a dedicated account** on the server for automation, with only the rights it needs (see
   [Security](#security)). Prefer key authentication:
   ```bash
   ssh-keygen -t ed25519 -N '' -C workflowengine -f we_ssh_key        # on your machine
   # append we_ssh_key.pub to ~deploy/.ssh/authorized_keys on the server
   ```
2. **Get the server's host key fingerprint.** On the server itself (the trustworthy way):
   ```bash
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   # 256 SHA256:xaZywra4PqWj0nvmap81pjnddPHAQcyETyzzzq5h9K8 root@server (ED25519)
   ```
   or over the network (then compare it with what an admin of the server tells you):
   `ssh-keyscan -p 22 server.example.com | ssh-keygen -lf -`
3. **Store the secrets** in WorkflowEngine: *Tenant settings > Environment variables*, add `SshPrivateKey` with
   the whole private key (`-----BEGIN OPENSSH PRIVATE KEY----- ... -----END OPENSSH PRIVATE KEY-----`) and mark it
   **secret**. For password login add `SshPassword` instead. A passphrase for an encrypted key goes into its own
   secret variable too (e.g. `SshKeyPassphrase`).
4. Enable the plugin for the tenant (*Tenant settings > Plugins*), drop **SSH Command** onto the canvas, fill in
   *Host*, *Username*, paste the fingerprint into *Host Key Fingerprint* and write the *Command*.

Every text field accepts the usual placeholders: `{{variables.x}}`, `{{inputs.x}}` / `{{prev.x}}`,
`{{nodes.<id>.x}}`, `{{env.Name}}`, `{{properties.Name}}`.

| Field | Meaning |
| --- | --- |
| Host | Host name or IP address (no `user@`, port or `ssh://`). |
| Port | Default 22. |
| Username | The account to log in as. |
| Authentication | `privateKey` (default) or `password`. |
| Private Key | Default `{{env.SshPrivateKey}}`. OpenSSH, PEM (RSA/EC/DSA) or PuTTY `.ppk` format. A key stored on one line with `\n` in place of the line breaks, or base64-encoded as a whole, is accepted too. |
| Key Passphrase | For an encrypted key, e.g. `{{env.SshKeyPassphrase}}`. |
| Password | Default `{{env.SshPassword}}`. Password and keyboard-interactive (PAM) logins are both tried. |
| Host Key Fingerprint | **Required** unless verification is skipped. `SHA256:...` as printed by `ssh-keygen -lf` (a whole `ssh-keygen -lf` line can be pasted), or `MD5:aa:bb:...`. Several fingerprints (one per line) are allowed, e.g. during a key rotation or for servers behind one name. |
| Skip Host Key Verification | Accepts any host key. **Insecure**, see below. Off by default. |
| Command | The command line, run by the account's login shell on the server (`bash -c`-like for `sh`/`bash` users). Several lines and `&&` / `;` chains are fine. |
| Placeholder Values in Command | `quoted` (default): every placeholder in the command is inserted as one single-quoted shell word, see [Command injection](#command-injection). `raw`: inserted as-is. |
| Fail Step on Non-Zero Exit Code | On (default): exit code other than 0 fails the step. Off: the step succeeds and the next node can branch on `{{prev.exitCode}}` / `{{prev.success}}`. A timeout always fails the step. |
| Trim Trailing Whitespace from Output | On (default): the final newline(s) are removed from `stdout` and `stderr`, so `{{prev.stdout}}` can be used directly. |
| Connect Timeout (ms) | TCP connect + key exchange + login, 1000-120000, default 15000. |
| Command Timeout (ms) | 1000-3600000 (1 hour), default 60000. When it passes, the command is sent SIGTERM and the step fails. |
| Max Output per Stream (KB) | 1-10240, default 1024. Output beyond the limit is read and dropped (`truncated` = true). |

Outputs:

| Output | |
| --- | --- |
| `stdout`, `stderr` | What the command wrote (secrets redacted, cut at the limit). |
| `exitCode` | The exit status; -1 when the server sent none (killed by a signal, timed out). |
| `success` | `true` when the exit code is 0. |
| `exitSignal` | The signal that ended the command (e.g. `TERM`), if any. |
| `timedOut`, `truncated` | See above. |
| `hostKeyFingerprint` | `SHA256:...` of the key the server presented. Also set when verification fails. |
| `durationMs` | Connect plus run time. |

Examples:

```bash
# Deploy a branch that came from a webhook; {{inputs.branch}} is quoted, so it can't break out.
cd /srv/app && git fetch --quiet && git checkout {{inputs.branch}} && ./deploy.sh

# Check disk space; branch on {{prev.stdout}} in the next node.
df --output=pcent / | tail -1 | tr -dc '0-9'
```

One connection is opened per step and closed after the command. Nothing is sent to the command's standard input
and there is no pseudo-terminal, so a command that reads input or asks a question (e.g. `sudo` with a password
prompt) waits until the timeout: use `sudo -n` with a narrowly scoped `sudoers` rule, and redirect input
(`< /dev/null`) for tools that read it.

## Security

This element runs commands on your servers with the rights of the configured account. Anyone who can **edit a
workflow** in the tenant can change the command, so treat edit access to workflows that use it like shell access to
the server. Specifically:

- **Use a dedicated, least-privileged account.** Not `root`. Restrict what the key can do on the server, e.g. in
  `authorized_keys`: `from="<WorkflowEngine IP>",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 AAAA...`,
  or even `command="/usr/local/bin/allowed-script"` to allow only one script. For `sudo`, allow specific commands
  with `NOPASSWD` only.
- **Host key pinning is on by default and required.** Without it, anyone who can intercept or redirect the
  connection (DNS, ARP, a compromised router) can pose as the server, receive the password, and see or change
  the commands and their output. With *Skip Host Key Verification* on, every run logs a warning with the key the
  server presented. Use it only in a lab, and pin the fingerprint before production. When a server's key really
  changes, the step fails with the new fingerprint in the error: verify it on the server before you paste it.
- **Secrets only from secret environment variables.** The password, private key and passphrase should be
  `{{env.Name}}` references to variables marked secret. A value typed directly into the field is stored in the
  workflow in plain text, and the step logs a warning about it.
- **Secrets are redacted.** The password, the passphrase, the private key (and each line of it), and the value
  of every `{{env.X}}` placeholder used in the *Command* are replaced with `***` in the run console, in error
  messages and in `stdout` / `stderr`. Values shorter than 4 characters are not redacted. The resolved command
  line itself is never logged: the console shows the command as written in the workflow, with its placeholders.
  Redaction is a safety net, not a guarantee: a command that transforms a secret (`base64`, `rev`) prints it in a
  form that is not recognised.
- **Network.** The host name is resolved once and every address it resolves to is checked; the connection then
  goes to that address (no second lookup). Loopback (the WorkflowEngine server itself), link-local
  (`169.254.0.0/16`, where cloud metadata services live), multicast, broadcast and unspecified addresses are refused.
  Private networks (`10.x`, `172.16-31.x`, `192.168.x`, `fd00::/8`) are **allowed**, because internal servers
  are the usual target: if the WorkflowEngine host can reach servers that tenants must not, restrict that with a
  firewall on the WorkflowEngine host.
- **Limits.** Connect and command timeouts, a per-stream output cap (default 1 MB, max 10 MB), and a 64 KB command
  length limit keep a run from hanging or exhausting memory.

### Command injection

Values from placeholders often come from outside: a webhook body, an HTTP response, a form. Put into a shell
command as text, a value like `main; rm -rf ~` would run a second command. That is why, by default (`quoted`),
**each placeholder in the Command is replaced with its value in single quotes**, which every POSIX shell (sh, bash,
dash, zsh, ash) reads as one literal word, with nothing expanded:

| Command | `{{inputs.branch}}` | What runs |
| --- | --- | --- |
| `git checkout {{inputs.branch}}` | `main; rm -rf ~` | `git checkout 'main; rm -rf ~'` (one argument, no second command) |

Consequences:

- **Don't put quotes around placeholders yourself**: `echo "{{inputs.x}}"` becomes `echo "'value'"` and prints
  the quotes. Write `echo {{inputs.x}}`.
- A placeholder always becomes exactly one argument. To pass a list, loop in the shell (`for f in {{inputs.files}}`
  passes one word), or pass the list as one argument and split it in a script on the server.
- The quoting is for POSIX shells. If the account's shell is `cmd.exe` or PowerShell (Windows OpenSSH), or `fish`,
  the quotes mean something else there: use `raw` mode and validate values yourself.
- `raw` mode inserts values as they are. It is meant for values you control (e.g. workflow properties). The
  step logs a warning naming each placeholder whose value contains shell special characters. Never use `raw` with
  data from webhooks, HTTP responses or users.

Values containing a NUL character are refused in both modes.

## Build

Needs the .NET 10 SDK and read access to the `WorkflowEngine.Abstraction` package on GitHub Packages (see
`nuget.config`):

```bash
export GITHUB_USER=<your GitHub username>
export GITHUB_TOKEN=<PAT (classic) with read:packages>
dotnet test WeSshPlugin.slnx
dotnet publish src/WeSshPlugin -c Release -o out/ssh
```

`out/ssh` is the complete plugin folder: `plugin.json`, `WeSshPlugin.dll`, `icon.svg` and the SSH.NET
dependencies (`Renci.SshNet.dll`, `BouncyCastle.Cryptography.dll`, `Microsoft.Extensions.*.Abstractions.dll`; the
host loads each plugin in its own load context, so these don't clash with the host's copies). Copy it to the
host's `plugins/` folder and restart, or pack it with the `wfe-plugin` global tool:

```bash
wfe-plugin pack out/ssh -o artifacts --readme README.md --changelog CHANGELOG.md   # artifacts/ssh.1.0.0.wfplugin
wfe-plugin verify artifacts/ssh.1.0.0.wfplugin
```

The unit tests use a fake `ISshConnector`, so they need no SSH server. The SSH.NET-based `SshNetConnector` was
also checked by hand against OpenSSH 9.6 (password, ed25519 key, encrypted RSA key, host key mismatch, timeout,
output cap, connection refused).

## Release

`.github/workflows/plugin.yml` builds, tests, packs and verifies on every push and pull request, and uploads the
`.wfplugin` as a build artifact. To publish:

1. Bump `<Version>` in `src/WeSshPlugin/WeSshPlugin.csproj` and add a `CHANGELOG.md` entry.
2. Tag the merged commit: `git tag v1.0.0 && git push origin v1.0.0`.

Repository settings it needs (*Settings > Secrets and variables > Actions*):

| Name | Kind | Value |
| --- | --- | --- |
| `WFE_TOKEN` | secret | PAT (classic) with `read:packages` and `repo`: restores the SDK and builds the `wfe-plugin` tool from `LoQi03/workflow-engine` (the tool is not on a package feed yet). |
| `WFE_PLUGIN_API_KEY` | secret | Publisher key (`wfp_...`) from the plugin server, with a scope that covers `ssh`. |
| `WFE_PLUGIN_SOURCE` | variable | Plugin server URL, e.g. `https://plugins.example.com`. |

Published versions are immutable: pushing an existing version fails with 409.

## License

MIT
