# Changelog

## Unreleased

- Direct connections: a target with `"connection": "direct"` is logged in to directly (host, `port`, `account`) with
  a password or private key managed by pamssh-mcp, without a PAM gateway. Password, publickey (optionally
  passphrase-protected keys) and keyboard-interactive password prompts are supported; host keys are pinned
  (`hostFingerprint`) or recorded on first use like PAM gateways. `pamServers` is now optional when every target is
  direct.
- Local credential store (`credentials.file`, `credentials.keyStore`): secrets never enter the config file or its
  backups; the config names a random `cred_…` id. Each secret is encrypted with AES-256-GCM (id bound as AAD) under a
  256-bit key kept in the macOS keychain (default on macOS) or a 0600 key file. Unreferenced credentials are removed
  a day after the last config or backup stopped using them.
- Admin UI: connection type per target with fields shown per type, "set password / set private key" dialogs (file
  picker, passphrase), host key scan and pinning for direct targets, credential store status on the overview.
  API: `GET/POST /admin/api/credentials`; saving a draft that refers to a missing credential is refused.
- CLI: `pamssh-mcp credential set <target> (--password | --key <file>) | list | rm <id>`; `targets` / `test` show
  the connection type.
- MCP: `pam_list_targets` returns `connection` (and `port` for direct targets); audit entries of direct targets carry
  `connection: "direct"` and `endpoint` instead of `pam`.

- Tool guidance: `pam_close_session` description, server instructions and the `session` parameter now tell agents
  to keep sessions open and reuse them, and to close one only when the user asks or it is necessary (target at
  `maxSessions`, shell unusable). Idle sessions are still logged out by the server.
- `pamssh-mcp serve start|stop|restart|status`: run the HTTP server in the background and control it. `stop` is
  graceful (SSH sessions are closed first) on every platform and falls back to killing the process after 20 s;
  `restart` reuses the options of the instance it replaced.
- `pamssh-mcp serve install|uninstall`: user-level service that starts at login, no admin rights. macOS: LaunchAgent
  (restarted after a crash, stays down after `serve stop`); Windows: Task Scheduler task with a logon trigger for the
  current user. Once installed, `serve start|restart` go through the service.
- Single instance: only one `serve` may run per user (per config directory). A second one prints the pid and URL of
  the running instance and exits (code 1; `serve start` exits 0). `stdio` mode is not limited.
- Admin web UI at `/admin` on `pamssh-mcp serve`, behind a separate `server.adminToken` (must differ from the MCP
  token): server-side sessions (HttpOnly, SameSite=Strict), CSRF checks, login lockout, strict CSP.
- Manage every config field in forms generated from field metadata with help text, defaults, examples, units,
  restart / env-override badges; live server-side validation (Chinese messages) and risk warnings per field.
- Config changes apply without restart (policy, targets, PAM servers, limits, tokens, audit, log level); sessions of
  removed targets are closed, live sessions with changed connection settings are flagged stale.
- Atomic saves with automatic backups (30 kept), conflict detection against manual edits, reload from disk, restore.
- Admin tools: policy tester, connection test, SSH agent key picker, gateway host key scan, sessions, audit log
  viewer, known host keys, live server log, raw JSON editor.
- CLI: `init` also creates an admin token; `token --admin [--rotate]`.
- Admin UI "终端" (terminal) tab: pick a target, create or attach to a session, run commands with live streamed
  output, history, Ctrl-C to interrupt, Ctrl-L to clear, and end the session. Commands go through the same policy
  checks and audit log as agent commands (actor `admin-ui`).
- Sessions record their origin (`agent`, `admin-ui`, `cli`); commands can be interrupted on request
  (`interrupted: true` in results and the audit log); `onOutput` streams output while a command runs.
- `audit.retentionDays` (default 30, 0 = keep forever): old audit entries are pruned at startup, every 6 hours and
  when retention is shortened; the admin audit page can prune on demand.
- Fix: `maxSessionsPerTarget` counted failed and disconnected sessions, which were never cleaned up, so a target
  could stay "full" with no live session. Now only sessions holding a login count; dead sessions are dropped after
  10 minutes; reviving one needs a free slot.
- Fix: a session logged out for idling (or dropped after failing) now reports RECONNECTED on the next command with
  the same name, so the agent knows its cwd/env are gone.

## 0.1.0

- Initial release.
- Streamable HTTP (stateful, bearer token, Host/Origin checks) and stdio MCP transports.
- Tools: `pam_list_targets`, `pam_exec`, `pam_open_session`, `pam_list_sessions`, `pam_close_session`.
- Authentication through the 1Password SSH agent (or any OpenSSH-compatible agent) with key pinning by
  fingerprint, public key, 1Password item title or `op://` reference.
- Persistent PTY shell sessions with a marker protocol (cwd/env persist, timeout → Ctrl-C recovery,
  auto-reconnect, idle logout); optional exec mode.
- Configurable PAM login template, host key pinning / trust-on-first-use, allow/deny command policy,
  JSONL audit log.
- CLI: `init`, `keys`, `targets`, `test`, `serve`, `stdio`, `token`.
- Mock PAM gateway for local development and end-to-end tests.
- Gateways with `AuthenticationMethods publickey,keyboard-interactive`: prompt-less keyboard-interactive rounds are
  answered automatically; rounds that ask for input (OTP, password) fail with the prompt text and nothing is sent.
- Multi-hop gateways that drop input typed before the target shell starts: wait for login output to settle
  (`shell.settleMs`) and re-send the idempotent prelude until the shell answers.
- Default `maxOutputChars` 20000 (fits MCP client token limits); `\r` progress output is collapsed.
