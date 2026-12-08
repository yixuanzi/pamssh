# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

pamssh-mcp is an MCP server (Streamable HTTP or stdio) that keeps persistent SSH shell sessions to servers and runs
agent commands in them. Targets are reached either through a PAM gateway (bastion), authenticating with the
operator's key in the 1Password SSH agent, or directly (`"connection": "direct"`) with a password / private key held
in a local encrypted credential store. It also serves an admin web UI at `/admin`. Plain Node ≥ 20, ESM, no build
step, no linter config; dependencies are only `@modelcontextprotocol/sdk`, `ssh2` and `zod` (v4).

User-facing docs (README, `docs/design.md`, admin UI text, field help, validation messages with `locale: 'zh'`) are
in Chinese; code, comments, log lines and core error messages are in English. `docs/design.md` explains the
non-obvious design decisions (marker protocol, reconnect logic, security model) — read the relevant section before
changing those areas.

## Commands

```bash
npm install
npm test                                   # everything, serially (--test-concurrency=1)
npm run test:unit                          # no SSH/PTY end-to-end tests
node --test test/direct.test.js            # one file
node --test --test-name-pattern="keyboard-interactive" test/e2e.test.js   # one test
node bin/pamssh-mcp.js <command>           # run the CLI from the checkout (serve, test <target>, targets, credential …)
npm run mock-pam -- --authorized-key "ssh-ed25519 AAAA..."   # local mock PAM gateway (real local shell; localhost only)
```

Set `PAMSSH_MCP_HOME=<dir>` to point the CLI at a throwaway config directory instead of `~/.config/pamssh-mcp`.
`PAMSSH_SSH_DEBUG=1` logs ssh2 protocol debug output.

End-to-end tests (`e2e.test.js`, `direct.test.js`) skip themselves unless `ssh-agent`, `ssh-keygen`, `script` and
`bash` exist. They use a real OpenSSH agent in place of 1Password and `examples/mock-pam-server.js` as the gateway;
the mock also acts as a plain sshd for direct logins via its `directUsers` option. Temp dirs come from
`test/helpers.js#tmpDir` (short `/tmp` paths because of Unix socket length limits on macOS).

## Architecture

Request path: `src/cli.js` (`serve` / `stdio`) → `src/mcp/http-server.js` (bearer token, Host/Origin checks, one
`McpServer` per MCP session, mounts `/admin`) → `src/mcp/tools.js` (the `pam_*` tools and the server instructions
sent to agents) → `SessionManager` (`src/session-manager.js`) → `connectSsh` (`src/ssh/connection.js`) → a runner:
`ShellSession` (persistent PTY shell, default) or `ExecSession` (one exec channel per command).

- **Config** (`src/config.js`): one zod schema is the source of truth. `normalize()` fills ids and flattens
  `hostFingerprint` into `hostFingerprints`; `resolveTarget()` produces the effective target with defaults applied
  and an `endpoint` (the PAM server object for PAM targets, or `{host, port, …}` for direct ones). Code that needs
  "where does SSH connect" should use `target.endpoint`, not `target.pamServer` (which is `null` for direct targets).
  Chinese validation messages come from zod's zh locale plus the `ZH_MESSAGES` table — add an entry when adding a
  custom `addIssue` message.
- **Admin field metadata** (`src/admin/fields.js`) drives the generated forms in `src/admin/public/app.js`.
  `test/admin.test.js` walks the zod schema and fails if any config key lacks a metadata entry (label + help) or if
  metadata describes a key the schema doesn't have — every schema change needs a matching `fields.js` change. Field
  `type`s are a closed set checked by that test; `when: [key, value]` shows a field only for a sibling's value.
  `src/admin/lint.js` holds non-blocking warnings for valid configs.
- **Config store** (`src/config-store.js`): the admin UI edits the raw JSON on disk (defaults are never written in).
  Saves are atomic 0600 writes with optimistic concurrency (content-hash version → 409 on conflict) and 30 rotated
  backups. Saved configs are applied live via `SessionManager.updateConfig`: removed targets' sessions close, live
  sessions whose connection settings changed are marked stale (see `connectionKey`). Only `server.host/port/path`
  need a restart. Tokens are masked to `SECRET_MASK` in API responses and restored on save.
- **Sessions**: keyed by `(target, session name)` and shared by all MCP clients; commands in one session are serial.
  Only sessions holding a login count toward `maxSessions`; failed/disconnected ones linger 10 minutes for their
  error. A session rebuilt after idle logout / disconnect reports `reconnected` on its next command.
- **Shell marker protocol** (`src/ssh/shell-session.js`, design.md §4.2–4.3): commands are typed in clear text
  (PAM recordings must show the real command) wrapped in `printf` begin/end markers carrying `$?` and `$PWD`.
  Constraints that are load-bearing: outer single quotes must stay balanced, stdin is `/dev/null`, lines over 4000
  bytes and control characters are rejected, timeout = Ctrl-C plus a re-sent end-marker sync line.
- **Authentication** (`src/ssh/connection.js`, `src/agent.js`): PAM targets use `SelectiveAgent`, which offers only
  the configured key from the agent. Keyboard-interactive rounds with no prompts are answered; real prompts (OTP) are
  never answered — the connection fails with the prompt text. Direct password targets answer exactly one hidden
  password prompt. Host keys are pinned or trust-on-first-use (`src/hostkeys.js`) for gateways and direct targets alike.
- **Credentials** (`src/credentials.js`): secrets of direct targets never go into the config or its backups — the
  config stores a random `cred_…` id. Entries are AES-256-GCM encrypted (id bound as AAD) under a master key in the
  macOS keychain (`keyStore: auto` on macOS) or a 0600 `.key` file. The store refuses to mint a new key while
  encrypted entries exist. The admin API (`/admin/api/credentials`) never returns secrets; unreferenced credentials
  are pruned on config save after a 1-day grace period (backups count as references).
- **Admin UI** (`src/admin/index.js` routes, `src/admin/public/app.js`): plain DOM with an `h()` helper and strict
  CSP — no build, no `innerHTML` with data, no inline scripts/styles. The terminal tab reuses `SessionManager.exec`
  (same policy and audit) and streams NDJSON.
- **Policy & audit**: `src/policy.js` applies global then per-target allow/deny regexes (a guardrail, not a security
  boundary). `src/audit.js` appends JSONL (never command output) with retention pruning.
- **Single instance & services**: `src/instance.js` holds an IPC endpoint (`serve.sock` / named pipe) as the lock and
  control channel; `src/serve-control.js` and `src/service.js` implement `serve start|stop|restart|install`
  (macOS LaunchAgent, Windows Task Scheduler).

## Conventions

- Files holding secrets or state (config, backups, audit, known hosts, credentials) are written atomically with mode
  0600 in 0700 directories — follow the existing `writePrivate`/tmp-then-rename pattern.
- Tests must not touch the real `~/.config/pamssh-mcp` or the login keychain: give test configs explicit `audit`,
  `hostKeys` and `credentials` paths, and `credentials.keyStore: 'file'` (the keychain test uses a throwaway
  keychain created and deleted in the test).
- Help-text examples in `fields.js` must use placeholder data (`10.0.0.x` IPs, `alice@…` logins); a test enforces it.
- MCP tool names keep the `pam_` prefix for compatibility even though direct targets exist.
- `CHANGELOG.md` has an `## Unreleased` section; user-visible changes are noted there.

## Versioning (required)

Every new feature or bug fix ends with a version bump; do not wait to be asked. The version lives only in
`package.json` (`src/version.js` reads it; `package-lock.json` mirrors it).

- Feature or behaviour change → minor (`npm version minor`, e.g. 0.2.1 → 0.3.0). Bug fix → patch
  (`npm version patch`). Docs-, test- or refactor-only changes get no bump.
- Bump once per finished change, after the change itself is committed: `npm version` needs a clean working tree and
  creates the commit (message = bare version, e.g. `0.3.0`) and the annotated tag (`v0.3.0`), matching the existing
  history. Don't hand-edit the version fields.
- If the change is not being committed yet, say in your wrap-up that the bump is still due and which level.
- Don't push commits or tags, or `npm publish`, unless the user asks.
