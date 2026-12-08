import { randomUUID } from 'node:crypto';
import { resolveTarget } from './config.js';
import { buildKeySelector } from './agent.js';
import { HostKeyStore } from './hostkeys.js';
import { AuditLog } from './audit.js';
import { checkPolicy } from './policy.js';
import { resolveAgentSocket } from './paths.js';
import { connectSsh } from './ssh/connection.js';
import { CredentialStore } from './credentials.js';
import { ShellSession } from './ssh/shell-session.js';
import { ExecSession } from './ssh/exec-session.js';
import { silentLogger } from './logger.js';

const SESSION_NAME_RE = /^[A-Za-z0-9._-]{1,32}$/;
/** Failed / disconnected sessions stay listed (with their last error) this long, then are dropped. */
const DEAD_SESSION_TTL_MS = 10 * 60_000;
const MAX_LOST_KEYS = 500;
/** How often background maintenance (audit retention) runs, besides once at startup. */
export const MAINTENANCE_INTERVAL_MS = 6 * 60 * 60_000;

/** Settings that only take effect when a session (re)connects. */
function connectionKey(t) {
  const p = t.endpoint;
  return JSON.stringify([t.connection, t.username, t.mode, t.shell, p.host, p.port, p.identity, p.agentSocket,
    p.hostFingerprints, p.algorithms, p.readyTimeoutMs, p.keepaliveIntervalMs, p.keepaliveCountMax,
    t.connection === 'direct' ? t.credential : null]);
}

/** "user@host" of the SSH login, as shown in session status and logs. */
function loginOf(t) {
  return `${t.username}@${t.endpoint.host}`;
}

export class UserError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UserError';
  }
}

class ManagedSession {
  constructor(manager, target, name, origin = 'agent') {
    this.manager = manager;
    this.target = target;
    this.name = name;
    /** Who opened it: 'agent' (MCP), 'admin-ui' or 'cli'. */
    this.origin = origin;
    this.key = `${target.id}#${name}`;
    this.state = 'new';
    this.createdAt = new Date();
    this.connectedAt = null;
    this.lastUsedAt = Date.now();
    this.commandCount = 0;
    this.inflight = 0;
    this.lastError = null;
    this.lastCwd = null;
    this.hostKey = null;
    this.everConnected = false;
    /** When the session last failed or lost its connection (null while usable). */
    this.deadSince = null;
    /** Replaces an earlier session of the same name whose shell state was lost. */
    this.resumed = false;
    this.logger = manager.logger.child(this.key);
    this._connecting = null;
  }

  get alive() {
    return this.state === 'ready' && this.runner?.alive;
  }

  /** Holds (or is acquiring) a PAM login: these count toward maxSessions. */
  get holdsLogin() {
    return this.inflight > 0 || this.state === 'connecting' || Boolean(this.alive);
  }

  /** Failed to connect or lost its connection, and nothing is running in it. */
  get dead() {
    return (this.state === 'error' || this.state === 'disconnected') && this.inflight === 0;
  }

  /** Live connection was made with settings that have since changed in the config. */
  get stale() {
    return Boolean(this.alive && this.connectedWith && this.connectedWith.key !== connectionKey(this.target));
  }

  /** Connect if needed. Resolves to true when this call (re)established the session. */
  ensure() {
    if (this.alive) return Promise.resolve(false);
    if (!this._connecting) {
      this._connecting = this._connect().finally(() => { this._connecting = null; });
    }
    return this._connecting.then(() => true);
  }

  async _connect() {
    // Always connect with the current config (it may have been edited since creation).
    const target = this.target = this.manager.target(this.target.id);
    this.state = 'connecting';
    const ep = target.endpoint;
    try {
      let auth;
      if (target.connection === 'direct') {
        this.logger.info(`connecting directly to ${ep.host}:${ep.port} as "${target.username}"`);
        auth = { credential: await this.manager.credentialFor(target) };
      } else {
        this.logger.info(`connecting via ${ep.host}:${ep.port} as "${target.username}"`);
        auth = {
          agentSocket: this.manager.agentSocketFor(target.pamServer).path,
          keySelector: await this.manager.keySelectorFor(target.pamServer),
        };
      }
      const { client, hostKey } = await this.manager.connect({
        target,
        ...auth,
        hostKeys: this.manager.hostKeys,
        logger: this.logger,
      });
      this.client = client;
      this.hostKey = hostKey?.fingerprint ?? null;
      const runner = target.mode === 'exec'
        ? new ExecSession(client, { logger: this.logger })
        : new ShellSession(client, { ...target.shell, logger: this.logger });
      client.on('error', (err) => {
        this.lastError = err.message;
        this.logger.warn(`connection error: ${err.message}`);
      });
      client.on('close', () => runner.close());
      runner.once('close', () => this._onRunnerClose(runner));
      try {
        await runner.start();
      } catch (err) {
        client.end();
        throw err;
      }
      this.runner = runner;
      this.state = 'ready';
      this.connectedWith = {
        key: connectionKey(target),
        login: loginOf(target),
      };
      this.connectedAt = new Date();
      this.everConnected = true;
      this.lastError = null;
      this.deadSince = null;
      this.logger.info('session ready');
    } catch (err) {
      this.state = 'error';
      this.deadSince = Date.now();
      this.lastError = err.message;
      this.logger.error(`connect failed: ${err.message}`);
      throw err;
    }
  }

  _onRunnerClose(runner) {
    if (this.runner && this.runner !== runner) return;
    if (this.state === 'ready') this.logger.info('session closed by remote side');
    if (this.state !== 'closed') {
      this.state = 'disconnected';
      this.deadSince = Date.now();
    }
    this.lastCwd = null;
    try { this.client?.end(); } catch { /* ignore */ }
  }

  async exec(command, opts) {
    this.inflight++;
    this.lastUsedAt = Date.now();
    try {
      const reconnected = (await this.ensure()) && (this.commandCount > 0 || this.resumed);
      this.resumed = false;
      const result = await this.runner.run(command, opts);
      this.commandCount++;
      if (result.cwd) this.lastCwd = result.cwd;
      return { ...result, reconnected };
    } finally {
      this.inflight--;
      this.lastUsedAt = Date.now();
    }
  }

  close(reason = 'closed') {
    this.state = 'closed';
    this.logger.info(`closing session (${reason})`);
    try { this.runner?.close(); } catch { /* ignore */ }
    try { this.client?.end(); } catch { /* ignore */ }
  }

  status() {
    return {
      target: this.target.id,
      session: this.name,
      state: this.state,
      login: this.alive && this.connectedWith
        ? this.connectedWith.login
        : loginOf(this.target),
      connection: this.target.connection,
      stale: this.stale,
      origin: this.origin,
      /** Holds a PAM login and counts toward maxSessions. */
      active: this.holdsLogin,
      mode: this.target.mode,
      cwd: this.lastCwd,
      commands: this.commandCount,
      busy: this.inflight > 0,
      createdAt: this.createdAt.toISOString(),
      connectedAt: this.connectedAt?.toISOString() ?? null,
      lastUsedAt: new Date(this.lastUsedAt).toISOString(),
      hostKey: this.hostKey,
      lastError: this.lastError,
    };
  }
}

/**
 * Owns all SSH sessions. Sessions are shared by every MCP client connected to
 * this server and addressed by (target id, session name).
 */
export class SessionManager {
  constructor(config, {
    logger = silentLogger, audit, hostKeys, credentials, connect = connectSsh, keySelectorBuilder = buildKeySelector,
    deadSessionTtlMs = DEAD_SESSION_TTL_MS,
  } = {}) {
    this.deadSessionTtlMs = deadSessionTtlMs;
    /** Session keys whose shell state was lost without the agent closing them (for the RECONNECTED notice). */
    this._lost = new Map();
    this.config = config;
    this.logger = logger;
    this.audit = audit ?? new AuditLog(config.audit, { logger });
    this.hostKeys = hostKeys ?? new HostKeyStore(config.hostKeys.file, {
      trustOnFirstUse: config.hostKeys.trustOnFirstUse, logger,
    });
    this.credentials = credentials ?? CredentialStore.fromConfig(config.credentials, { logger });
    this._ownAudit = !audit;
    this._ownHostKeys = !hostKeys;
    this._ownCredentials = !credentials;
    this.connect = connect;
    this.keySelectorBuilder = keySelectorBuilder;
    this.sessions = new Map();
    this._selectors = new Map();
    this._reaper = setInterval(() => this._reapIdle(), 60_000);
    this._reaper.unref();
  }

  /**
   * Swap in a new (validated, normalized) config without restarting.
   * - policy, timeouts, limits, targets, PAM servers apply to the next command;
   * - sessions of removed targets are closed;
   * - live sessions whose connection settings changed keep running and are
   *   reported as stale (they pick up the new settings when they reconnect).
   */
  updateConfig(config) {
    const old = this.config;
    this.config = config;
    this._selectors.clear();
    if (this._ownAudit && JSON.stringify(old.audit) !== JSON.stringify(config.audit)) {
      this.audit = new AuditLog(config.audit, { logger: this.logger });
      if (this._maintenance) this.pruneAudit(); // a shorter retention or another file applies right away
    }
    if (this._ownHostKeys && JSON.stringify(old.hostKeys) !== JSON.stringify(config.hostKeys)) {
      this.hostKeys = new HostKeyStore(config.hostKeys.file, {
        trustOnFirstUse: config.hostKeys.trustOnFirstUse, logger: this.logger,
      });
    }
    if (this._ownCredentials && JSON.stringify(old.credentials) !== JSON.stringify(config.credentials)) {
      this.credentials = CredentialStore.fromConfig(config.credentials, { logger: this.logger });
    }
    const closed = [];
    const stale = [];
    for (const s of [...this.sessions.values()]) {
      const next = resolveTarget(config, s.target.id);
      if (!next) {
        s.close('target removed from configuration');
        this.sessions.delete(s.key);
        closed.push(s.key);
        continue;
      }
      s.target = next;
      if (s.stale) stale.push(s.key);
    }
    return { closedSessions: closed, staleSessions: stale };
  }

  agentSocketFor(pam) {
    return resolveAgentSocket(pam.agentSocket ?? this.config.agentSocket);
  }

  /** Decrypted password / private key of a direct target. */
  async credentialFor(target) {
    const cred = await this.credentials.get(target.credential);
    if (!cred) {
      throw new UserError(`the login credential of target "${target.id}" (${target.credential}) is not in `
        + `${this.credentials.file}; set the password or private key again (admin UI, or \`pamssh-mcp credential set ${target.id}\`)`);
    }
    return cred;
  }

  keySelectorFor(pam) {
    if (!this._selectors.has(pam.id)) {
      const p = this.keySelectorBuilder(pam.identity);
      p.catch(() => this._selectors.delete(pam.id));
      this._selectors.set(pam.id, p);
    }
    return this._selectors.get(pam.id);
  }

  target(targetId) {
    const t = resolveTarget(this.config, targetId);
    if (!t) {
      const known = Object.keys(this.config.targets).join(', ') || '(none)';
      throw new UserError(`unknown target "${targetId}". Configured targets: ${known}`);
    }
    return t;
  }

  listTargets({ tag } = {}) {
    return Object.keys(this.config.targets)
      .map((id) => this.target(id))
      .filter((t) => !tag || t.tags.includes(tag))
      .map((t) => ({
        id: t.id,
        description: t.description,
        account: t.account,
        host: t.host,
        connection: t.connection,
        ...(t.connection === 'direct' ? { port: t.endpoint.port } : { pam: t.pam }),
        mode: t.mode,
        tags: t.tags,
        sessions: [...this.sessions.values()]
          .filter((s) => s.target.id === t.id && s.state !== 'closed')
          .map((s) => ({ name: s.name, state: s.state, active: s.holdsLogin, cwd: s.lastCwd })),
        maxSessions: t.maxSessions,
      }));
  }

  _session(targetId, name = 'default', { create = true, origin } = {}) {
    if (!SESSION_NAME_RE.test(name)) {
      throw new UserError('session name must match [A-Za-z0-9._-]{1,32}');
    }
    const target = this.target(targetId);
    const key = `${target.id}#${name}`;
    let s = this.sessions.get(key);
    if (s && s.state === 'closed') {
      this.sessions.delete(key);
      s = undefined;
    }
    if (!create) return s;
    // Only sessions that hold (or are acquiring) a PAM login count toward the
    // limit; failed or disconnected ones do not. Reusing such a session (or
    // creating a new one) needs a login, so it must fit under the limit.
    if (!s?.holdsLogin) {
      const active = [...this.sessions.values()].filter((x) => x.target.id === target.id && x !== s && x.holdsLogin);
      if (active.length >= target.maxSessions) {
        const list = active.map((x) => `${x.name} (${x.state}${x.inflight ? ', running a command' : ''})`).join(', ');
        throw new UserError(`target "${target.id}" already has ${active.length} active sessions (max ${target.maxSessions}): `
          + `${list}. Reuse one of them, or close one with pam_close_session.`);
      }
    }
    if (!s) {
      s = new ManagedSession(this, target, name, origin);
      s.resumed = this._lost.delete(key);
      this.sessions.set(key, s);
    }
    return s;
  }

  /** Remember that `s` lost its shell state, so a later session with the same name reports RECONNECTED. */
  _rememberLost(s) {
    if (s.commandCount === 0 && !s.resumed) return;
    this._lost.delete(s.key);
    this._lost.set(s.key, Date.now());
    if (this._lost.size > MAX_LOST_KEYS) this._lost.delete(this._lost.keys().next().value);
  }

  async openSession(targetId, name = 'default', { origin } = {}) {
    const s = this._session(targetId, name, { origin });
    await s.ensure();
    return s.status();
  }

  /** Ctrl-C the command running in a session. Returns false when nothing is running. */
  interrupt(targetId, name = 'default') {
    const s = this._session(targetId, name, { create: false });
    if (!s || !s.inflight || !s.runner?.interrupt) return false;
    return s.runner.interrupt();
  }

  /**
   * Run a command in a session (created on first use). `onOutput` receives
   * output as it arrives, before the final (possibly truncated) result.
   */
  async exec(targetId, command, { session = 'default', timeoutMs, actor, onOutput } = {}) {
    const target = this.target(targetId);
    const id = randomUUID();
    const endpoint = `${target.endpoint.host}:${target.endpoint.port}`;
    const base = {
      id, actor, target: target.id, session, login: target.username,
      ...(target.connection === 'direct' ? { connection: 'direct', endpoint } : { pam: endpoint }),
    };
    const verdict = checkPolicy(command, target.policies);
    if (!verdict.allowed) {
      this.audit.write({ ...base, event: 'denied', command, reason: verdict.reason });
      throw new UserError(`blocked by policy: ${verdict.reason}`);
    }
    const origin = ['admin-ui', 'cli'].includes(actor?.client) ? actor.client : 'agent';
    const s = this._session(target.id, session, { origin });
    this.audit.write({ ...base, event: 'exec', command });
    try {
      const result = await s.exec(command, {
        timeoutMs: Math.min(timeoutMs ?? target.commandTimeoutMs, 3_600_000),
        maxOutputChars: target.maxOutputChars,
        onOutput,
      });
      this.audit.write({
        ...base,
        event: 'result',
        exitCode: result.exitCode,
        durationMs: result.durationMs,
        timedOut: result.timedOut,
        ...(result.interrupted ? { interrupted: true } : {}),
        outputChars: result.output.length,
        sessionEnded: result.sessionEnded,
      });
      return { target: target.id, session: s.name, ...result };
    } catch (err) {
      this.audit.write({ ...base, event: 'error', error: err.message });
      throw err;
    }
  }

  listSessions() {
    return [...this.sessions.values()].filter((s) => s.state !== 'closed').map((s) => s.status());
  }

  closeSession(targetId, name = 'default') {
    const s = this._session(targetId, name, { create: false });
    if (!s) return false;
    s.close('closed by request');
    this.sessions.delete(s.key);
    this._lost.delete(s.key); // closed on purpose: the next use is simply a new session
    return true;
  }

  /**
   * Runs every minute: logs out sessions idle past their timeout and drops
   * failed / disconnected sessions after DEAD_SESSION_TTL_MS. In both cases a
   * later session with the same name is reported as RECONNECTED.
   */
  _reapIdle(now = Date.now()) {
    for (const s of [...this.sessions.values()]) {
      const idleMin = s.target.idleTimeoutMinutes;
      if (s.state === 'ready' && idleMin > 0 && s.inflight === 0 && now - s.lastUsedAt > idleMin * 60_000) {
        s.close(`idle for more than ${idleMin} minutes`);
        this._rememberLost(s);
        this.sessions.delete(s.key);
      } else if (s.dead && s.deadSince !== null && now - s.deadSince >= this.deadSessionTtlMs) {
        s.logger.debug(`dropping ${s.state} session`);
        this._rememberLost(s);
        this.sessions.delete(s.key);
      }
    }
  }

  /** Apply audit retention now (`audit.retentionDays`, 0 = keep forever). */
  pruneAudit() {
    return this.audit.prune(this.config.audit.retentionDays);
  }

  /**
   * Long-running servers call this once: prunes the audit log now and then
   * every 6 hours.
   */
  startMaintenance({ intervalMs = MAINTENANCE_INTERVAL_MS } = {}) {
    if (this._maintenance) return;
    const run = () => {
      try { this.pruneAudit(); } catch (err) { this.logger.error(`maintenance failed: ${err.message}`); }
    };
    run();
    this._maintenance = setInterval(run, intervalMs);
    this._maintenance.unref();
  }

  async closeAll() {
    clearInterval(this._reaper);
    clearInterval(this._maintenance);
    this._maintenance = null;
    for (const s of this.sessions.values()) s.close('server shutting down');
    this.sessions.clear();
  }
}
