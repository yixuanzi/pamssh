/**
 * Direct connections: password / private key from the local credential store,
 * against the mock server acting as a plain sshd, through SessionManager and
 * through the admin API.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { startMockPam } from '../examples/mock-pam-server.js';
import { parseConfig } from '../src/config.js';
import { ConfigStore } from '../src/config-store.js';
import { CredentialStore } from '../src/credentials.js';
import { SessionManager } from '../src/session-manager.js';
import { startHttpServer } from '../src/mcp/http-server.js';
import { silentLogger } from '../src/logger.js';
import { canRunPty, genKey, hasBinary, tmpDir } from './helpers.js';

const skip = !(canRunPty && hasBinary('ssh-keygen')) && 'needs script, bash and ssh-keygen';
const PASSWORD = 'correct horse battery staple';
let dir; let mock; let creds; let ids;

before(async () => {
  if (skip) return;
  dir = tmpDir();
  const plain = genKey(dir, 'plain', 'direct key');
  const encFile = path.join(dir, 'enc');
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', 'pp', '-C', 'enc', '-f', encFile]);
  mock = await startMockPam({
    authorizedKeys: [],
    directUsers: {
      ops: { password: PASSWORD },
      kbd: { password: PASSWORD, kbdPassword: true },
      deploy: { authorizedKeys: [plain.publicKey, fs.readFileSync(`${encFile}.pub`, 'utf8')] },
    },
  });
  creds = new CredentialStore({ file: path.join(dir, 'credentials.json'), keyStore: 'file' });
  ids = {
    password: (await creds.create({ type: 'password', password: PASSWORD })).id,
    wrong: (await creds.create({ type: 'password', password: 'wrong' })).id,
    key: (await creds.create({ type: 'privateKey', privateKey: fs.readFileSync(plain.file, 'utf8') })).id,
    encKey: (await creds.create({ type: 'privateKey', privateKey: fs.readFileSync(encFile, 'utf8'), passphrase: 'pp' })).id,
  };
});

after(async () => {
  await mock?.close();
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

function rawConfig() {
  const d = (account, credential, extra = {}) => ({ connection: 'direct', host: '127.0.0.1', port: mock.port, account, credential, ...extra });
  return {
    server: { port: 0, authToken: 't'.repeat(32) },
    audit: { file: path.join(dir, 'audit.jsonl') },
    hostKeys: { file: path.join(dir, 'known_hosts.json') },
    credentials: { file: creds.file, keyStore: 'file' },
    targets: {
      pw: d('ops', ids.password, { description: 'password login', commandTimeoutMs: 10000 }),
      kbd: d('kbd', ids.password),
      key: d('deploy', ids.key, { mode: 'exec', hostFingerprint: mock.hostKeyFingerprint }),
      enckey: d('deploy', ids.encKey),
      wrongpw: d('ops', ids.wrong),
      gone: d('ops', 'cred_doesnotexist0000000000'),
      pinned: d('ops', ids.password, { hostFingerprint: 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }),
    },
  };
}

test('password login: persistent shell, no PAM server involved, audited as direct', { skip }, async () => {
  const m = new SessionManager(parseConfig(rawConfig()), { logger: silentLogger });
  try {
    let r = await m.exec('pw', 'cd /tmp && export X=7 && echo hi');
    assert.equal(r.output, 'hi\n');
    r = await m.exec('pw', 'echo "$X" "$PWD"');
    assert.match(r.output, /^7 .*tmp\n$/);
    assert.equal(mock.logins.at(-1).account, 'ops');
    assert.equal(mock.logins.at(-1).method, 'password');
    const [s] = m.listSessions();
    assert.equal(s.login, 'ops@127.0.0.1');
    assert.equal(s.connection, 'direct');
    assert.equal(s.hostKey, mock.hostKeyFingerprint);
    const t = m.listTargets().find((x) => x.id === 'pw');
    assert.deepEqual([t.connection, t.port, t.pam], ['direct', mock.port, undefined]);
    const audit = fs.readFileSync(path.join(dir, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const e = audit.find((x) => x.target === 'pw' && x.event === 'exec');
    assert.deepEqual([e.connection, e.endpoint, e.pam], ['direct', `127.0.0.1:${mock.port}`, undefined]);
    assert.ok(!JSON.stringify(audit).includes(PASSWORD));
  } finally {
    await m.closeAll();
  }
});

test('keyboard-interactive password prompt is answered once', { skip }, async () => {
  const m = new SessionManager(parseConfig(rawConfig()), { logger: silentLogger });
  try {
    const before = mock.kbdAnswers.length;
    assert.equal((await m.exec('kbd', 'echo kbd-ok')).output, 'kbd-ok\n');
    assert.deepEqual(mock.kbdAnswers.slice(before), [[PASSWORD]]);
  } finally {
    await m.closeAll();
  }
});

test('private key login, plain (exec mode, pinned host key) and with passphrase', { skip }, async () => {
  const m = new SessionManager(parseConfig(rawConfig()), { logger: silentLogger });
  try {
    const r = await m.exec('key', 'echo out; echo err >&2');
    assert.equal(r.output, 'out\n');
    assert.equal(r.stderr, 'err\n');
    assert.equal(mock.logins.at(-1).method, 'publickey');
    assert.equal((await m.exec('enckey', 'echo enc-ok')).output, 'enc-ok\n');
  } finally {
    await m.closeAll();
  }
});

test('clear errors: wrong password, missing credential, host key mismatch', { skip }, async () => {
  const m = new SessionManager(parseConfig(rawConfig()), { logger: silentLogger });
  try {
    await assert.rejects(m.exec('wrongpw', 'true'), /authentication failed for ops@127\.0\.0\.1:\d+ with the saved password/);
    await assert.rejects(m.exec('gone', 'true'), /credential of target "gone" .* is not in/);
    await assert.rejects(m.exec('pinned', 'true'), /host key verification failed/);
  } finally {
    await m.closeAll();
  }
});

test('admin API: store a credential, validate, save, test, never echo secrets', { skip }, async () => {
  const file = path.join(dir, 'admin-config.json');
  const ADMIN = 'x'.repeat(24);
  const raw = rawConfig();
  raw.server.adminToken = ADMIN;
  raw.targets = { pw: raw.targets.pw };
  fs.writeFileSync(file, JSON.stringify(raw));
  const store = ConfigStore.load(file);
  const manager = new SessionManager(store.config, { logger: silentLogger });
  const http = await startHttpServer({ store, manager, logger: silentLogger });
  const call = (method, p, body) => fetch(`http://127.0.0.1:${http.port}/admin/api${p}`, {
    method, headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body),
  }).then(async (r) => ({ status: r.status, text: await r.text() })).then((r) => ({ ...r, json: JSON.parse(r.text) }));
  try {
    const bad = await call('POST', '/credentials', { type: 'privateKey', privateKey: 'not a key' });
    assert.equal(bad.status, 400);
    assert.match(bad.json.error, /cannot parse/);

    const created = await call('POST', '/credentials', { type: 'password', password: 'new-Secret-123' });
    assert.equal(created.status, 200);
    const newId = created.json.credential.id;
    assert.ok(!created.text.includes('new-Secret-123'));

    const { json: cfg } = await call('GET', '/config');
    const draft = cfg.raw;
    draft.targets.db = { connection: 'direct', host: '127.0.0.1', port: mock.port, account: 'ops', credential: 'cred_doesnotexist0000000000' };
    const v = await call('POST', '/config/validate', { raw: draft });
    assert.equal(v.json.ok, false);
    assert.deepEqual(v.json.issues.map((i) => i.path.join('.')), ['targets.db.credential']);
    const refused = await call('PUT', '/config', { raw: draft, baseVersion: cfg.version });
    assert.equal(refused.status, 400);

    draft.targets.db.credential = ids.password;
    draft.targets.pw.credential = newId; // rotate pw's credential (wrong for the server, fine for this test)
    const saved = await call('PUT', '/config', { raw: draft, baseVersion: cfg.version });
    assert.equal(saved.status, 200, saved.text);
    assert.ok(!fs.readFileSync(file, 'utf8').includes(PASSWORD), 'secrets never reach the config file');

    const list = await call('GET', '/credentials');
    assert.equal(list.json.store.keyStore, 'file');
    assert.deepEqual(list.json.credentials.find((c) => c.id === ids.password).usedBy, ['db']);
    assert.deepEqual(list.json.credentials.find((c) => c.id === newId).usedBy, ['pw']);
    assert.ok(!list.text.includes(PASSWORD));

    const ok = await call('POST', '/targets/test', { target: 'db' });
    assert.equal(ok.json.ok, true, ok.json.error);
    assert.equal(ok.json.login, 'ops@127.0.0.1');
    const failed = await call('POST', '/targets/test', { target: 'pw' });
    assert.equal(failed.json.ok, false);
    assert.match(failed.json.error, /authentication failed/);

    const hk = await call('GET', '/hostkeys');
    assert.ok(hk.json.pinned.some((p) => p.kind === 'direct' && p.target === 'db' && p.hostId === `127.0.0.1:${mock.port}`));
    const st = await call('GET', '/status');
    assert.equal(st.json.counts.directTargets, 2);
    assert.equal(st.json.credentials.error, null);
  } finally {
    await manager.closeAll();
    await http.close();
  }
});
