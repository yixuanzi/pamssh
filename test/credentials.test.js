import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  CredentialStore, fileKeyProvider, keychainKeyProvider, inspectPrivateKey, referencedCredentials, resolveKeyStore,
} from '../src/credentials.js';
import { genKey, hasBinary, tmpDir } from './helpers.js';

const dirs = [];
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });
const newDir = () => { const d = tmpDir(); dirs.push(d); return d; };
const fileStore = (dir) => new CredentialStore({ file: path.join(dir, 'credentials.json'), keyStore: 'file' });

test('password round trip; only ciphertext and metadata on disk; files are private', async () => {
  const dir = newDir();
  const store = fileStore(dir);
  const meta = await store.create({ type: 'password', password: 'S3cret-pässword!' });
  assert.match(meta.id, /^cred_[A-Za-z0-9_-]{16,}$/);
  assert.equal(meta.type, 'password');
  const onDisk = fs.readFileSync(store.file, 'utf8');
  assert.ok(!onDisk.includes('S3cret'), 'the password must not be stored in clear text');
  assert.equal(JSON.parse(onDisk).keyStore, 'file');
  if (process.platform !== 'win32') {
    assert.equal(fs.statSync(store.file).mode & 0o777, 0o600);
    assert.equal(fs.statSync(path.join(dir, 'credentials.key')).mode & 0o777, 0o600);
  }
  // a fresh instance (new process) decrypts with the stored key
  const again = fileStore(dir);
  assert.deepEqual(await again.get(meta.id), { type: 'password', password: 'S3cret-pässword!' });
  assert.equal(await again.get('cred_doesnotexist000000'), null);
  assert.deepEqual(again.list(), [meta]);
});

test('ciphertexts are bound to their id; a wrong or missing key is reported', async () => {
  const dir = newDir();
  const store = fileStore(dir);
  const a = await store.create({ type: 'password', password: 'one' });
  const b = await store.create({ type: 'password', password: 'two' });
  const data = JSON.parse(fs.readFileSync(store.file, 'utf8'));
  // swap the encrypted payloads of a and b
  for (const k of ['iv', 'tag', 'data']) [data.credentials[a.id][k], data.credentials[b.id][k]] = [data.credentials[b.id][k], data.credentials[a.id][k]];
  fs.writeFileSync(store.file, JSON.stringify(data));
  await assert.rejects(fileStore(dir).get(a.id), /cannot decrypt credential/);

  fs.writeFileSync(path.join(dir, 'credentials.key'), Buffer.alloc(32, 7).toString('base64'));
  await assert.rejects(fileStore(dir).get(b.id), /does not match/);
  fs.rmSync(path.join(dir, 'credentials.key'));
  await assert.rejects(fileStore(dir).get(b.id), /key that encrypts .* is missing/);
  // and no new key is silently generated over existing credentials
  await assert.rejects(fileStore(dir).create({ type: 'password', password: 'x' }), /missing/);
  assert.ok(!fs.existsSync(path.join(dir, 'credentials.key')));
});

test('keyStore mismatch with existing credentials is refused', async () => {
  const dir = newDir();
  await fileStore(dir).create({ type: 'password', password: 'p' });
  const other = new CredentialStore({ file: path.join(dir, 'credentials.json'), keyProvider: { kind: 'keychain', where: 'test', read: async () => null, create: async () => {} } });
  await assert.rejects(other.get(other.list()[0].id), /encrypted with a key kept in "file"/);
});

test('private keys: plain, encrypted with passphrase, public key and garbage', { skip: !hasBinary('ssh-keygen') && 'needs ssh-keygen' }, async () => {
  const dir = newDir();
  const store = fileStore(dir);
  const plain = genKey(dir, 'plain', 'plain key');
  const fp = execFileSync('ssh-keygen', ['-lf', `${plain.file}.pub`]).toString().split(' ')[1];
  const m = await store.create({ type: 'privateKey', privateKey: fs.readFileSync(plain.file, 'utf8') });
  assert.equal(m.fingerprint, fp);
  assert.equal(m.keyType, 'ssh-ed25519');
  assert.equal(m.encrypted, false);
  const got = await store.get(m.id);
  assert.equal(got.privateKey, fs.readFileSync(plain.file, 'utf8'));
  assert.equal(got.passphrase, undefined);
  assert.ok(!fs.readFileSync(store.file, 'utf8').includes('PRIVATE KEY'));

  const encFile = path.join(dir, 'enc');
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', 'pass phrase', '-C', 'enc', '-f', encFile]);
  const enc = fs.readFileSync(encFile, 'utf8');
  await assert.rejects(store.create({ type: 'privateKey', privateKey: enc }), /passphrase is required/);
  await assert.rejects(store.create({ type: 'privateKey', privateKey: enc, passphrase: 'nope' }), /wrong passphrase/);
  const e = await store.create({ type: 'privateKey', privateKey: enc, passphrase: 'pass phrase' });
  assert.equal(e.encrypted, true);
  assert.equal((await store.get(e.id)).passphrase, 'pass phrase');

  assert.throws(() => inspectPrivateKey(plain.publicKey), /public key/);
  assert.throws(() => inspectPrivateKey('hello'), /cannot parse/);
  await assert.rejects(store.create({ type: 'password', password: '' }), /empty/);
  await assert.rejects(store.create({ type: 'token' }), /type must be/);
});

test('prune keeps referenced and recent credentials', async () => {
  const dir = newDir();
  const store = fileStore(dir);
  const keep = await store.create({ type: 'password', password: 'a' });
  const old = await store.create({ type: 'password', password: 'b' });
  const fresh = await store.create({ type: 'password', password: 'c' });
  const later = Date.now() + 2 * 24 * 60 * 60_000;
  const data = JSON.parse(fs.readFileSync(store.file, 'utf8'));
  data.credentials[fresh.id].createdAt = new Date(later - 60_000).toISOString();
  fs.writeFileSync(store.file, JSON.stringify(data));
  const removed = store.prune(new Set([keep.id]), { now: later });
  assert.deepEqual(removed, [old.id]);
  assert.deepEqual(store.list().map((c) => c.id).sort(), [keep.id, fresh.id].sort());
  assert.equal(store.remove(fresh.id), true);
  assert.equal(store.remove(fresh.id), false);
  assert.deepEqual([...referencedCredentials({ targets: { a: { credential: keep.id }, b: {} } })], [keep.id]);
});

test('auto key store: keychain on macOS, key file elsewhere', () => {
  assert.equal(resolveKeyStore('auto', 'darwin'), 'keychain');
  assert.equal(resolveKeyStore('auto', 'linux'), 'file');
  assert.equal(resolveKeyStore('auto', 'win32'), 'file');
  assert.equal(resolveKeyStore('file', 'darwin'), 'file');
  const p = fileKeyProvider('/x/credentials.key');
  assert.equal(p.kind, 'file');
});

const canKeychain = process.platform === 'darwin' && fs.existsSync('/usr/bin/security');
test('macOS keychain key provider (throwaway keychain)', { skip: !canKeychain && 'macOS only' }, async () => {
  const dir = newDir();
  const keychain = path.join(dir, 'test.keychain');
  execFileSync('/usr/bin/security', ['create-keychain', '-p', 'pw', keychain]);
  try {
    execFileSync('/usr/bin/security', ['unlock-keychain', '-p', 'pw', keychain]);
    const file = path.join(dir, 'credentials.json');
    const provider = keychainKeyProvider(file, { keychain });
    assert.equal(await provider.read(), null);
    const store = new CredentialStore({ file, keyProvider: provider });
    const m = await store.create({ type: 'password', password: 'kc-secret' });
    assert.ok(!fs.existsSync(path.join(dir, 'credentials.key')), 'no key file when the keychain is used');
    assert.equal((await provider.read()).length, 32);
    const again = new CredentialStore({ file, keyProvider: keychainKeyProvider(file, { keychain }) });
    assert.deepEqual(await again.get(m.id), { type: 'password', password: 'kc-secret' });
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).keyStore, 'keychain');
    // another store file uses another keychain entry
    assert.equal(await keychainKeyProvider(path.join(dir, 'other.json'), { keychain }).read(), null);
  } finally {
    spawnSync('/usr/bin/security', ['delete-keychain', keychain]);
  }
});
