import fs from 'node:fs';
import path from 'node:path';
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { execFile } from 'node:child_process';
import ssh2 from 'ssh2';
import { fingerprintOfBlob } from './agent.js';

const { utils } = ssh2;

/** Credential ids are random and carry no information about the target or the secret. */
export const CREDENTIAL_ID_RE = /^cred_[A-Za-z0-9_-]{16,64}$/;
export const CREDENTIAL_TYPES = ['password', 'privateKey'];
const KEYCHAIN_SERVICE = 'pamssh-mcp';
const KEY_BYTES = 32;
const MAX_PASSWORD = 4096;
const MAX_PRIVATE_KEY = 64 * 1024;

export class CredentialError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = 'CredentialError';
    this.status = status;
  }
}

function run(bin, args, { input, timeoutMs = 15_000 } = {}) {
  return new Promise((resolve) => {
    const child = execFile(bin, args, { timeout: timeoutMs }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : -1) : 0, stdout, stderr, error: err });
    });
    if (input !== undefined) child.stdin.end(input);
  });
}

/**
 * Master key in the macOS login keychain (generic password, service
 * "pamssh-mcp"). The key is written through `security -i` on stdin so it never
 * appears in a process argument list. `keychain` selects another keychain file
 * (tests use a throwaway one).
 */
export function keychainKeyProvider(storeFile, { keychain, bin = '/usr/bin/security' } = {}) {
  const account = `credentials-key:${createHash('sha256').update(path.resolve(storeFile)).digest('hex').slice(0, 16)}`;
  const kc = keychain ? [keychain] : [];
  const quote = (s) => `"${String(s).replace(/(["\\])/g, '\\$1')}"`;
  return {
    kind: 'keychain',
    where: `macOS 钥匙串 / macOS Keychain (service "${KEYCHAIN_SERVICE}", account "${account}")`,
    async read() {
      const r = await run(bin, ['find-generic-password', '-s', KEYCHAIN_SERVICE, '-a', account, '-w', ...kc]);
      if (r.code === 44) return null; // errSecItemNotFound
      if (r.code !== 0) {
        throw new CredentialError(`cannot read the credentials key from the macOS keychain: ${(r.stderr || r.error?.message || '').trim()}`, 500);
      }
      return Buffer.from(r.stdout.trim(), 'hex');
    },
    async create(key) {
      const cmd = ['add-generic-password', '-s', KEYCHAIN_SERVICE, '-a', account,
        '-l', quote('pamssh-mcp credentials key'), '-w', key.toString('hex'), ...kc.map(quote)].join(' ');
      const r = await run(bin, ['-i'], { input: `${cmd}\n` });
      if (r.code !== 0 || /error|fail/i.test(r.stderr)) {
        throw new CredentialError(`cannot store the credentials key in the macOS keychain: ${(r.stderr || r.error?.message || '').trim()}`, 500);
      }
    },
  };
}

/** Master key in a 0600 file next to the credentials file (Linux / Windows, or keyStore "file"). */
export function fileKeyProvider(keyFile) {
  return {
    kind: 'file',
    where: keyFile,
    async read() {
      let text;
      try {
        text = fs.readFileSync(keyFile, 'utf8');
      } catch (err) {
        if (err.code === 'ENOENT') return null;
        throw new CredentialError(`cannot read credentials key file ${keyFile}: ${err.message}`, 500);
      }
      return Buffer.from(text.trim(), 'base64');
    },
    async create(key) {
      fs.mkdirSync(path.dirname(keyFile), { recursive: true, mode: 0o700 });
      fs.writeFileSync(keyFile, `${key.toString('base64')}\n`, { mode: 0o600, flag: 'wx' });
    },
  };
}

export function resolveKeyStore(keyStore, platform = process.platform) {
  if (keyStore === 'auto') return platform === 'darwin' ? 'keychain' : 'file';
  return keyStore;
}

/** Validate a private key and describe its public half. */
export function inspectPrivateKey(privateKey, passphrase) {
  if (typeof privateKey !== 'string' || !privateKey.trim()) throw new CredentialError('private key is empty');
  if (privateKey.length > MAX_PRIVATE_KEY) throw new CredentialError('private key is too large');
  const parsed = utils.parseKey(privateKey.trim(), passphrase || undefined);
  if (parsed instanceof Error) {
    if (/encrypted|passphrase/i.test(parsed.message)) {
      throw new CredentialError(passphrase
        ? 'cannot decrypt the private key: wrong passphrase'
        : 'the private key is encrypted: a passphrase is required');
    }
    throw new CredentialError(`cannot parse the private key: ${parsed.message}`);
  }
  const key = Array.isArray(parsed) ? parsed[0] : parsed;
  if (!key.isPrivateKey()) throw new CredentialError('this is a public key; paste the private key');
  return { keyType: key.type, fingerprint: fingerprintOfBlob(key.getPublicSSH()), encrypted: Boolean(passphrase) };
}

/**
 * Login secrets of direct-connection targets (passwords, private keys).
 *
 * Kept out of the config file: the config only names a random credential id.
 * Each secret is encrypted with AES-256-GCM under a 256-bit master key that is
 * stored in the macOS keychain (default on macOS) or in a separate 0600 key
 * file; the credential id and type are bound as additional authenticated data,
 * so ciphertexts cannot be swapped between entries. The file itself only
 * holds ciphertext and non-secret metadata (type, key fingerprint, dates).
 */
export class CredentialStore {
  constructor({ file, keyStore = 'auto', keyProvider, logger } = {}) {
    this.file = file;
    this.keyStore = keyProvider?.kind ?? resolveKeyStore(keyStore);
    this.provider = keyProvider ?? (this.keyStore === 'keychain'
      ? keychainKeyProvider(file)
      : fileKeyProvider(file.replace(/(\.json)?$/, '.key')));
    this.logger = logger;
    this._key = null;
  }

  static fromConfig(cfg, opts = {}) {
    return new CredentialStore({ file: cfg.file, keyStore: cfg.keyStore, ...opts });
  }

  describe() {
    return { file: this.file, keyStore: this.keyStore, keyLocation: this.provider.where };
  }

  _read() {
    let text;
    try {
      text = fs.readFileSync(this.file, 'utf8');
    } catch (err) {
      if (err.code === 'ENOENT') return { version: 1, keyStore: this.keyStore, credentials: {} };
      throw new CredentialError(`cannot read credential store ${this.file}: ${err.message}`, 500);
    }
    try {
      const data = JSON.parse(text);
      data.credentials ??= {};
      return data;
    } catch (err) {
      throw new CredentialError(`credential store ${this.file} is not valid JSON: ${err.message}`, 500);
    }
  }

  _write(data) {
    fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 });
    const tmp = `${this.file}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  async _masterKey({ create = false } = {}) {
    if (this._key) return this._key;
    const data = this._read();
    if (Object.keys(data.credentials).length && data.keyStore && data.keyStore !== this.keyStore) {
      throw new CredentialError(`credentials in ${this.file} were encrypted with a key kept in "${data.keyStore}", `
        + `but credentials.keyStore resolves to "${this.keyStore}"; set it back to "${data.keyStore}"`, 500);
    }
    let key = await this.provider.read();
    if (!key) {
      if (Object.keys(data.credentials).length) {
        throw new CredentialError(`the key that encrypts ${this.file} is missing (${this.provider.where}); `
          + 'the saved passwords / private keys cannot be decrypted: set them again', 500);
      }
      if (!create) return null;
      key = randomBytes(KEY_BYTES);
      await this.provider.create(key);
      this.logger?.info(`created credentials key in ${this.provider.where}`);
    }
    if (key.length !== KEY_BYTES) throw new CredentialError(`credentials key in ${this.provider.where} is malformed`, 500);
    this._key = key;
    return key;
  }

  /** Non-secret metadata of every stored credential. */
  list() {
    const data = this._read();
    return Object.entries(data.credentials).map(([id, c]) => metaOf(id, c));
  }

  meta(id) {
    const c = this._read().credentials[id];
    return c ? metaOf(id, c) : null;
  }

  has(id) {
    return Boolean(this._read().credentials[id]);
  }

  /**
   * Store a new secret and return its metadata (with the new id).
   * input: { type: 'password', password } | { type: 'privateKey', privateKey, passphrase? }
   */
  async create(input) {
    const type = input?.type;
    let secret;
    let extra = {};
    if (type === 'password') {
      if (typeof input.password !== 'string' || input.password.length === 0) throw new CredentialError('password is empty');
      if (input.password.length > MAX_PASSWORD) throw new CredentialError('password is too long');
      secret = { password: input.password };
    } else if (type === 'privateKey') {
      const passphrase = input.passphrase || undefined;
      extra = inspectPrivateKey(input.privateKey, passphrase);
      secret = { privateKey: input.privateKey.trim() + '\n', ...(passphrase ? { passphrase } : {}) };
    } else {
      throw new CredentialError(`credential type must be one of ${CREDENTIAL_TYPES.join(', ')}`);
    }
    const key = await this._masterKey({ create: true });
    const id = `cred_${randomBytes(18).toString('base64url')}`;
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad(id, type));
    const data = Buffer.concat([cipher.update(JSON.stringify(secret), 'utf8'), cipher.final()]);
    const entry = {
      type,
      ...extra,
      createdAt: new Date().toISOString(),
      alg: 'aes-256-gcm',
      iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      data: data.toString('base64'),
    };
    const store = this._read();
    store.version = 1;
    store.keyStore = this.keyStore;
    store.credentials[id] = entry;
    this._write(store);
    return metaOf(id, entry);
  }

  /** Decrypt one credential: { type, password } or { type, privateKey, passphrase }. */
  async get(id) {
    const c = this._read().credentials[id];
    if (!c) return null;
    const key = await this._masterKey();
    if (!key) throw new CredentialError(`the key that encrypts ${this.file} is missing (${this.provider.where})`, 500);
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(c.iv, 'base64'));
      decipher.setAAD(aad(id, c.type));
      decipher.setAuthTag(Buffer.from(c.tag, 'base64'));
      const plain = Buffer.concat([decipher.update(Buffer.from(c.data, 'base64')), decipher.final()]);
      return { type: c.type, ...JSON.parse(plain.toString('utf8')) };
    } catch {
      throw new CredentialError(`cannot decrypt credential ${id}: the key in ${this.provider.where} does not match `
        + `${this.file} (or the file was modified); set the credential again`, 500);
    }
  }

  remove(id) {
    const data = this._read();
    if (!data.credentials[id]) return false;
    delete data.credentials[id];
    this._write(data);
    return true;
  }

  /**
   * Delete credentials no longer referenced (by the config or its backups).
   * Ones younger than `minAgeMs` are kept: they may belong to an unsaved draft.
   */
  prune(keep, { minAgeMs = 24 * 60 * 60_000, now = Date.now() } = {}) {
    const data = this._read();
    const removed = [];
    for (const [id, c] of Object.entries(data.credentials)) {
      if (keep.has(id)) continue;
      if (now - Date.parse(c.createdAt) < minAgeMs) continue;
      delete data.credentials[id];
      removed.push(id);
    }
    if (removed.length) this._write(data);
    return removed;
  }
}

function aad(id, type) {
  return Buffer.from(`pamssh-mcp:credential:${id}:${type}`, 'utf8');
}

function metaOf(id, c) {
  return {
    id,
    type: c.type,
    createdAt: c.createdAt,
    ...(c.type === 'privateKey' ? { keyType: c.keyType, fingerprint: c.fingerprint, encrypted: Boolean(c.encrypted) } : {}),
  };
}

/** Credential ids referenced by a raw or normalized config object. */
export function referencedCredentials(raw) {
  const out = new Set();
  for (const t of Object.values(raw?.targets ?? {})) {
    if (t && typeof t.credential === 'string') out.add(t.credential);
  }
  return out;
}
