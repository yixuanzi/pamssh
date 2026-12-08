import ssh2 from 'ssh2';
import { SelectiveAgent } from '../agent.js';

const { Client } = ssh2;

export class PamConnectError extends Error {
  constructor(message, { cause, level } = {}) {
    super(message, { cause });
    this.name = 'PamConnectError';
    this.level = level;
  }
}

const PASSWORD_PROMPT_RE = /pass(word|phrase)?\b|密码|口令/i;

function describeCredential(credential) {
  if (!credential) return 'the saved credential';
  return credential.type === 'password' ? 'the saved password' : 'the saved private key';
}

function explain(err, { target, hostKeyResult, agentSocket, kbdPrompts, credential }) {
  const ep = target.endpoint;
  const direct = target.connection === 'direct';
  const where = `${target.username}@${ep.host}:${ep.port}`;
  if (kbdPrompts && direct) {
    return new PamConnectError(
      `the server asked for keyboard-interactive input that is not a password prompt `
      + `(${kbdPrompts.map((p) => JSON.stringify(p.prompt)).join(', ')}), e.g. an OTP / 2FA code. `
      + 'pamssh-mcp does not answer such prompts; use an account that logs in with a password or key only.',
      { cause: err, level: 'keyboard-interactive' });
  }
  if (kbdPrompts) {
    return new PamConnectError(
      `the gateway accepted the key but then asked for keyboard-interactive input `
      + `(${kbdPrompts.map((p) => JSON.stringify(p.prompt)).join(', ')}), e.g. an OTP / 2FA code. `
      + 'pamssh-mcp does not answer such prompts (nothing was sent); ask your PAM admin for a key-only login '
      + 'policy for this account, or log in once interactively if the gateway caches 2FA.',
      { cause: err, level: 'keyboard-interactive' });
  }
  if (hostKeyResult && !hostKeyResult.ok) {
    return new PamConnectError(`host key verification failed for ${ep.host}:${ep.port}: ${hostKeyResult.reason}`,
      { cause: err, level: 'host-key' });
  }
  if (direct) {
    switch (err.level) {
      case 'client-authentication':
        return new PamConnectError(
          `authentication failed for ${where} with ${describeCredential(credential)}. Check the credential `
          + `(set it again in the admin UI or with \`pamssh-mcp credential set ${target.id}\`) and that the server `
          + 'allows this login method for the account.',
          { cause: err, level: err.level });
      case 'client-timeout':
        return new PamConnectError(`timed out after ${ep.readyTimeoutMs}ms connecting to ${where} (handshake/authentication did not finish)`,
          { cause: err, level: err.level });
      case 'client-socket':
        return new PamConnectError(`network error connecting to ${ep.host}:${ep.port}: ${err.message}`,
          { cause: err, level: err.level });
      default:
        return new PamConnectError(`SSH error for ${where}: ${err.message}`, { cause: err, level: err.level });
    }
  }
  const pam = target.pamServer;
  switch (err.level) {
    case 'client-authentication':
      return new PamConnectError(
        `PAM authentication failed for ${where}. Check that (1) the signature request was approved in 1Password, `
        + `(2) the public key is registered to PAM user "${pam.user}", (3) account "${target.account}" on "${target.host}" `
        + 'is granted to you in PAM and the usernameTemplate matches the gateway\'s login format.',
        { cause: err, level: err.level });
    case 'agent':
      return new PamConnectError(
        `SSH agent error (${agentSocket}): ${err.message}. Is 1Password running, unlocked, and "Use the SSH agent" enabled?`,
        { cause: err, level: err.level });
    case 'client-timeout':
      return new PamConnectError(
        `timed out after ${pam.readyTimeoutMs}ms connecting to ${where} (handshake/authentication did not finish; `
        + 'was the 1Password prompt approved?)',
        { cause: err, level: err.level });
    case 'client-socket':
      return new PamConnectError(`network error connecting to ${pam.host}:${pam.port}: ${err.message}`,
        { cause: err, level: err.level });
    default:
      return new PamConnectError(`SSH error for ${where}: ${err.message}`, { cause: err, level: err.level });
  }
}

/**
 * Open an authenticated SSH connection for one target.
 *
 * - PAM targets: to the PAM gateway with the key in the SSH agent (1Password).
 *   The login user encodes "<pam user>@<target account>@<target host>" (or the
 *   configured template) and the gateway proxies the session to the target.
 * - Direct targets: to the target itself as `account`, with `credential`
 *   ({ type: 'password', password } or { type: 'privateKey', privateKey, passphrase })
 *   from the local credential store.
 */
export function connectSsh({ target, agentSocket, keySelector, credential, hostKeys, logger }) {
  const ep = target.endpoint;
  const direct = target.connection === 'direct';
  if (direct && !credential) return Promise.reject(new PamConnectError(`no credential for direct target "${target.id}"`));
  let auth;
  if (!direct) {
    auth = {
      agent: new SelectiveAgent(agentSocket, {
        selector: keySelector,
        onSignRequest: () => logger.info(
          `SSH agent signature requested for ${target.username}@${ep.host} — approve in 1Password if prompted`),
      }),
    };
  } else if (credential.type === 'password') {
    auth = { password: credential.password };
  } else {
    auth = { privateKey: credential.privateKey, ...(credential.passphrase ? { passphrase: credential.passphrase } : {}) };
  }

  return new Promise((resolve, reject) => {
    const client = new Client();
    let settled = false;
    let hostKeyResult;
    let kbdPrompts;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      client.removeAllListeners('ready');
      client.on('error', () => {});
      client.end();
      reject(explain(err, { target, hostKeyResult, agentSocket, kbdPrompts, credential }));
    };
    let passwordSent = false;

    // Many PAM gateways (OpenSSH + Linux-PAM) use `AuthenticationMethods
    // publickey,keyboard-interactive`: after the key is accepted they run a
    // keyboard-interactive round. When that round has no prompts it is a
    // formality (OpenSSH and ssh2 answer it automatically). When it does ask
    // for something (OTP, password) we refuse to guess: answering wrongly
    // could count as a failed 2FA attempt or lock the account.
    client.on('keyboard-interactive', (name, instructions, lang, prompts, finish) => {
      if (!prompts || prompts.length === 0) {
        finish([]);
        return;
      }
      // Direct password logins: sshd with KbdInteractiveAuthentication asks for
      // the password this way. Answer one hidden password prompt, once; a second
      // round means the password was wrong (answering again would only add failures).
      if (direct && credential.type === 'password' && !passwordSent && prompts.length === 1
        && !prompts[0].echo && PASSWORD_PROMPT_RE.test(prompts[0].prompt)) {
        passwordSent = true;
        finish([credential.password]);
        return;
      }
      if (direct && passwordSent) {
        finish([]);
        return;
      }
      kbdPrompts = prompts;
      logger.warn(`gateway asks for keyboard-interactive input: ${prompts.map((p) => p.prompt).join(' | ')}`);
      fail(Object.assign(new Error('keyboard-interactive prompts not supported'), { level: 'client-authentication' }));
    });

    client.once('ready', () => {
      if (settled) return;
      settled = true;
      client.removeListener('close', onEarlyClose);
      resolve({ client, hostKey: hostKeyResult });
    });
    client.on('error', fail);
    const onEarlyClose = () => fail(Object.assign(new Error('connection closed by gateway before authentication completed'), { level: 'client-socket' }));
    client.once('close', onEarlyClose);

    try {
      client.connect({
        host: ep.host,
        port: ep.port,
        username: target.username,
        ...auth,
        tryKeyboard: true,
        readyTimeout: ep.readyTimeoutMs,
        keepaliveInterval: ep.keepaliveIntervalMs,
        keepaliveCountMax: ep.keepaliveCountMax,
        algorithms: ep.algorithms,
        hostVerifier: (keyBlob) => {
          hostKeyResult = hostKeys.verify(`${ep.host}:${ep.port}`, keyBlob, ep.hostFingerprints);
          if (!hostKeyResult.ok) logger.error(hostKeyResult.reason);
          return hostKeyResult.ok;
        },
        debug: process.env.PAMSSH_SSH_DEBUG ? (msg) => logger.debug(`ssh2: ${msg}`) : undefined,
      });
    } catch (err) {
      fail(err);
    }
  });
}

/** Former name, kept for callers that inject or wrap it. */
export const connectPam = connectSsh;
