/**
 * MeshCentral 1.3.2 adapter. The gateway supplies an individual user's session;
 * MeshCentral remains the authority for account and device permissions.
 * Protocol reference: upstream meshuser.js, meshctrl.js and agents/meshcore.js.
 */
import http from 'node:http';
import https from 'node:https';
import { randomUUID, randomBytes } from 'node:crypto';
import WebSocket from 'ws';

const MAX_BYTES = 32 * 1024 * 1024;
const commandLocks = new Map();
const fileLocks = new Map();

export class MeshClientError extends Error {
  constructor(code, message, { outcome } = {}) {
    super(message);
    this.name = 'MeshClientError';
    this.code = code;
    if (outcome) this.outcome = outcome;
  }
}
const fail = (code, message, options) => new MeshClientError(code, message, options);
const unknown = () => fail('OUTCOME_UNKNOWN', 'Connection or deadline ended after dispatch; completion is unknown. Do not automatically resend.', { outcome: 'unknown' });
function integer(value, fallback, max, label) {
  const n = value ?? fallback;
  if (!Number.isSafeInteger(n) || n < 1 || n > max) throw fail('INVALID_ARGUMENT', 'Invalid ' + label + '.');
  return n;
}
function baseAddress(value) {
  let url;
  try { url = new URL(value); } catch { throw fail('INVALID_ARGUMENT', 'Invalid MeshCentral base URL.'); }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) ||
      url.username || url.password || url.search || url.hash) {
    throw fail('INVALID_ARGUMENT', 'MeshCentral requires HTTPS; HTTP is permitted only on loopback. Credentials, query strings and fragments are not allowed in the base URL.');
  }
  if (!url.pathname.endsWith('/')) url.pathname += '/';
  return url;
}
function validCookie(value) {
  if (typeof value !== 'string' || !value || value.length > 32768 || /[\r\n\0]/.test(value)) {
    throw fail('AUTH_FAILED', 'A valid MeshCentral session is required.');
  }
  return value;
}
function device(value) {
  if (typeof value !== 'string' || value.length > 1024 || !/^node\/[^/\s]*\/[^/\s]+$/.test(value)) {
    throw fail('INVALID_ARGUMENT', 'Use the full MeshCentral device identifier.');
  }
  return value;
}
function filePath(value, allowRoot = false) {
  if (typeof value !== 'string' || value.length > 32768 || /[\0\r\n]/.test(value) || (!value && !allowRoot)) {
    throw fail('INVALID_ARGUMENT', 'Invalid remote file path.');
  }
  return value;
}
function remoteError(result) {
  if (String(result) === 'Two-factor authentication required') return fail('MFA_SETUP_REQUIRED', 'Complete authenticator setup before device access.');
  if (/access denied|permission|not allowed/i.test(String(result))) return fail('ACCESS_DENIED', 'MeshCentral denied this operation for the authenticated user.');
  if (/not connected|offline|unable to route/i.test(String(result))) return fail('DEVICE_UNAVAILABLE', 'MeshCentral could not route the operation to the device.');
  return fail('REMOTE_REJECTED', 'MeshCentral rejected the operation.');
}
async function locked(locks, key, work) {
  const previous = locks.get(key) ?? Promise.resolve();
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const tail = previous.catch(() => {}).then(() => gate);
  locks.set(key, tail);
  await previous.catch(() => {});
  try { return await work(); }
  finally {
    release();
    if (locks.get(key) === tail) locks.delete(key);
  }
}
function socketOptions({ cookie, tlsCa, timeoutMs, maxBytes, origin }) {
  return {
    headers: { Cookie: cookie, Origin: origin },
    ca: tlsCa,
    rejectUnauthorized: true,
    followRedirects: false,
    handshakeTimeout: timeoutMs,
    maxPayload: Math.max(1024 * 1024, maxBytes + 65536),
    perMessageDeflate: false
  };
}

export class MeshClient {
  #base; #cookie; #ca; #timeout; #limit; #ws; #identity = null;
  #state = 'idle'; #connectPromise; #connectResolve; #connectReject; #connectTimer;
  #pending = new Map(); #authTail = Promise.resolve(); #tunnels = new Set();

  constructor({ baseUrl, cookie, tlsCa, timeoutMs = 30000, maxOutputBytes = 1024 * 1024 }) {
    this.#base = baseAddress(baseUrl);
    this.#cookie = validCookie(cookie);
    this.#ca = tlsCa;
    this.#timeout = integer(timeoutMs, 30000, 3600000, 'timeout');
    this.#limit = integer(maxOutputBytes, 1024 * 1024, MAX_BYTES, 'output limit');
  }
  get identity() { return this.#identity ? structuredClone(this.#identity) : null; }

  connect() {
    if (this.#state === 'connected') return Promise.resolve(this.identity);
    if (this.#state === 'connecting') return this.#connectPromise;
    if (this.#state !== 'idle') return Promise.reject(fail('DISCONNECTED', 'Create a new authenticated client after a closed connection.'));
    this.#state = 'connecting';
    this.#connectPromise = new Promise((resolve, reject) => {
      this.#connectResolve = resolve;
      this.#connectReject = reject;
    });
    this.#connectTimer = setTimeout(() => this.#abort(fail('CONNECTION_TIMEOUT', 'MeshCentral did not verify the session before the deadline.')), this.#timeout);
    const url = new URL('control.ashx', this.#base);
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    try {
      this.#ws = new WebSocket(url, socketOptions({
        cookie: this.#cookie, tlsCa: this.#ca, timeoutMs: this.#timeout,
        maxBytes: this.#limit, origin: this.#base.origin
      }));
      this.#ws.on('message', raw => this.#message(raw));
      this.#ws.on('error', () => this.#abort(fail('CONNECTION_FAILED', 'The MeshCentral connection failed.')));
      this.#ws.on('close', () => this.#abort(fail('DISCONNECTED', 'The MeshCentral connection closed.')));
      this.#ws.on('unexpected-response', (_request, response) => {
        response.resume();
        this.#abort(fail('AUTH_FAILED', 'MeshCentral did not accept the session.'));
      });
    } catch {
      this.#abort(fail('CONNECTION_FAILED', 'The MeshCentral connection could not be opened.'));
    }
    return this.#connectPromise;
  }

  close() { this.#abort(fail('DISCONNECTED', 'The MeshCentral connection was closed.')); }

  #abort(error) {
    if (this.#state === 'closed') return;
    this.#state = 'closed';
    clearTimeout(this.#connectTimer);
    this.#connectReject?.(error);
    this.#connectResolve = this.#connectReject = null;
    for (const entry of this.#pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(entry.mutation && entry.sent ? unknown() : error);
    }
    this.#pending.clear();
    for (const tunnel of this.#tunnels) tunnel.close();
    this.#tunnels.clear();
    if (this.#ws && this.#ws.readyState !== WebSocket.CLOSED) this.#ws.terminate();
  }

  #message(raw) {
    let message;
    try { message = JSON.parse(raw.toString()); } catch { return; }
    if (!message || typeof message !== 'object') return;
    if (message.action === 'close') {
      const challenge = /tokenrequired|2fa|secondfactor/i.test(String(message.msg));
      this.#abort(fail(challenge ? 'MFA_REQUIRED' : 'AUTH_FAILED', challenge ? 'MeshCentral requires a second factor.' : 'MeshCentral no longer accepts the session.'));
      return;
    }
    if (message.action === 'userinfo' && this.#state === 'connecting') {
      const user = message.userinfo;
      if (!user || typeof user._id !== 'string' || user._id.length > 1024 || !/^user\/[^/]*\/[^/]+$/.test(user._id)) {
        this.#abort(fail('AUTH_FAILED', 'MeshCentral returned an invalid authenticated identity.'));
        return;
      }
      this.#identity = structuredClone(user);
      this.#state = 'connected';
      clearTimeout(this.#connectTimer);
      this.#connectResolve?.(this.identity);
      this.#connectResolve = this.#connectReject = null;
      return;
    }
    const securityKey = '@security:' + message.action;
    const key = message.action === 'authcookie' ? '@authcookie' : (this.#pending.has(securityKey) ? securityKey : (message.responseid ?? message.tag));
    const entry = this.#pending.get(key);
    if (!entry) return;
    if (entry.kind === 'command') {
      if (message.action === 'runcommands') {
        // OK acknowledges dispatch only. A completed command arrives as msg/runcommands.
        if (typeof message.result === 'string' && message.result.toLowerCase() !== 'ok') {
          this.#settle(key, remoteError(message.result));
        }
        return;
      }
      if (message.action !== 'msg' || message.type !== 'runcommands' || typeof message.result !== 'string') return;
      if (Buffer.byteLength(message.result) > this.#limit) {
        this.#settle(key, fail('OUTPUT_LIMIT', 'Command completion was received, but its output exceeded the configured limit.', { outcome: 'received' }));
      } else {
        this.#settle(key, null, { output: message.result, completion: 'received' });
      }
      return;
    }
    if (message.action !== entry.action) return;
    if (message.result != null && String(message.result).toLowerCase() !== 'ok' && message.result !== entry.okResult) {
      this.#settle(key, remoteError(message.result));
    } else if (raw.length > this.#limit && entry.kind !== 'authcookie') {
      this.#settle(key, fail('OUTPUT_LIMIT', 'MeshCentral returned more data than the configured output limit.'));
    } else {
      this.#settle(key, null, message);
    }
  }
  #settle(key, error, value) {
    const entry = this.#pending.get(key);
    if (!entry) return;
    this.#pending.delete(key);
    clearTimeout(entry.timer);
    if (error) entry.reject(error); else entry.resolve(value);
  }
  async #request(payload, { timeoutMs = this.#timeout, kind = 'read', mutation = false, okResult } = {}) {
    await this.connect();
    if (this.#state !== 'connected' || this.#ws?.readyState !== WebSocket.OPEN) throw fail('DISCONNECTED', 'The MeshCentral connection is unavailable.');
    const id = randomUUID();
    const key = kind === 'authcookie' ? '@authcookie' : kind === 'account-security' ? '@security:' + payload.action : id;
    if (this.#pending.has(key)) throw fail('ACCOUNT_SECURITY_BUSY', 'An account security operation is already pending.');
    return new Promise((resolve, reject) => {
      const entry = { resolve, reject, kind, action: payload.action, mutation, okResult, sent: false };
      entry.timer = setTimeout(() => {
        this.#settle(key, mutation && entry.sent ? unknown() : fail('TIMEOUT', 'MeshCentral did not reply before the deadline.'));
        // Never reconnect or replay. Close this client so its queued commands do not run.
        if (mutation && entry.sent) this.#abort(fail('DISCONNECTED', 'A command outcome is unknown.'));
      }, timeoutMs);
      this.#pending.set(key, entry);
      try {
        entry.sent = true;
        this.#ws.send(JSON.stringify({ ...payload, responseid: id, tag: id }), error => {
          if (error) this.#settle(key, mutation ? unknown() : fail('DISCONNECTED', 'MeshCentral could not receive the request.'));
        });
      } catch {
        this.#settle(key, mutation ? unknown() : fail('DISCONNECTED', 'MeshCentral could not receive the request.'));
      }
    });
  }

  async beginTotpEnrollment() {
    const result = await this.#request({ action: 'otpauth-request' }, { kind: 'account-security' });
    if (result.err != null || typeof result.secret !== 'string' || !/^[A-Z2-7]{16,128}$/.test(result.secret)) throw fail('MFA_ENROLLMENT_UNAVAILABLE', 'MeshCentral did not issue a valid authenticator setup challenge.');
    return { secret: result.secret };
  }
  async finishTotpEnrollment({ secret, token }) {
    if (typeof secret !== 'string' || !/^[A-Z2-7]{16,128}$/.test(secret) || typeof token !== 'string' || !/^[0-9]{6}$/.test(token)) throw fail('INVALID_ARGUMENT', 'Use a valid authenticator setup key and six-digit token.');
    const result = await this.#request({ action: 'otpauth-setup', secret, token }, { kind: 'account-security', mutation: true });
    if (typeof result.success !== 'boolean') throw fail('MFA_ENROLLMENT_UNAVAILABLE', 'MeshCentral did not confirm authenticator setup.');
    return result.success;
  }

  async listAccounts() {
    const result = await this.#request({ action: 'users' });
    if (!Array.isArray(result.users)) throw fail('PROTOCOL_ERROR', 'MeshCentral returned an invalid account list.');
    return result.users.map(user => structuredClone(user));
  }
  async createAccount({ username, password, displayName, email }) {
    if (typeof username !== 'string' || !/^[a-z0-9][a-z0-9_.@-]{0,63}$/.test(username) || typeof password !== 'string' || password.length < 12 || password.length > 128 ||
        (displayName !== undefined && (typeof displayName !== 'string' || displayName.length > 256)) ||
        (email !== undefined && email !== '' && (typeof email !== 'string' || email.length > 320 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)))) throw fail('INVALID_ARGUMENT', 'Invalid invited account details.');
    const result = await this.#request({ action: 'adduser', username, pass: password, siteadmin: 0,
      ...(displayName ? { realname: displayName } : {}), ...(email ? { email } : {}) }, { mutation: true });
    if (result.result !== 'ok') throw fail('ACCOUNT_CREATE_UNCONFIRMED', 'MeshCentral did not confirm account creation.');
    return { created: true };
  }
  async addAccountToGroup({ username, userId, groupId, rights }) {
    if (typeof username !== 'string' || !/^[a-z0-9][a-z0-9_.@-]{0,63}$/.test(username) || typeof userId !== 'string' || !userId.startsWith('user/') || userId.split('/').at(-1) !== username ||
        typeof groupId !== 'string' || !groupId.startsWith('mesh/') || userId.split('/')[1] !== groupId.split('/')[1] || rights !== 131087) throw fail('INVALID_ARGUMENT', 'Invalid invited group membership.');
    const result = await this.#request({ action: 'addmeshuser', meshid: groupId, userid: userId, meshadmin: rights },
      { mutation: true, okResult: 'Added user ' + username });
    if (result.result !== 'Added user ' + username || result.success !== 1 || result.failed !== 0) throw fail('ACCOUNT_GRANT_UNCONFIRMED', 'MeshCentral did not confirm the exact account membership.');
    return { granted: true };
  }

  async createDeviceGroup({ name, description }) {
    if (typeof name !== 'string' || name.length < 1 || name.length > 128 || /[\x00-\x1f\x7f]/.test(name) ||
        typeof description !== 'string' || !/^ABIT-PAIRING\/v1:[0-9a-f-]{36}$/.test(description)) throw fail('INVALID_ARGUMENT', 'Invalid private device group.');
    const result = await this.#request({ action: 'createmesh', meshname: name, desc: description, meshtype: 2 }, { mutation: true });
    if (result.result !== 'ok' || typeof result.meshid !== 'string' || !/^mesh\/[^/]*\/[A-Za-z0-9@$]{64}$/.test(result.meshid)) throw fail('PAIRING_GROUP_UNCONFIRMED', 'MeshCentral did not confirm the private device group.');
    return { groupId: result.meshid };
  }

  async listDevices() {
    const data = await this.#request({ action: 'nodes' });
    if (!data.nodes || typeof data.nodes !== 'object' || Array.isArray(data.nodes)) throw fail('PROTOCOL_ERROR', 'MeshCentral returned an invalid device list.');
    return Object.entries(data.nodes).flatMap(([meshid, nodes]) => {
      if (!Array.isArray(nodes)) throw fail('PROTOCOL_ERROR', 'MeshCentral returned an invalid device list.');
      return nodes.map(node => ({
        _id: node._id, meshid: node.meshid ?? meshid, name: node.name,
        osdesc: node.osdesc, conn: node.conn ?? 0, agent: node.agent
      }));
    });
  }
  async listGroups() {
    const data = await this.#request({ action: 'meshes' });
    if (!Array.isArray(data.meshes)) throw fail('PROTOCOL_ERROR', 'MeshCentral returned an invalid group list.');
    return data.meshes.map(group => ({
      _id: group._id, name: group.name, desc: group.desc, mtype: group.mtype,
      links: group.links, creatorid: group.creatorid, creatorname: group.creatorname
    }));
  }
  async runCommand({ deviceId, command, shell = 'auto', runAsUser = 0, timeoutMs = this.#timeout }) {
    device(deviceId);
    if (typeof command !== 'string' || !command || Buffer.byteLength(command) > 65535 || command.includes('\0')) throw fail('INVALID_ARGUMENT', 'Command must contain 1 to 65535 bytes and no NUL characters.');
    const types = { auto: 0, cmd: 1, powershell: 2, sh: 3, bash: 3 };
    if (!Object.hasOwn(types, shell) || ![0, 1, 2].includes(runAsUser)) throw fail('INVALID_ARGUMENT', 'Invalid shell or execution account mode.');
    // MeshAgent keeps PowerShell -Command - stdin open and appends its own exit.
    // End the script block with a blank line before that appended command.
    // MeshAgent type 3 always starts /bin/sh (dash on Ubuntu), even for
    // explicit Bash requests. Quote the complete script as one Bash argument.
    // The outer POSIX shell cannot interpolate or execute its contents.
    const cmds = shell === 'powershell' ? command + '\r\n\r\n' :
      shell === 'bash' ? '/bin/bash -c ' + "'" + command.replaceAll("'", "'\\''") + "'" : command;
    if (Buffer.byteLength(cmds) > 65535) throw fail('INVALID_ARGUMENT', 'Command including its stdin terminator must not exceed 65535 bytes.');
    const timeout = integer(timeoutMs, this.#timeout, 3600000, 'timeout');
    return locked(commandLocks, this.#base.href + deviceId, () => this.#request({
      action: 'runcommands', nodeids: [deviceId], type: types[shell],
      cmds, runAsUser, reply: true
    }, { timeoutMs: timeout, kind: 'command', mutation: true }));
  }

  async #authCookies() {
    const task = this.#authTail.catch(() => {}).then(() => this.#request({ action: 'authcookie' }, { kind: 'authcookie' }));
    this.#authTail = task.then(() => {}, () => {});
    const result = await task;
    if (typeof result.cookie !== 'string' || typeof result.rcookie !== 'string' ||
        result.cookie.length > 16384 || result.rcookie.length > 16384) {
      throw fail('PROTOCOL_ERROR', 'MeshCentral did not issue valid relay credentials.');
    }
    return result;
  }
  async #fileTunnel(deviceId) {
    device(deviceId);
    const credentials = await this.#authCookies();
    const id = randomBytes(16).toString('hex');
    const query = new URLSearchParams({ p: '5', nodeid: deviceId, id });
    const agentUrl = '*' + this.#base.pathname + 'meshrelay.ashx?' + query + '&rauth=' + encodeURIComponent(credentials.rcookie);
    const relayUrl = new URL('meshrelay.ashx', this.#base);
    relayUrl.protocol = relayUrl.protocol === 'https:' ? 'wss:' : 'ws:';
    relayUrl.search = new URLSearchParams({ browser: '1', p: '5', nodeid: deviceId, id, auth: credentials.cookie }).toString();
    const tunnel = new FileTunnel(relayUrl, socketOptions({
      cookie: this.#cookie, tlsCa: this.#ca, timeoutMs: this.#timeout,
      maxBytes: this.#limit, origin: this.#base.origin
    }), this.#timeout, this.#limit, () => this.#tunnels.delete(tunnel));
    this.#tunnels.add(tunnel);
    try {
      await Promise.all([
        tunnel.ready(),
        this.#request({ action: 'msg', nodeid: deviceId, type: 'tunnel', usage: 5, value: agentUrl })
      ]);
      tunnel.send('5');
      return tunnel;
    } catch (error) {
      tunnel.close();
      throw error;
    }
  }
  async listFiles({ deviceId, path }) {
    filePath(path, true);
    const tunnel = await this.#fileTunnel(deviceId);
    try {
      const reqid = randomUUID();
      tunnel.sendJSON({ action: 'ls', path, reqid });
      const result = await tunnel.json(message => message.reqid === reqid);
      if (!Array.isArray(result.dir)) throw fail('REMOTE_REJECTED', 'The remote directory could not be listed.');
      return { path: result.path, dir: result.dir };
    } finally { tunnel.close(); }
  }
  async readFile({ deviceId, path, maxBytes = this.#limit }) {
    filePath(path);
    const limit = integer(maxBytes, this.#limit, this.#limit, 'file read limit');
    const tunnel = await this.#fileTunnel(deviceId);
    const id = randomUUID();
    try {
      tunnel.sendJSON({ action: 'download', sub: 'start', id, path });
      const start = await tunnel.json(message => message.action === 'download' && message.id === id);
      if (start.sub !== 'start') throw fail('REMOTE_REJECTED', 'The remote file could not be opened.');
      tunnel.sendJSON({ action: 'download', sub: 'startack', id });
      const chunks = [];
      let size = 0;
      while (true) {
        const raw = await tunnel.next();
        if (raw[0] === 123) {
          let message;
          try { message = JSON.parse(raw.toString()); } catch { throw fail('PROTOCOL_ERROR', 'Invalid file-transfer response.'); }
          if (message.action === 'download' && message.id === id && message.sub === 'cancel') throw fail('REMOTE_REJECTED', 'The remote file transfer was canceled.');
          continue;
        }
        if (raw.length < 4) throw fail('PROTOCOL_ERROR', 'Invalid file-transfer frame.');
        size += raw.length - 4;
        if (size > limit) throw fail('OUTPUT_LIMIT', 'Remote file exceeds the configured read limit.');
        chunks.push(Buffer.from(raw.subarray(4)));
        if (raw[3] & 1) return Buffer.concat(chunks, size);
        tunnel.sendJSON({ action: 'download', sub: 'ack', id });
      }
    } finally { tunnel.close(); }
  }
  async writeFile({ deviceId, path, data }) {
    device(deviceId);
    // A directory and basename are explicit because the remote OS may differ.
    if (!path || typeof path !== 'object' || typeof path.name !== 'string' ||
        !path.name || path.name === '.' || path.name === '..' || /[\\/\0\r\n]/.test(path.name)) {
      throw fail('INVALID_ARGUMENT', 'Upload path must be { directory, name }, with a single basename.');
    }
    filePath(path.directory);
    if (!Buffer.isBuffer(data) && !(data instanceof Uint8Array) && typeof data !== 'string') throw fail('INVALID_ARGUMENT', 'File data must be a Buffer, Uint8Array or string.');
    const bytes = Buffer.from(data);
    if (bytes.length > this.#limit) throw fail('OUTPUT_LIMIT', 'Upload exceeds the configured file limit.');
    return locked(fileLocks, this.#base.href + deviceId + '/' + path.directory + '/' + path.name, async () => {
      const tunnel = await this.#fileTunnel(deviceId);
      const reqid = randomUUID();
      try {
        tunnel.sendJSON({ action: 'upload', path: path.directory, name: path.name, size: bytes.length, reqid }, true);
        let response = await tunnel.json(message => message.reqid === reqid);
        if (response.action !== 'uploadstart') throw fail('REMOTE_REJECTED', 'MeshCentral could not open the upload target.');
        for (let offset = 0; offset < bytes.length; offset += 65564) {
          let chunk = bytes.subarray(offset, Math.min(offset + 65564, bytes.length));
          if (chunk[0] === 0 || chunk[0] === 123) chunk = Buffer.concat([Buffer.from([0]), chunk]);
          tunnel.send(chunk, true);
          response = await tunnel.json(message => message.reqid === reqid);
          if (response.action !== 'uploadack') throw unknown();
        }
        tunnel.sendJSON({ action: 'uploaddone', reqid }, true);
        response = await tunnel.json(message => message.reqid === reqid);
        if (response.action !== 'uploaddone') throw unknown();
        return { bytesWritten: bytes.length, completion: 'received' };
      } finally { tunnel.close(); }
    });
  }
}

class FileTunnel {
  #socket; #queue = []; #queuedBytes = 0; #waiter; #error; #timer;
  #limit; #mutation = false; #onClose; #closed = false;
  constructor(url, options, timeoutMs, maxBytes, onClose) {
    this.#limit = Math.max(65536, maxBytes);
    this.#onClose = onClose;
    this.#socket = new WebSocket(url, options);
    this.#timer = setTimeout(() => this.#fail(fail('TIMEOUT', 'Remote file transfer exceeded its deadline.')), timeoutMs);
    this.#socket.on('message', raw => {
      const data = Buffer.from(raw);
      if (data[0] === 123) {
        let message;
        try { message = JSON.parse(data.toString()); } catch { /* handled by consumer */ }
        if (message?.ctrlChannel === '102938' || message?.ctrlChannel === 102938) {
          if (message.type === 'ping') this.sendJSON({ ctrlChannel: '102938', type: 'pong' });
          return;
        }
      }
      if (this.#waiter) {
        const waiter = this.#waiter;
        this.#waiter = null;
        waiter.resolve(data);
      } else {
        this.#queuedBytes += data.length;
        if (this.#queuedBytes > this.#limit + 65536 || this.#queue.length >= 128) {
          this.#fail(fail('OUTPUT_LIMIT', 'Remote file-transfer buffering exceeded its limit.'));
          return;
        }
        this.#queue.push(data);
      }
    });
    this.#socket.on('error', () => this.#fail(fail('CONNECTION_FAILED', 'The remote file-transfer connection failed.')));
    this.#socket.on('close', () => this.#fail(fail('DISCONNECTED', 'The remote file-transfer connection closed.')));
    this.#socket.on('unexpected-response', (_request, response) => { response.resume(); this.#fail(fail('AUTH_FAILED', 'MeshCentral did not authorize the file-transfer connection.')); });
  }
  #fail(error) {
    if (this.#error) return;
    this.#error = this.#mutation ? unknown() : error;
    clearTimeout(this.#timer);
    if (this.#waiter) { this.#waiter.reject(this.#error); this.#waiter = null; }
    this.#socket.terminate();
  }
  async ready() {
    while (true) {
      const value = (await this.next()).toString();
      if (value === 'c' || value === 'cr') return;
      if (value.startsWith('{')) continue;
      throw fail('PROTOCOL_ERROR', 'Invalid MeshCentral relay handshake.');
    }
  }
  next() {
    if (this.#queue.length) {
      const data = this.#queue.shift();
      this.#queuedBytes -= data.length;
      return Promise.resolve(data);
    }
    if (this.#error) return Promise.reject(this.#error);
    if (this.#waiter) return Promise.reject(fail('PROTOCOL_ERROR', 'Concurrent file-transfer reads are not supported.'));
    return new Promise((resolve, reject) => { this.#waiter = { resolve, reject }; });
  }
  async json(predicate) {
    while (true) {
      const raw = await this.next();
      if (raw.length > this.#limit) throw fail('OUTPUT_LIMIT', 'Remote file response exceeds its limit.');
      let message;
      try { message = JSON.parse(raw.toString()); } catch { throw fail('PROTOCOL_ERROR', 'Invalid remote file response.'); }
      if (predicate(message)) return message;
    }
  }
  send(data, mutation = false) {
    if (this.#error) throw this.#error;
    if (this.#socket.readyState !== WebSocket.OPEN) throw this.#mutation ? unknown() : fail('DISCONNECTED', 'The remote file-transfer connection is unavailable.');
    if (mutation) this.#mutation = true;
    try { this.#socket.send(data, error => { if (error) this.#fail(fail('DISCONNECTED', 'Remote file-transfer send failed.')); }); }
    catch { this.#fail(fail('DISCONNECTED', 'Remote file-transfer send failed.')); throw this.#error; }
  }
  sendJSON(data, mutation = false) { this.send(JSON.stringify(data), mutation); }
  close() {
    if (this.#closed) return;
    this.#closed = true;
    clearTimeout(this.#timer);
    this.#fail(fail('DISCONNECTED', 'The remote file-transfer connection was closed.'));
    this.#onClose();
  }
}

function updateCookies(jar, values = []) {
  for (const value of values) {
    const pair = value.split(';', 1)[0];
    const i = pair.indexOf('=');
    if (i <= 0 || /[\r\n\0]/.test(pair)) continue;
    const name = pair.slice(0, i);
    if (/max-age\s*=\s*0(?:;|$)/i.test(value)) jar.delete(name);
    else jar.set(name, pair.slice(i + 1));
  }
}
function cookieHeader(jar) { return [...jar].map(([name, value]) => name + '=' + value).join('; '); }
function loginRequest(url, { method, body, cookie, tlsCa, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const headers = { Accept: 'text/html', Origin: url.origin };
    if (cookie) headers.Cookie = cookie;
    if (body != null) {
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
      headers['Content-Length'] = Buffer.byteLength(body);
    }
    const request = (url.protocol === 'https:' ? https : http).request(url, {
      method, headers, ca: tlsCa, rejectUnauthorized: true
    }, response => {
      const chunks = [];
      let size = 0;
      response.on('data', chunk => {
        size += chunk.length;
        if (size > 4 * 1024 * 1024) {
          request.destroy();
          reject(fail('OUTPUT_LIMIT', 'MeshCentral login response exceeded its size limit.'));
        } else chunks.push(chunk);
      });
      response.on('end', () => resolve({
        status: response.statusCode, headers: response.headers,
        body: Buffer.concat(chunks).toString('utf8')
      }));
      response.on('error', () => reject(fail('CONNECTION_FAILED', 'MeshCentral login response could not be read.')));
    });
    const timer = setTimeout(() => { request.destroy(); reject(fail('CONNECTION_TIMEOUT', 'MeshCentral login exceeded its deadline.')); }, timeoutMs);
    request.on('close', () => clearTimeout(timer));
    request.on('error', () => reject(fail('CONNECTION_FAILED', 'Could not connect securely to MeshCentral.')));
    if (body != null) request.write(body);
    request.end();
  });
}

// Revalidate the exact existing provider session and accept only cookies
// actually supplied by MeshCentral. Never replay a Windows password or mint authority.
export async function renewMeshSession({baseUrl,cookie,userId,tlsCa,timeoutMs=30000}){
  const base=baseAddress(baseUrl),timeout=integer(timeoutMs,30000,120000,'renewal timeout');
  const jar=new Map(validCookie(cookie).split(';').map(part=>{const p=part.trim(),i=p.indexOf('=');return [p.slice(0,i),p.slice(i+1)];}));
  const response=await loginRequest(base,{method:'GET',cookie:cookieHeader(jar),tlsCa,timeoutMs:timeout});
  if(response.status===401||response.status===403)throw fail('AUTH_FAILED','MeshCentral rejected the remembered session.');
  if(response.status<200||response.status>=300)throw fail('CONNECTION_FAILED','MeshCentral could not verify the remembered session.');
  updateCookies(jar,response.headers['set-cookie']);
  if(!jar.has('xid')||!jar.has('xid.sig')||!jar.get('xid')||!jar.get('xid.sig'))throw fail('AUTH_FAILED','MeshCentral did not retain the remembered session.');
  const renewed=cookieHeader(jar),client=new MeshClient({baseUrl:base.href,cookie:renewed,tlsCa,timeoutMs:timeout});
  try{
    const identity=await client.connect();
    if(identity._id!==userId)throw fail('AUTH_FAILED','MeshCentral returned a different identity.');
    await client.listDevices();
    return {cookie:renewed,identity};
  }finally{client.close();}
}

export async function loginMesh({ baseUrl, username, password, token, tlsCa, timeoutMs = 30000 }) {
  const base = baseAddress(baseUrl);
  const timeout = integer(timeoutMs, 30000, 120000, 'login timeout');
  if (typeof username !== 'string' || !username || username.length > 256 ||
      typeof password !== 'string' || !password || password.length > 4096 ||
      (token != null && (typeof token !== 'string' || token.length > 512))) {
    throw fail('INVALID_ARGUMENT', 'Invalid sign-in fields.');
  }
  const form = new URLSearchParams({ action: 'login', username, password });
  if (token) form.set('token', token);
  const jar = new Map();
  let url = new URL('login', base), method = 'POST', body = form.toString(), response;
  const deadline = Date.now() + timeout;
  for (let redirects = 0; redirects <= 4; redirects++) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw fail('CONNECTION_TIMEOUT', 'MeshCentral login exceeded its deadline.');
    response = await loginRequest(url, { method, body, cookie: cookieHeader(jar), tlsCa, timeoutMs: remaining });
    updateCookies(jar, response.headers['set-cookie']);
    if (![301, 302, 303, 307, 308].includes(response.status)) break;
    if (redirects === 4 || !response.headers.location) throw fail('AUTH_FAILED', 'MeshCentral login redirected too many times.');
    let target;
    try { target = new URL(response.headers.location, url); } catch { throw fail('AUTH_FAILED', 'MeshCentral returned an invalid sign-in redirect.'); }
    if (target.origin !== base.origin || target.username || target.password) throw fail('AUTH_FAILED', 'MeshCentral login attempted an unsupported external redirect.');
    url = target;
    if ([301, 302, 303].includes(response.status)) { method = 'GET'; body = null; }
  }
  const challenge = /\bloginMode\s*=\s*['"]?4\b/.test(response.body);
  if (challenge) throw fail(token ? 'MFA_INVALID' : 'MFA_REQUIRED', token ? 'MeshCentral did not accept the second factor.' : 'MeshCentral requires a second factor or interactive sign-in.');
  if (response.status < 200 || response.status >= 300) throw fail('AUTH_FAILED', 'MeshCentral did not accept the sign-in.');
  const cookie = cookieHeader(jar);
  if (!jar.has('xid') || !jar.has('xid.sig')) throw fail('AUTH_FAILED', 'MeshCentral did not issue a verified session.');
  const client = new MeshClient({ baseUrl: base.href, cookie, tlsCa, timeoutMs: Math.max(1, deadline - Date.now()) });
  try {
    const identity = await client.connect();
    try { await client.listDevices(); }
    catch (error) {
      if (error.code === 'MFA_SETUP_REQUIRED') return { cookie, identity, enrollmentRequired: true };
      throw error;
    }
    return { cookie, identity };
  } catch (error) {
    if (error.code === 'MFA_REQUIRED') throw fail(token ? 'MFA_INVALID' : 'MFA_REQUIRED', 'MeshCentral requires a valid second factor.');
    if (['AUTH_FAILED', 'DISCONNECTED'].includes(error.code)) throw fail('AUTH_FAILED', 'MeshCentral did not verify the sign-in.');
    throw error;
  } finally { client.close(); }
}
