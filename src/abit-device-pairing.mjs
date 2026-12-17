import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { lstat, readFile } from 'node:fs/promises';
import path from 'node:path';
import express from 'express';
import admission from './abit-device-admission.cjs';
import { createMeshDeviceProvisioningBackend } from './abit-mesh-device-provisioning.mjs';
import {remoteBrandHead,remoteBrandStyles,renderRemoteBrand} from './abit-remote-brand.mjs';

const sha = value => createHash('sha256').update(value).digest('hex');
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
const groupPattern = /^mesh\/[^/]*\/[A-Za-z0-9@$]{64}$/;
const nodePattern = /^node\/[^/]*\/[A-Za-z0-9@$]{64}$/;
const userPattern = /^user\/[^/]*\/[^/]{1,256}$/;
const terminal = new Set(['denied', 'failed', 'revoked', 'expired']);
const nodePin = Object.freeze({
  version: '24.24.0', url: 'https://nodejs.org/dist/v24.24.0/node-v24.24.0-win-x64.zip',
  sha256: '97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc'
});
const escape = value => String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fault = (code, status = 400) => Object.assign(new Error(code), { code, status });
const seconds = () => Math.floor(Date.now() / 1000);
function codeValue(value) { return typeof value === 'string' && /^[A-Z2-9]{4}-?[A-Z2-9]{4}$/i.test(value) ? value.replace('-', '').toUpperCase() : ''; }
function displayCode(value) { return value.slice(0, 4) + '-' + value.slice(4); }
function newCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789', bytes = randomBytes(8);
  return [...bytes].map(value => alphabet[value & 31]).join('');
}
function page(title, body) {
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + escape(title) +
    ' | ABiT Remote</title>' + remoteBrandHead + '<style>' + remoteBrandStyles + 'body{font:16px system-ui;max-width:650px;margin:3rem auto;padding:1rem;color:#142238;background:#f5f7fb}main{background:#fff;padding:2rem;border-radius:12px}label{display:block;margin:1rem 0}input,button{padding:.7rem;font:inherit}button{margin:1rem .5rem 0 0}code{font-size:1.3em}small{display:block;margin:1rem 0}.detail{overflow-wrap:anywhere}</style></head><body><main>' + renderRemoteBrand() + '<h1>' +
    escape(title) + '</h1>' + body + '</main></body></html>';
}

export function prepareDevicePairingRegistry(db) {
  admission.prepareDeviceAdmissionRegistry(db);
  db.exec(`CREATE TABLE IF NOT EXISTS abit_device_pairings (
    id TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE, token_hash TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL, platform TEXT NOT NULL, architecture TEXT NOT NULL,
    state TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    owner_user_id TEXT, owner_session_id TEXT, group_id TEXT UNIQUE,
    package_enc TEXT, delivered_at INTEGER, last_poll_at INTEGER, failure_code TEXT, revoked_at INTEGER
  );
  CREATE INDEX IF NOT EXISTS abit_device_pairings_owner ON abit_device_pairings(owner_user_id);
  CREATE TABLE IF NOT EXISTS abit_device_pairing_rates (rate_key TEXT PRIMARY KEY, window_start INTEGER NOT NULL, count INTEGER NOT NULL);
  `);
}

export function createDevicePairing({
  db, dbPath, encrypt, decrypt, time = seconds, publicUrl, meshBaseUrl, tlsCa,
  authenticateDashboard, dashboardCsrf, requireDashboardCsrf, resolveDashboardSession,
  artifacts, backend, ttlSeconds = 900, maxPending = 100
}) {
  const origin = new URL(publicUrl);
  if (origin.protocol !== 'https:' && !(origin.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(origin.hostname))) throw new Error('Device pairing requires HTTPS.');
  if (origin.pathname !== '/' || origin.username || origin.password || origin.search || origin.hash) throw new Error('Device pairing requires a public origin.');
  if (!db || !path.isAbsolute(dbPath || '') || [encrypt, decrypt, authenticateDashboard, dashboardCsrf, requireDashboardCsrf, resolveDashboardSession].some(value => typeof value !== 'function') ||
      !Number.isSafeInteger(ttlSeconds) || ttlSeconds < 60 || ttlSeconds > 1800 || !Number.isSafeInteger(maxPending) || maxPending < 1 || maxPending > 1000) throw new Error('Device pairing private state and auth callbacks are required.');
  const native = artifacts?.nativeAgent, bootstrap = artifacts?.bootstrap;
  if (!native || !path.isAbsolute(native.path || '') || !/^[0-9a-f]{96}$/.test(native.sha384 || '') || !Number.isSafeInteger(native.size) || native.size < 1024 || native.size > 16 * 1024 * 1024 ||
      !bootstrap || bootstrap.url !== origin.origin + '/install/windows-bootstrap.ps1' || !/^[0-9a-f]{64}$/.test(bootstrap.sha256 || '') ||
      !artifacts.nodeRuntime || Object.keys(nodePin).some(key => artifacts.nodeRuntime[key] !== nodePin[key])) throw new Error('Device pairing requires exact verified artifact pins.');
  // Linux stays disabled until the release loader supplies independently verified pins.
  // No request may select an artifact path, URL, or architecture outside this registry.
  const linux = artifacts?.linuxX64;
  if (linux !== undefined) {
    const agent = linux?.nativeAgent, helper = linux?.bootstrap, runtime = linux?.nodeRuntime;
    if (!agent || !path.isAbsolute(agent.path || '') || !/^[0-9a-f]{96}$/.test(agent.sha384 || '') ||
        !Number.isSafeInteger(agent.size) || agent.size < 1024 || agent.size > 16 * 1024 * 1024 ||
        helper?.url !== origin.origin + '/install/linux-bootstrap.sh' || !/^[0-9a-f]{64}$/.test(helper.sha256 || '') ||
        runtime?.version !== nodePin.version || runtime?.url !== origin.origin + '/install/node-v24.24.0-linux-x64.tar.xz' ||
        !/^[0-9a-f]{64}$/.test(runtime.sha256 || '')) throw new Error('Linux pairing requires exact verified artifact pins.');
  }
  const variants = new Map([['win32:x64', { nativeAgent: { ...native }, bootstrap: { ...bootstrap }, nodeRuntime: nodePin }]]);
  if (linux) variants.set('linux:x64', {
    nativeAgent: { ...linux.nativeAgent }, bootstrap: { ...linux.bootstrap }, nodeRuntime: { ...linux.nodeRuntime }
  });
  function packageFor(row) {
    const variant = variants.get(row.platform + ':' + row.architecture);
    if (!variant) throw fault('PAIRING_ARTIFACT_UNAVAILABLE', 409);
    return variant;
  }
  prepareDevicePairingRegistry(db);
  const nativeBackend = backend || createMeshDeviceProvisioningBackend({ baseUrl: meshBaseUrl, publicUrl, tlsCa });
  const router = express.Router();
  let closed = false;
  function transaction(fn) {
    db.exec('BEGIN IMMEDIATE');
    try { const result = fn(); db.exec('COMMIT'); return result; }
    catch (error) { db.exec('ROLLBACK'); throw error; }
  }
  function cleanup() {
    const now = time();
    // Only never-approved anonymous challenges may disappear. Group admission and
    // revocation rows are durable, including orphaned/uncertain provisioning.
    db.prepare("DELETE FROM abit_device_pairings WHERE state='pending' AND owner_user_id IS NULL AND expires_at<=?").run(now);
    db.prepare('DELETE FROM abit_device_pairing_rates WHERE window_start<?').run(now - 86400);
    db.prepare("UPDATE abit_device_pairings SET state='expired',package_enc=NULL WHERE expires_at<=? AND state IN ('approved','delivered','bound') AND NOT EXISTS (SELECT 1 FROM abit_device_admissions a WHERE a.pairing_id=abit_device_pairings.id AND a.state='accepted')").run(now);
  }
  function rate(key, limit, period) {
    const now = time(), hashed = sha(key);
    return transaction(() => {
      const row = db.prepare('SELECT * FROM abit_device_pairing_rates WHERE rate_key=?').get(hashed);
      if (!row || row.window_start <= now - period) { db.prepare('INSERT OR REPLACE INTO abit_device_pairing_rates VALUES (?,?,1)').run(hashed, now); return true; }
      if (row.count >= limit) return false;
      db.prepare('UPDATE abit_device_pairing_rates SET count=count+1 WHERE rate_key=?').run(hashed);
      return true;
    });
  }
  function authenticated(context) {
    if (!context || !userPattern.test(context.userId || '') || typeof context.sessionId !== 'string' || !context.sessionId || context.expiresAt <= time() || !context.meshCookie) throw fault('PAIRING_SIGN_IN_REQUIRED', 401);
    return context;
  }
  function ownerSession(row) {
    const context = resolveDashboardSession(row.owner_session_id, row.owner_user_id);
    if (!context || context.userId !== row.owner_user_id || context.sessionId !== row.owner_session_id || context.expiresAt <= time()) throw fault('PAIRING_APPROVAL_SESSION_EXPIRED', 409);
    return authenticated(context);
  }
  function byDevice(pairingId, deviceToken, { allowConnected = true } = {}) {
    if (closed || !uuid.test(pairingId || '') || !tokenPattern.test(deviceToken || '')) throw fault('PAIRING_DEVICE_UNAUTHORIZED', 403);
    const row = db.prepare('SELECT * FROM abit_device_pairings WHERE id=? AND token_hash=?').get(pairingId, sha(deviceToken));
    if (!row) throw fault('PAIRING_DEVICE_UNAUTHORIZED', 403);
    if (row.expires_at <= time()) throw fault('PAIRING_DEVICE_EXPIRED', 410);
    if (!allowConnected && row.state === 'connected') throw fault('PAIRING_ALREADY_COMPLETED', 409);
    return row;
  }
  function describe(row) {
    const record = row.group_id ? db.prepare('SELECT node_id,state FROM abit_device_admissions WHERE group_id=?').get(row.group_id) : null;
    let state = row.state;
    if (!terminal.has(state) && state !== 'connected' && row.expires_at <= time() && record?.state !== 'accepted') state = 'expired';
    return { pairingId: row.id, state, hostname: row.hostname, platform: row.platform, architecture: row.architecture, expiresAt: row.expires_at, intervalSeconds: 5,
      ...(row.owner_user_id ? { ownerUserId: row.owner_user_id, groupId: row.group_id } : {}),
      ...(record?.node_id ? { nodeId: record.node_id } : {}) };
  }
  function start(input, rateKey = 'internal') {
    if (closed || typeof input?.platform !== 'string' || input.architecture !== 'x64' || !variants.has(input.platform + ':x64') || typeof input.hostname !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(input.hostname)) throw fault('PAIRING_DEVICE_INVALID');
    cleanup();
    if (!rate('start:' + rateKey, 5, 300)) throw fault('PAIRING_RATE_LIMITED', 429);
    const pairingId = randomUUID(), deviceToken = randomBytes(32).toString('base64url'), userCode = newCode(), expiresAt = time() + ttlSeconds;
    const changed = db.prepare("INSERT INTO abit_device_pairings(id,code_hash,token_hash,hostname,platform,architecture,state,created_at,expires_at) SELECT ?,?,?,?,?,?,'pending',?,? WHERE (SELECT count(*) FROM abit_device_pairings WHERE state IN ('pending','provisioning') AND expires_at>?)<?")
      .run(pairingId, sha(userCode), sha(deviceToken), input.hostname, input.platform, input.architecture, time(), expiresAt, time(), maxPending).changes;
    if (changed !== 1) throw fault('PAIRING_CAPACITY_REACHED', 503);
    return { protocolVersion: 1, pairingId, userCode: displayCode(userCode), deviceToken,
      verificationUri: origin.origin + '/pair/approve', verificationUriComplete: origin.origin + '/pair/approve?code=' + displayCode(userCode), expiresAt, intervalSeconds: 5 };
  }
  function findCode(value) {
    const code = codeValue(value);
    if (!code) throw fault('PAIRING_CODE_INVALID', 404);
    const row = db.prepare('SELECT * FROM abit_device_pairings WHERE code_hash=?').get(sha(code));
    if (!row || row.expires_at <= time()) throw fault('PAIRING_CODE_EXPIRED', 404);
    return row;
  }
  async function approve(context, { userCode, decision = 'approve' }) {
    authenticated(context);
    if (!rate('approve:' + context.sessionId, 12, 300)) throw fault('PAIRING_RATE_LIMITED', 429);
    const row = findCode(userCode);
    if (decision !== 'approve' && decision !== 'deny') throw fault('PAIRING_DECISION_INVALID');
    if (decision === 'approve') packageFor(row);
    const next = decision === 'deny' ? 'denied' : 'provisioning';
    if (db.prepare("UPDATE abit_device_pairings SET state=?,owner_user_id=?,owner_session_id=? WHERE id=? AND state='pending' AND expires_at>?")
      .run(next, context.userId, context.sessionId, row.id, time()).changes !== 1) throw fault('PAIRING_ALREADY_DECIDED', 409);
    if (next === 'denied') return describe(db.prepare('SELECT * FROM abit_device_pairings WHERE id=?').get(row.id));
    let registeredGroup = null;
    try {
      const result = await nativeBackend.provision({
        pairingId: row.id, hostname: row.hostname, userId: context.userId, meshCookie: context.meshCookie,
        onGroupCreated(groupId) {
          if (!groupPattern.test(groupId || '') || groupId.split('/')[1] !== context.userId.split('/')[1] || registeredGroup) throw fault('PAIRING_GROUP_UNCONFIRMED', 502);
          transaction(() => {
            const fresh = db.prepare('SELECT * FROM abit_device_pairings WHERE id=?').get(row.id);
            if (fresh.state !== 'provisioning' || fresh.expires_at <= time()) throw fault('PAIRING_CODE_EXPIRED', 409);
            db.prepare("INSERT INTO abit_device_admissions(group_id,pairing_id,owner_user_id,state,first_admit_until) VALUES (?,?,?,'pending',?)").run(groupId, row.id, context.userId, row.expires_at);
            db.prepare('UPDATE abit_device_pairings SET group_id=? WHERE id=?').run(groupId, row.id);
          });
          registeredGroup = groupId;
        }
      });
      if (result.ownerUserId !== context.userId || result.groupId !== registeredGroup || !/^[0-9a-f]{96}$/.test(result.settingsSha384 || '') ||
          typeof result.settingsBase64 !== 'string' || result.settingsBase64.length > 180224 ||
          createHash('sha384').update(Buffer.from(result.settingsBase64, 'base64')).digest('hex') !== result.settingsSha384) throw fault('PAIRING_PACKAGE_UNCONFIRMED', 502);
      ownerSession(db.prepare('SELECT * FROM abit_device_pairings WHERE id=?').get(row.id));
      const encrypted = encrypt(JSON.stringify({ settingsBase64: result.settingsBase64, settingsSha384: result.settingsSha384 }), 'device-pairing:' + row.id + ':' + context.userId);
      if (db.prepare("UPDATE abit_device_pairings SET state='approved',package_enc=? WHERE id=? AND state='provisioning' AND expires_at>?").run(encrypted, row.id, time()).changes !== 1) throw fault('PAIRING_CODE_EXPIRED', 409);
      return describe(db.prepare('SELECT * FROM abit_device_pairings WHERE id=?').get(row.id));
    } catch {
      transaction(() => {
        db.prepare("UPDATE abit_device_pairings SET state='failed',package_enc=NULL,failure_code='PAIRING_PROVISION_UNCONFIRMED' WHERE id=? AND state='provisioning'").run(row.id);
        db.prepare("UPDATE abit_device_admissions SET state='revoked',revoked_at=? WHERE pairing_id=?").run(time(), row.id);
      });
      throw fault('PAIRING_PROVISION_UNCONFIRMED', 502);
    }
  }
  async function poll({ pairingId, deviceToken }) {
    const row = byDevice(pairingId, deviceToken), now = time();
    if (row.last_poll_at != null && now - row.last_poll_at < 5) throw fault('PAIRING_POLL_TOO_FAST', 429);
    db.prepare('UPDATE abit_device_pairings SET last_poll_at=? WHERE id=?').run(now, row.id);
    let result = describe(row);
    if (['bound', 'connected'].includes(row.state) && result.state !== 'expired') {
      const record = db.prepare('SELECT * FROM abit_device_admissions WHERE group_id=?').get(row.group_id);
      if (record?.state === 'revoked') return { ...result, state: 'revoked', online: false };
      if (record?.state === 'accepted') {
        const context = ownerSession(row);
        const proof = await nativeBackend.checkOnline({ pairingId: row.id, groupId: row.group_id, nodeId: record.node_id, userId: context.userId, meshCookie: context.meshCookie });
        const fresh = db.prepare('SELECT * FROM abit_device_admissions WHERE group_id=?').get(row.group_id);
        if (fresh?.state !== 'accepted') return { ...result, state: 'revoked', online: false };
        if (proof.online === true && proof.nodeId === record.node_id) {
          db.prepare("UPDATE abit_device_pairings SET state='connected' WHERE id=? AND state IN ('bound','connected')").run(row.id);
          result = { ...result, state: 'connected', online: true };
        } else result.online = false;
      } else result.online = false;
    }
    return result;
  }
  function redeem({ pairingId, deviceToken }) {
    return transaction(() => {
      const row = byDevice(pairingId, deviceToken, { allowConnected: false });
      if (row.state !== 'approved' || row.expires_at <= time() || !row.package_enc) throw fault('PAIRING_PACKAGE_UNAVAILABLE', 409);
      ownerSession(row);
      const variant = packageFor(row);
      const settings = JSON.parse(decrypt(row.package_enc, 'device-pairing:' + row.id + ':' + row.owner_user_id));
      if (db.prepare("UPDATE abit_device_pairings SET state='delivered',package_enc=NULL,delivered_at=? WHERE id=? AND state='approved'").run(time(), row.id).changes !== 1) throw fault('PAIRING_PACKAGE_UNAVAILABLE', 409);
      return { protocolVersion: 1, pairingId: row.id, publicOrigin: origin.origin, expiresAt: row.expires_at, platform: row.platform, architecture: row.architecture,
        ownerUserId: row.owner_user_id, groupId: row.group_id,
        nativeAgent: { url: origin.origin + '/pair/device/agent?pairingId=' + row.id, sha384: variant.nativeAgent.sha384, size: variant.nativeAgent.size }, ...settings,
        bootstrap: { ...variant.bootstrap }, nodeRuntime: { ...variant.nodeRuntime } };
    });
  }
  function bind({ pairingId, deviceToken, nodeIdHex }) {
    if (typeof nodeIdHex !== 'string' || !/^[0-9a-f]{96}$/i.test(nodeIdHex)) throw fault('PAIRING_NODE_INVALID');
    return transaction(() => {
      const row = byDevice(pairingId, deviceToken);
      if (!['delivered', 'bound', 'connected'].includes(row.state) || (!['connected'].includes(row.state) && row.expires_at <= time())) throw fault('PAIRING_BIND_UNAVAILABLE', 409);
      const nodeId = 'node/' + row.group_id.split('/')[1] + '/' + Buffer.from(nodeIdHex, 'hex').toString('base64').replace(/\+/g, '@').replace(/\//g, '$');
      const record = db.prepare('SELECT * FROM abit_device_admissions WHERE group_id=?').get(row.group_id);
      if (!record || record.state === 'revoked' || (record.node_id && record.node_id !== nodeId)) throw fault('PAIRING_NODE_ALREADY_BOUND', 409);
      if (!record.node_id) {
        const existing = db.prepare('SELECT group_id FROM abit_device_admissions WHERE node_id=?').get(nodeId);
        if (existing) throw fault('PAIRING_NODE_ALREADY_BOUND', 409);
        db.prepare("UPDATE abit_device_admissions SET node_id=?,state='bound' WHERE group_id=? AND state='pending' AND node_id IS NULL").run(nodeId, row.group_id);
        db.prepare("UPDATE abit_device_pairings SET state='bound' WHERE id=? AND state='delivered'").run(row.id);
      }
      return { pairingId: row.id, state: row.state === 'connected' ? 'connected' : 'bound', nodeId, ownerUserId: row.owner_user_id, groupId: row.group_id };
    });
  }
  async function agentBytes({ pairingId, deviceToken }) {
    const row = byDevice(pairingId, deviceToken, { allowConnected: false });
    if (!['approved', 'delivered', 'bound'].includes(row.state) || row.expires_at <= time()) throw fault('PAIRING_ARTIFACT_UNAVAILABLE', 409);
    if (!rate('artifact:' + row.id, 5, 300)) throw fault('PAIRING_RATE_LIMITED', 429);
    const { nativeAgent: native } = packageFor(row);
    const stat = await lstat(native.path);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size !== native.size) throw fault('PAIRING_ARTIFACT_INVALID', 503);
    const bytes = await readFile(native.path);
    const expectedFormat = bytes.length >= 20 && (row.platform === 'linux'
      ? bytes.subarray(0, 4).toString('hex') === '7f454c46' && bytes[4] === 2 && bytes[5] === 1 && bytes.readUInt16LE(18) === 62
      : bytes.readUInt16LE(0) === 0x5a4d);
    if (bytes.length !== native.size || createHash('sha384').update(bytes).digest('hex') !== native.sha384 || !expectedFormat) throw fault('PAIRING_ARTIFACT_INVALID', 503);
    const fresh = byDevice(pairingId, deviceToken, { allowConnected: false });
    if (terminal.has(fresh.state) || fresh.expires_at <= time()) throw fault('PAIRING_ARTIFACT_UNAVAILABLE', 409);
    return bytes;
  }
  function listForUser(context) {
    authenticated(context); cleanup();
    return db.prepare('SELECT * FROM abit_device_pairings WHERE owner_user_id=? ORDER BY created_at DESC LIMIT 200').all(context.userId).map(describe);
  }
  function revoke(context, pairingId) {
    authenticated(context);
    if (!uuid.test(pairingId || '')) throw fault('PAIRING_NOT_FOUND', 404);
    return transaction(() => {
      const row = db.prepare('SELECT * FROM abit_device_pairings WHERE id=? AND owner_user_id=?').get(pairingId, context.userId);
      if (!row) throw fault('PAIRING_NOT_FOUND', 404);
      db.prepare("UPDATE abit_device_pairings SET state='revoked',revoked_at=?,package_enc=NULL WHERE id=?").run(time(), row.id);
      db.prepare("UPDATE abit_device_admissions SET state='revoked',revoked_at=? WHERE pairing_id=?").run(time(), row.id);
      return { pairingId: row.id, state: 'revoked', disconnectWithinSeconds: 8 };
    });
  }

  router.use(['/pair', '/api/device-pairings'], (req, res, next) => {
    res.set({ 'Cache-Control': 'no-store', Pragma: 'no-cache', 'Referrer-Policy': 'same-origin', 'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" });
    next();
  });
  const json = express.json({ limit: '4kb', strict: true, inflate: false });
  const form = express.urlencoded({ extended: false, limit: '4kb', parameterLimit: 8, inflate: false });
  function wrapped(fn) {
    return async (req, res) => {
      try { await fn(req, res); }
      catch (error) {
        const status = Number.isSafeInteger(error.status) ? error.status : 503;
        const code = typeof error.code === 'string' && /^PAIRING_[A-Z_]+$/.test(error.code) ? error.code : 'PAIRING_UNAVAILABLE';
        if (status === 429) res.set('Retry-After', '5');
        if (req.path === '/pair/approve') return res.status(status).type('html').send(page('Device pairing could not be completed', '<p>' + escape(code.replaceAll('_', ' ').toLowerCase()) + '.</p><p><a href="/pair/approve">Open device approval again</a></p>'));
        res.status(status).json({ error: { code } });
      }
    };
  }
  function deviceArgs(req) {
    const value = req.get('authorization') || '';
    if (!/^Bearer [A-Za-z0-9_-]{43}$/.test(value)) throw fault('PAIRING_DEVICE_UNAUTHORIZED', 403);
    return { pairingId: req.body?.pairingId ?? req.query.pairingId, deviceToken: value.slice(7) };
  }
  function browserContext(req) {
    const context = authenticated(authenticateDashboard(req));
    requireDashboardCsrf(req);
    if ((req.body?.sessionId || req.get('x-abit-session')) !== context.sessionId) throw fault('PAIRING_ACCOUNT_CHANGED', 409);
    return context;
  }
  router.post('/pair/device/start', json, wrapped(async (req, res) => res.status(201).json(start(req.body, req.ip || 'unknown'))));
  router.post('/pair/device/poll', json, wrapped(async (req, res) => res.json(await poll(deviceArgs(req)))));
  router.post('/pair/device/package', json, wrapped(async (req, res) => res.json(redeem(deviceArgs(req)))));
  router.post('/pair/device/bind', json, wrapped(async (req, res) => res.json(bind({ ...deviceArgs(req), nodeIdHex: req.body?.nodeIdHex }))));
  router.get('/pair/device/agent', wrapped(async (req, res) => {
    const args = deviceArgs(req), bytes = await agentBytes(args);
    const filename = byDevice(args.pairingId, args.deviceToken, { allowConnected: false }).platform === 'linux' ? 'meshagent-x64' : 'meshagent64.exe';
    res.type('application/octet-stream').set('Content-Disposition', 'attachment; filename="' + filename + '"').send(bytes);
  }));
  router.get('/pair/approve', wrapped(async (req, res) => {
    const context = authenticateDashboard(req);
    if (!context) return res.redirect(303, '/login?returnTo=' + encodeURIComponent('/pair/approve' + (typeof req.query.code === 'string' ? '?code=' + encodeURIComponent(req.query.code) : '')));
    authenticated(context);
    if (!rate('view:' + context.sessionId, 40, 300)) throw fault('PAIRING_RATE_LIMITED', 429);
    const code = codeValue(req.query.code);
    if (!code) return res.type('html').send(page('Connect a server', '<p>Enter the code shown by the ABiT installer on your server.</p><form method="get" action="/pair/approve"><label for="code">Server code</label><input name="code" id="code" required maxlength="9" autocomplete="off"><button>Continue</button></form><p><a href="/connect">Back to your servers</a></p>'));
    const row = findCode(code);
    if (row.state !== 'pending') return res.type('html').send(page('Server pairing', '<p>This code has already been ' + escape(describe(row).state) + '.</p><p><a href="/connect">Back to your servers</a></p>'));
    res.type('html').send(page('Connect this server?', '<p>Only approve a code you just started on your own server. The server name is supplied by that installer.</p><p>Server: <strong>' + escape(row.hostname) +
      '</strong></p><p>Code: <code>' + displayCode(code) + '</code></p><p class="detail">Account: ' + escape(context.displayName || context.userId) + (context.email ? ' (' + escape(context.email) + ')' : '') + '</p><form method="post" action="/pair/approve"><input type="hidden" name="csrf" value="' + escape(dashboardCsrf(req)) +
      '"><input type="hidden" name="sessionId" value="' + escape(context.sessionId) + '"><input type="hidden" name="userCode" value="' + displayCode(code) + '"><button name="decision" value="approve">Connect server to this account</button><button name="decision" value="deny">Deny</button></form><p><a href="/login?returnTo=' + encodeURIComponent('/pair/approve?code=' + displayCode(code)) + '">Use another account</a></p>'));
  }));
  router.post('/pair/approve', form, wrapped(async (req, res) => {
    const result = await approve(browserContext(req), req.body);
    res.type('html').send(page(result.state === 'approved' ? 'Server approved' : 'Server denied', '<p>' + (result.state === 'approved' ? 'Return to the installer. It will finish connecting this server to your account.' : 'No server was connected.') + '</p><p><a href="/connect">View your servers</a></p>'));
  }));
  router.get('/api/device-pairings', wrapped(async (req, res) => res.json({ pairings: listForUser(authenticateDashboard(req)) })));
  router.post('/api/device-pairings/:id/revoke', json, wrapped(async (req, res) => res.json(revoke(browserContext(req), req.params.id))));
  return { router, start, approve, poll, redeem, bind, agentBytes, listForUser, revoke, cleanup,
    admissionDatabasePath: dbPath, close() { closed = true; } };
}
