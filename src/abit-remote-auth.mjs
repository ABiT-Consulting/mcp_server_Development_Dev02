import {createPairingSessions} from './abit-erp-pairing-session.mjs';
import express from 'express';
import { createGoogleSignIn, GOOGLE_CALLBACK, validateGoogleClientId } from './abit-google-signin.mjs';
import { createEntraSignIn, validateEntraConfiguration } from './abit-entra-signin.mjs';
import { validateAdConfiguration, isAdUpn, isAdNativeIdentity } from './abit-ad-profile.mjs';
import { createAdAuthorization } from './abit-ad-authorization.mjs';
import { prepareAdLoginBudget } from './abit-ad-login-budget.mjs';
import { remoteBrandHead, remoteBrandStyles, renderRemoteBrand } from './abit-remote-brand.mjs';
import { createMfaEnrollment } from './abit-remote-enrollment.mjs';
import { createOwnerInvitation } from './abit-remote-invitation.mjs';
import { createDevicePairing } from './abit-device-pairing.mjs';
import { createMeshInvitationBackend, INVITED_GROUP_RIGHTS } from './abit-mesh-invitation.mjs';
import { DatabaseSync } from 'node:sqlite';
import { AsyncLocalStorage } from 'node:async_hooks';
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { chmodSync, closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { mcpAuthRouter } from '@modelcontextprotocol/sdk/server/auth/router.js';
import { InvalidClientMetadataError, InvalidGrantError, InvalidRequestError, InvalidScopeError, InvalidTargetError, InvalidTokenError, TemporarilyUnavailableError } from '@modelcontextprotocol/sdk/server/auth/errors.js';

const SCOPE = 'mcp:tools';
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);
const sha = value => createHash('sha256').update(value).digest('hex');
const random = () => randomBytes(32).toString('base64url');
const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const same = (a, b) => {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};
const header = (req, name) => req.headers?.[name.toLowerCase()];
const seconds = (value, fallback, maximum) => {
  const n = value ?? fallback;
  if (!Number.isInteger(n) || n < 1 || n > maximum) throw new Error('Invalid auth lifetime configuration');
  return n;
};
function cookie(req, name) {
  const h = header(req, 'cookie');
  if (typeof h !== 'string') return null;
  const values = h.split(';').map(x => x.trim()).filter(x => x.startsWith(name + '=')).map(x => x.slice(name.length + 1));
  return values.length === 1 && /^[A-Za-z0-9_-]{43}$/.test(values[0]) ? values[0] : null;
}
function privateKey(path, dbPath) {
  if (!existsSync(dirname(path)) || !existsSync(dirname(dbPath))) throw new Error('Create the private auth storage directories before starting auth');
  if (existsSync(path)) {
    if (!lstatSync(path).isFile() || lstatSync(path).isSymbolicLink()) throw new Error('Auth key must be a regular private file');
    if (process.platform !== 'win32' && (statSync(path).mode & 0o077)) throw new Error('Auth key file permissions must be 0600');
    const data = readFileSync(path);
    if (data.length !== 32) throw new Error('Auth key must contain exactly 32 bytes');
    return data;
  }
  if (existsSync(dbPath) && statSync(dbPath).size > 0) throw new Error('Existing auth database requires its original key file');
  const data = randomBytes(32), fd = openSync(path, 'wx', 0o600);
  try { writeFileSync(fd, data); } finally { closeSync(fd); }
  return data;
}

function appendPrivateDiagnostic(path, line) {
  let fd;
  try {
    const data = Buffer.from(line + '\n');
    if (data.length > 512) return;
    const safe = info => info.isFile() && !info.isSymbolicLink() && info.nlink === 1n &&
      (process.platform === 'win32' || ((info.mode & 0o7777n) === 0o600n && info.uid === BigInt(process.geteuid())));
    const before = lstatSync(path, { bigint: true, throwIfNoEntry: false });
    if (before && (!safe(before) || before.size + BigInt(data.length) > 65536n)) return;
    const flags = constants.O_WRONLY | constants.O_APPEND | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0) |
      (before ? 0 : constants.O_CREAT | constants.O_EXCL);
    fd = openSync(path, flags, 0o600);
    const opened = fstatSync(fd, { bigint: true }), named = lstatSync(path, { bigint: true });
    if (!safe(opened) || !safe(named) || opened.dev !== named.dev || opened.ino !== named.ino ||
        (before && (before.dev !== opened.dev || before.ino !== opened.ino)) ||
        opened.size + BigInt(data.length) > 65536n) return;
    writeFileSync(fd, data);
  } catch { /* Diagnostic I/O must not change the authentication response. */ }
  finally { if (fd !== undefined) { try { closeSync(fd); } catch {} } }
}

/**
 * Durable auth for the private ABiT remote candidate. No local passwords.
 * Provision Windows private-directory ACLs in the installer; POSIX files use 0600.
 * Production redirects are an exact HTTPS allowlist, empty/denied by default.
 */
export function createRemoteAuth({
  dbPath, keyFile, publicUrl, meshBaseUrl, loginMesh, renewMesh, tlsCa, enrollmentMesh, invitationBackend,
  googleClientId, googleMesh, entra, entraMesh, ad, adGoogleMigration = false, staffSignInEnabled = false, portalPassword, adStatusCheck, onWorkIdentityEnded, onSessionEnded, devicePairing,
  allowedRedirectUris = [], now = () => Date.now(), persistentAuthorization = false,
  sessionTtlSeconds, accessTtlSeconds, refreshTtlSeconds, codeTtlSeconds, requestTtlSeconds
} = {}) {
  if (!dbPath || !keyFile || !publicUrl || !meshBaseUrl) throw new Error('Auth storage, public URL and Mesh URL are required');
  const issuer = new URL(publicUrl);
  if (issuer.username || issuer.password || issuer.search || issuer.hash || issuer.pathname !== '/') throw new Error('publicUrl must be an origin without credentials, path, query or fragment');
  const development = LOOPBACK.has(issuer.hostname);
  if (issuer.protocol !== 'https:' && !(development && issuer.protocol === 'http:')) throw new Error('Public auth requires HTTPS');
  if (issuer.protocol === 'http:' && issuer.hostname === '[::1]') throw new Error('Use localhost or 127.0.0.1 for HTTP SDK development');
  const origin = issuer.origin, resource = origin + '/mcp';
  if (googleClientId !== undefined) validateGoogleClientId(googleClientId);
  const entraConfiguration = entra === undefined ? null : validateEntraConfiguration(entra);
  const adConfiguration = ad === undefined ? null : validateAdConfiguration(ad);
  if (typeof adGoogleMigration !== 'boolean' || (adGoogleMigration && (!adConfiguration || !googleClientId)) ||
      (adConfiguration && !!googleClientId !== adGoogleMigration) ||
      (entraConfiguration && (googleClientId || adConfiguration || adGoogleMigration))) {
    throw new Error('Select one reviewed identity provider, or the explicit existing-Google-only AD migration profile.');
  }
  const mesh = new URL(meshBaseUrl);
  if (mesh.username || mesh.password || mesh.search || mesh.hash || (mesh.protocol !== 'https:' && !(mesh.protocol === 'http:' && LOOPBACK.has(mesh.hostname)))) throw new Error('Mesh URL must use HTTPS or development loopback HTTP');
  if (!Array.isArray(allowedRedirectUris)) throw new Error('allowedRedirectUris must be an array');
  const configuredRedirects = new Set(allowedRedirectUris.map(value => {
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.href !== value) throw new Error('Configured redirects must be exact canonical HTTPS URLs');
    return value;
  }));
  if (typeof persistentAuthorization !== 'boolean') throw new Error('persistentAuthorization must be a boolean');
  const ttl = {
    session: seconds(sessionTtlSeconds, 8 * 3600, 7 * 86400),
    access: seconds(accessTtlSeconds, 600, 3600),
    refresh: seconds(refreshTtlSeconds, 7 * 86400, 30 * 86400),
    code: seconds(codeTtlSeconds, 120, 600),
    request: seconds(requestTtlSeconds, 600, 1800)
  };
  const secure = issuer.protocol === 'https:';
  const rememberedCookieSeconds = 400 * 86400; // Browser cookie maximum; renewed on ordinary use.
  const sessionCookie = secure ? '__Host-abit_remote_session' : 'abit_remote_session';
  const loginCookie = secure ? '__Host-abit_remote_login' : 'abit_remote_login';
  const keyPath = resolve(keyFile), databasePath = resolve(dbPath);
  const diagnosticPath = resolve(dirname(databasePath), 'oauth-redirect-diagnostics.jsonl');
  if (existsSync(databasePath) && (!lstatSync(databasePath).isFile() || lstatSync(databasePath).isSymbolicLink())) throw new Error('Auth database must be a regular file');
  const key = privateKey(keyPath, databasePath);
  const db = new DatabaseSync(databasePath);
  if (process.platform !== 'win32') chmodSync(databasePath, 0o600);
  db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;');
  db.exec([
    'CREATE TABLE IF NOT EXISTS auth_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);',
    'CREATE TABLE IF NOT EXISTS auth_clients (client_id TEXT PRIMARY KEY, metadata TEXT NOT NULL, secret_enc TEXT);',
    'CREATE TABLE IF NOT EXISTS auth_sessions (sid TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, user_id TEXT NOT NULL, display_name TEXT NOT NULL, email TEXT NOT NULL, cookie_enc TEXT NOT NULL, expires_at INTEGER NOT NULL);',
    'CREATE TABLE IF NOT EXISTS auth_login_forms (form_hash TEXT PRIMARY KEY, csrf_hash TEXT NOT NULL, return_to TEXT NOT NULL, previous_sid TEXT, expires_at INTEGER NOT NULL);',
    'CREATE TABLE IF NOT EXISTS auth_login_rate (rate_key TEXT PRIMARY KEY, window_start INTEGER NOT NULL, count INTEGER NOT NULL);',
    'CREATE TABLE IF NOT EXISTS auth_requests (request_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, params TEXT NOT NULL, sid TEXT, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);',
    'CREATE TABLE IF NOT EXISTS auth_grants (gid TEXT PRIMARY KEY, client_id TEXT NOT NULL, user_id TEXT NOT NULL, display_name TEXT NOT NULL, email TEXT NOT NULL, cookie_enc TEXT NOT NULL, scope TEXT NOT NULL, resource TEXT NOT NULL, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);',
    'CREATE TABLE IF NOT EXISTS auth_codes (code_hash TEXT PRIMARY KEY, grant_id TEXT NOT NULL REFERENCES auth_grants(gid), client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);',
    'CREATE TABLE IF NOT EXISTS auth_tokens (token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, grant_id TEXT NOT NULL REFERENCES auth_grants(gid), client_id TEXT NOT NULL, scope TEXT NOT NULL, resource TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0);',
    'CREATE INDEX IF NOT EXISTS auth_tokens_grant ON auth_tokens(grant_id);'
  ].join('\n'));
  const savedResource = db.prepare('SELECT value FROM auth_meta WHERE key=?').get('resource')?.value;
  if (savedResource && savedResource !== resource) { db.close(); key.fill(0); throw new Error('Auth database belongs to a different public resource'); }
  db.prepare('INSERT OR IGNORE INTO auth_meta(key,value) VALUES (?,?)').run('resource', resource);
  try { prepareAdLoginBudget(db); } catch (error) { db.close(); key.fill(0); throw error; }
  let closed = false, installed = false, meshLogin = loginMesh;
  const rememberedMeshRenew=renewMesh || (!loginMesh ? async input=>(await import('./abit-mesh-client.mjs')).renewMeshSession(input) : null);
  const rememberedMeshChecks=new Map(),rememberedMeshPending=new Map();
  let rememberedMeshTimer=null,rememberedMeshSweep=false;
  const time = () => Math.floor(now() / 1000);
  const disabledAdIdentity = userId => !adConfiguration && typeof userId === 'string' && /^user\/[^/]*\/~ad:/.test(userId);
  // Recovery preserves one existing local identity; it never becomes an AD or MCP identity.
  const isLocalRecovery = userId => !!adConfiguration && adGoogleMigration && userId === 'user/console/imran';
  const recoveryEnrollmentAllowed = userId => !adConfiguration || isLocalRecovery(userId);
  const localRecoveryRoute = pathname => pathname === '/console' || pathname.startsWith('/console/') ||
    ['/login', '/login/google', '/logout', '/mfa/setup', '/mfa/cancel'].includes(pathname);
  const requireDashboardWorkUserId = userId => isLocalRecovery(userId) ? Promise.resolve(null) : requireWorkUserId(userId);
  const notifyWorkIdentityEnded = userId => { try { onWorkIdentityEnded?.(userId); } catch { /* Authorization revocation is independent of resource cleanup. */ } };
  const adAuthorization = adConfiguration ? createAdAuthorization({
    configuration:adConfiguration, check:adStatusCheck, now,
    onDenied:userId=>revokeWorkIdentity(userId,'directory-ineligible'),
    onUnavailable:notifyWorkIdentityEnded
  }) : null;
  async function requireWorkUserId(userId) {
    if (!adAuthorization) return null;
    if (adGoogleMigration && typeof userId === 'string' && /^user\/console\/~oidc:[A-Za-z0-9_-]{1,255}$/.test(userId)) return null;
    return adAuthorization.require(userId);
  }
  function activeWorkContext(context) {
    if (!context || typeof context.userId !== 'string' || typeof context.sessionId !== 'string') return false;
    if (context.scope === 'dashboard') return !!db.prepare('SELECT 1 FROM auth_sessions WHERE sid=? AND user_id=? AND (expires_at=0 OR expires_at>?)').get(context.sessionId,context.userId,time());
    if (context.scope === SCOPE) {
      try { return readGrant(context.sessionId).user_id === context.userId; } catch { return false; }
    }
    return false;
  }
  async function renewRememberedMesh(row){
    if(!rememberedMeshRenew||closed||row.expires_at!==0)return null;
    if(rememberedMeshPending.has(row.sid))return rememberedMeshPending.get(row.sid);
    const last=rememberedMeshChecks.get(row.sid);
    if(last&&last.until>time()){
      if(last.unavailable)throw Object.assign(Error('Remembered provider verification is temporarily unavailable.'),{code:'AD_DIRECTORY_UNAVAILABLE',status:503});
      return null;
    }
    const task=(async()=>{
      try{
        await requireDashboardWorkUserId(row.user_id);
        if(closed||!db.prepare('SELECT 1 FROM auth_sessions WHERE sid=? AND user_id=? AND expires_at=0').get(row.sid,row.user_id))return null;
        const result=await rememberedMeshRenew({baseUrl:meshBaseUrl,cookie:decrypt(row.cookie_enc,'session:'+row.sid+':'+row.user_id),userId:row.user_id,tlsCa,timeoutMs:15000});
        if(result?.identity?._id!==row.user_id||typeof result.cookie!=='string'||result.cookie.length<8||result.cookie.length>65536)throw Object.assign(Error('Provider identity mismatch'),{code:'AUTH_FAILED'});
        if(closed)return null;
        // Do not resurrect a session removed by sign-out, switching or directory revocation.
        const changed=db.prepare('UPDATE auth_sessions SET cookie_enc=? WHERE sid=? AND user_id=? AND expires_at=0 AND cookie_enc=?').run(encrypt(result.cookie,'session:'+row.sid+':'+row.user_id),row.sid,row.user_id,row.cookie_enc);
        if(changed.changes!==1)return null;
        rememberedMeshChecks.set(row.sid,{until:time()+300});
        return result.cookie;
      }catch(error){
        if(!closed){
          if(['AUTH_FAILED','MFA_REQUIRED','AD_DIRECTORY_DENIED'].includes(error?.code)){
            if(db.prepare('DELETE FROM auth_sessions WHERE sid=? AND user_id=? AND expires_at=0').run(row.sid,row.user_id).changes)onSessionEnded?.(row.sid);
            rememberedMeshChecks.delete(row.sid);
            throw Object.assign(Error('Remembered provider session is no longer authorized.'),{code:'AD_DIRECTORY_DENIED',status:403});
          }
          rememberedMeshChecks.set(row.sid,{until:time()+30,unavailable:true});
          notifyWorkIdentityEnded(row.user_id);
        }
        throw Object.assign(Error('Remembered provider verification is temporarily unavailable.'),{code:'AD_DIRECTORY_UNAVAILABLE',status:503});
      }finally{rememberedMeshPending.delete(row.sid);}
    })();
    rememberedMeshPending.set(row.sid,task);return task;
  }
  async function requireWorkIdentity(context) {
    if (disabledAdIdentity(context?.userId)) throw Object.assign(new Error('Account sign-in provider is unavailable.'),{code:'AD_DIRECTORY_DENIED',status:403});
    if (!adAuthorization) return null;
    if (!activeWorkContext(context)) throw Object.assign(new Error('Account authority is no longer active.'),{code:'AD_DIRECTORY_DENIED',status:403});
    const proof = await (context.scope === 'dashboard' ? requireDashboardWorkUserId(context.userId) : requireWorkUserId(context.userId));
    let renewed=null;
    if(context.scope==='dashboard'&&rememberedMeshRenew){
      const row=db.prepare('SELECT * FROM auth_sessions WHERE sid=? AND user_id=? AND expires_at=0').get(context.sessionId,context.userId);
      if(row)renewed=await renewRememberedMesh(row);
    }
    if (!activeWorkContext(context)) throw Object.assign(new Error('Account authority is no longer active.'),{code:'AD_DIRECTORY_DENIED',status:403});
    return renewed ? {...proof,meshCookie:renewed} : proof;
  }
  async function requireWorkGrant(grant, TokenError) {
    try { return await requireWorkUserId(grant.user_id); }
    catch (error) {
      if (error?.code === 'AD_DIRECTORY_UNAVAILABLE') throw new TemporarilyUnavailableError('Company directory authorization is temporarily unavailable.');
      throw new TokenError('Account authority is no longer active.');
    }
  }
  const mac = value => createHmac('sha256', key).update(value).digest('base64url');

  function encrypt(value, aad) {
    const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(Buffer.from(aad));
    const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64');
  }
  function decrypt(value, aad) {
    const data = Buffer.from(value, 'base64');
    if (data.length < 29) throw new Error('Invalid encrypted auth record');
    const decipher = createDecipheriv('aes-256-gcm', key, data.subarray(0, 12));
    decipher.setAAD(Buffer.from(aad)); decipher.setAuthTag(data.subarray(12, 28));
    return Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]).toString('utf8');
  }
  function transaction(fn) {
    db.exec('BEGIN IMMEDIATE');
    try { const value = fn(); db.exec('COMMIT'); return value; }
    catch (error) { db.exec('ROLLBACK'); throw error; }
  }
  function persistentGrant(grant) { return persistentAuthorization && grant.expires_at === 0; }
  function migratePersistentGrants() {
    if (!persistentAuthorization) return;
    // Zero is an explicit persistent-grant/refresh sentinel. Never revive expired
    // grants or extend access tokens, codes, dashboard sessions or consumed history.
    transaction(() => {
      const cutoff = time();
      const eligible = db.prepare(`SELECT g.gid,g.client_id,g.user_id FROM auth_grants g
        WHERE g.revoked=0 AND g.expires_at>? AND g.resource=? AND g.scope=?
          AND EXISTS (SELECT 1 FROM auth_clients c WHERE c.client_id=g.client_id)
          AND EXISTS (SELECT 1 FROM auth_tokens r WHERE r.grant_id=g.gid AND r.client_id=g.client_id
            AND r.kind='refresh' AND r.consumed=0 AND r.expires_at>? AND r.resource=g.resource AND r.scope=g.scope)`)
        .all(cutoff, resource, SCOPE, cutoff);
      const extendRefresh = db.prepare(`UPDATE auth_tokens SET expires_at=0
        WHERE grant_id=? AND client_id=? AND kind='refresh' AND consumed=0 AND expires_at>? AND resource=? AND scope=?`);
      const extendGrant = db.prepare('UPDATE auth_grants SET expires_at=0 WHERE gid=?');
      for (const grant of eligible) {
        if (disabledAdIdentity(grant.user_id) || isLocalRecovery(grant.user_id)) continue;
        if (extendRefresh.run(grant.gid, grant.client_id, cutoff, resource, SCOPE).changes < 1) throw new Error('Persistent authorization migration lost its active refresh token');
        extendGrant.run(grant.gid);
      }
    });
  }
  try { migratePersistentGrants(); } catch (error) { db.close(); key.fill(0); throw error; }
  function setCookie(res, name, value, lifetime) {
    res.append('Set-Cookie', name + '=' + value + '; Path=/; HttpOnly; SameSite=Lax' + (lifetime == null ? '' : '; Max-Age=' + lifetime) + (secure ? '; Secure' : ''));
  }
  function cleanup() {
    const cutoff = time();
    db.prepare('DELETE FROM auth_login_forms WHERE expires_at <= ?').run(cutoff);
    db.prepare('DELETE FROM auth_requests WHERE expires_at <= ?').run(cutoff);
    const expiredSessions = db.prepare('SELECT sid FROM auth_sessions WHERE expires_at != 0 AND expires_at <= ?').all(cutoff);
    db.prepare('DELETE FROM auth_sessions WHERE expires_at != 0 AND expires_at <= ?').run(cutoff);
    for (const row of expiredSessions) onSessionEnded?.(row.sid);
    db.prepare('DELETE FROM auth_login_rate WHERE window_start < ?').run(cutoff - 86400);
  }
  function withinRate(req, group, maximum) {
    const rateKey = mac('rate:' + group + ':' + (req.ip || req.socket?.remoteAddress || 'unknown'));
    const t = time(), record = db.prepare('SELECT * FROM auth_login_rate WHERE rate_key=?').get(rateKey);
    if (!record || record.window_start <= t - 900) {
      db.prepare('INSERT OR REPLACE INTO auth_login_rate(rate_key,window_start,count) VALUES (?,?,1)').run(rateKey, t);
      return true;
    }
    db.prepare('UPDATE auth_login_rate SET count=count+1 WHERE rate_key=?').run(rateKey);
    return record.count < maximum;
  }
  function normalizeReturn(value) {
    if (value === undefined || value === '') return '/';
    if (typeof value !== 'string' || value.length > 2048 || !value.startsWith('/') || value.startsWith('//') || /[\\\r\n]/.test(value)) throw new InvalidRequestError('Return path must stay on this site');
    const url = new URL(value, issuer);
    if (url.origin !== origin || url.hash) throw new InvalidRequestError('Return path must stay on this site');
    return url.pathname + url.search;
  }
  function scopeOf(scopes) {
    const list = scopes?.length ? scopes : [SCOPE];
    if (list.length !== 1 || list[0] !== SCOPE) throw new InvalidScopeError('Only mcp:tools is supported');
    return SCOPE;
  }
  function checkResource(value) {
    if (!value || value.href !== resource) throw new InvalidTargetError('The exact MCP resource is required');
    return resource;
  }
  function redirectAllowed(value) {
    if (typeof value !== 'string' || value.length > 2048) return false;
    let url; try { url = new URL(value); } catch { return false; }
    if (url.username || url.password || url.hash || url.href !== value) return false;
    if (configuredRedirects.has(value)) return true;
    return development && LOOPBACK.has(url.hostname) && (url.protocol === 'http:' || url.protocol === 'https:');
  }
  function consentRedirect(client, redirectUri) {
    if (!client || !Array.isArray(client.redirect_uris) || !client.redirect_uris.includes(redirectUri) || !redirectAllowed(redirectUri)) return null;
    return new URL(redirectUri);
  }
  function formCsp(callbackOrigin) {
    const targets = ["'self'"];
    if (googleClientId) targets.push('https://accounts.google.com');
    if (entraConfiguration) targets.push('https://login.microsoftonline.com');
    if (callbackOrigin && callbackOrigin !== origin && !targets.includes(callbackOrigin)) targets.push(callbackOrigin);
    return "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action " + targets.join(' ') + "; frame-ancestors 'none'; base-uri 'none'";
  }
  function sessionRecord(req) {
    const raw = cookie(req, sessionCookie);
    if (!raw) return null;
    const row = db.prepare('SELECT * FROM auth_sessions WHERE token_hash=?').get(sha(raw));
    if (!row || disabledAdIdentity(row.user_id) || (row.expires_at !== 0 && row.expires_at <= time())) return null;
    // Refresh the browser's bounded cookie on ordinary use, not provider authorization.
    if (row.expires_at === 0 && req.res && !req.res.headersSent && !req._abitRememberCookieRenewed && req.method === 'GET') {
      req._abitRememberCookieRenewed = true;
      setCookie(req.res, sessionCookie, raw, rememberedCookieSeconds);
    }
    return row;
  }
  function principal(row, kind, scope) {
    return {
      userId: row.user_id, displayName: row.display_name, email: row.email,
      meshCookie: decrypt(row.cookie_enc, kind + ':' + (row.sid || row.gid) + ':' + row.user_id),
      scope, sessionId: row.sid || row.gid, expiresAt: kind === 'session' && row.expires_at === 0 ? Number.MAX_SAFE_INTEGER : row.expires_at
    };
  }
  function authenticateDashboard(req) {
    const row = sessionRecord(req);
    return row ? principal(row, 'session', 'dashboard') : null;
  }
  function dashboardCsrf(req) {
    const raw = cookie(req, sessionCookie);
    return raw && sessionRecord(req) ? mac('dashboard-csrf:' + raw) : null;
  }
  function sameOrigin(req) {
    return header(req, 'origin') === origin && !['cross-site', 'none'].includes(header(req, 'sec-fetch-site'));
  }
  function requireDashboardCsrf(req) {
    const expected = dashboardCsrf(req), supplied = header(req, 'x-csrf-token') || req.body?.csrf;
    if (!expected || !sameOrigin(req) || !same(expected, supplied)) {
      const error = new Error('Invalid dashboard CSRF token or origin');
      error.status = 403; error.code = 'CSRF_INVALID'; throw error;
    }
    return true;
  }
  function page(title, content) {
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' + remoteBrandHead + '<title>' + escapeHtml(title) + ' - ABiT Remote</title><style>' + remoteBrandStyles + 'body{font:16px system-ui;max-width:620px;margin:4rem auto;padding:0 1.2rem;color:#142238;background:#f5f7fb}main{background:white;border:1px solid #dbe2ed;border-radius:14px;padding:1.7rem}label{display:block;margin:1rem 0 .3rem}input{box-sizing:border-box;width:100%;padding:.7rem;border:1px solid #9aa8bb;border-radius:6px}button{margin:.8rem .5rem 0 0;padding:.7rem 1rem;border:0;border-radius:6px;background:#174ba0;color:white}a{color:#174ba0}.error{color:#a32020}.detail{overflow-wrap:anywhere;color:#4b5870}small{display:block;margin:.8rem 0}</style></head><body><main>' + renderRemoteBrand() + '<h1>' + escapeHtml(title) + '</h1>' + content + '</main></body></html>';
  }
  const rememberEligible = target => target === '/' || target === '/attended';
  const rememberControl = '<label style="display:flex;align-items:center;gap:.55rem"><input type="checkbox" name="remember_me" value="1" style="width:auto"> Remember me on this device</label><small>Use only on a trusted device. Sign out to end this session. Your account provider may still require reauthentication.</small>';
  function showLogin(req, res, returnTo, message = '', status = 200) {
    cleanup();
    const form = random(), csrf = random(), old = sessionRecord(req);
    db.prepare('INSERT INTO auth_login_forms(form_hash,csrf_hash,return_to,previous_sid,expires_at) VALUES (?,?,?,?,?)').run(sha(form), sha(csrf), returnTo, old?.sid || null, time() + ttl.request);
    setCookie(res, loginCookie, form, ttl.request);
    if (adConfiguration) {
      const recoveryOpen = req.body?.mode === 'local-recovery' || (returnTo === '/console/' && req.query?.setup === 'complete');
      const recovery = adGoogleMigration ? '<details' + (recoveryOpen ? ' open' : '') + '><summary>Administrator recovery</summary><p>Use the existing imran administrator account for the management console. Its password and authenticator remain required; this account cannot connect an AI client.</p><form method="post" action="/login"><input type="hidden" name="csrf" value="' + csrf + '"><input type="hidden" name="mode" value="local-recovery"><label for="recovery-username">Administrator username</label><input id="recovery-username" name="username" value="imran" autocomplete="username" required maxlength="256"><label for="recovery-password">Administrator password</label><input id="recovery-password" name="password" type="password" autocomplete="current-password" required maxlength="4096"><label for="recovery-token">Authenticator code</label><input id="recovery-token" name="token" autocomplete="one-time-code" maxlength="512"><small>If an authenticator has not been configured, the verified administrator account can finish its existing setup before signing in again.</small><button type="submit">Open administrator recovery</button></form></details>' : '';
      const legacy = adGoogleMigration ? '<details><summary>Existing Google sign-in during migration</summary><p>Use this only for an existing ABiT Google account while its server access is being transferred.</p><form method="post" action="/login/google"><input type="hidden" name="csrf" value="' + csrf + '"><button type="submit">Continue with existing Google account</button></form></details>' : '';
      const shared = staffSignInEnabled && (returnTo === '/' || returnTo === '/attended' || erpApproval(returnTo));
      return res.status(status).type('html').send(page('Sign in to ABiT Remote',
        (message ? '<p class="error" role="alert">' + escapeHtml(message) + '</p>' : '') +
        (shared ? '<p>Use your ABiT Windows account or approved staff email.</p>' : '<p>Use your own ABiT Windows Active Directory account.</p>') +
        '<form method="post" action="/login">' +
        '<input type="hidden" name="csrf" value="' + csrf + '"><label for="username">Company account</label>' +
        '<input id="username" name="username" autocomplete="username" required maxlength="256">' +
        '<label for="password">' + (shared ? 'Password' : 'Windows account password') + '</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="4096">' +
        (shared ? '<small>Use your Windows password for a company domain account or your ERP password for an approved external email.</small>' : '<small>Your Windows account is checked with your company directory. Your password is used only for this sign-in.</small>') +
        (rememberEligible(returnTo) ? rememberControl : '') + '<button type="submit">Sign in</button></form>' + legacy + recovery));
    }
    const federatedForm = entraConfiguration
      ? '<p>Sign in with your ABiT work account, such as <strong>jam.kamran@' + escapeHtml(entraConfiguration.upnDomains[0]) + '</strong>.</p><form method="post" action="/login/entra"><input type="hidden" name="csrf" value="' + csrf + '"><button type="submit">Continue with Microsoft</button></form><small>Use your own company account. Your organization manages sign-in and account access.</small><details><summary>Sign in with an administrator account</summary>'
      : googleClientId ? '<p>Choose your Google account to sign in or create your account.</p><form method="post" action="/login/google"><input type="hidden" name="csrf" value="' + csrf + '"><button type="submit">Continue with Google</button></form><small>No separate ABiT authenticator setup is required for Google sign-in.</small><details><summary>Sign in with an administrator account</summary>' : '<p>Use your account on the configured ABiT device service.</p>';
    res.status(status).type('html').send(page('Sign in to ABiT Remote', (message ? '<p class="error" role="alert">' + escapeHtml(message) + '</p>' : '') + federatedForm +
      '<form method="post" action="/login"><input type="hidden" name="csrf" value="' + csrf + '"><label for="username">Username</label><input id="username" name="username" autocomplete="username" required maxlength="256"><label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="4096"><label for="token">Verification code (if required)</label><input id="token" name="token" autocomplete="one-time-code" maxlength="512"><small>Your password and verification code are used only for this sign-in.</small><button type="submit">Sign in</button></form>' + ((googleClientId || entraConfiguration) ? '</details>' : '')));
  }

  function safeError(res, status, message) { res.status(status).type('html').send(page('Request could not be completed', '<p role="alert">' + escapeHtml(message) + '</p><p><a href="/login">Open Sign in again</a></p>')); }
  function readGrant(gid) {
    const grant = db.prepare('SELECT * FROM auth_grants WHERE gid=?').get(gid);
    if (!grant || disabledAdIdentity(grant.user_id) || isLocalRecovery(grant.user_id) || grant.revoked || (!persistentGrant(grant) && grant.expires_at <= time()) || grant.resource !== resource || grant.scope !== SCOPE ||
        !db.prepare('SELECT 1 FROM auth_clients WHERE client_id=?').get(grant.client_id)) throw new InvalidGrantError('Grant is unavailable');
    return grant;
  }
  function issueTokens(grant) {
    // A still-valid pre-upgrade authorization code may first be redeemed after
    // startup migration. Its authenticated exchange adopts the current policy.
    if (persistentAuthorization && grant.expires_at !== 0) {
      db.prepare('UPDATE auth_grants SET expires_at=0 WHERE gid=?').run(grant.gid);
      grant = { ...grant, expires_at: 0 };
    }
    const t = time(), access = 'ar_at_' + random(), refresh = 'ar_rt_' + random();
    const accessExpiry = persistentGrant(grant) ? t + ttl.access : Math.min(t + ttl.access, grant.expires_at);
    const add = db.prepare('INSERT INTO auth_tokens(token_hash,kind,grant_id,client_id,scope,resource,expires_at) VALUES (?,?,?,?,?,?,?)');
    add.run(sha(access), 'access', grant.gid, grant.client_id, grant.scope, resource, accessExpiry);
    add.run(sha(refresh), 'refresh', grant.gid, grant.client_id, grant.scope, resource, persistentGrant(grant) ? 0 : Math.min(t + ttl.refresh, grant.expires_at));
    return { access_token: access, refresh_token: refresh, token_type: 'Bearer', expires_in: accessExpiry - t, scope: grant.scope };
  }
  const registrationRedirects = new AsyncLocalStorage();
  const clientsStore = {
    getClient(clientId) {
      const row = db.prepare('SELECT * FROM auth_clients WHERE client_id=?').get(clientId);
      if (!row) return undefined;
      const client = JSON.parse(row.metadata);
      if (row.secret_enc) client.client_secret = decrypt(row.secret_enc, 'client:' + clientId);
      return client;
    },
    registerClient(input) {
      if (!Array.isArray(input.redirect_uris) || !input.redirect_uris.length || input.redirect_uris.length > 8 || !input.redirect_uris.every(redirectAllowed)) {
        // Diagnose only public ChatGPT callbacks; never record request metadata or accept a redirect here.
        const redirects = registrationRedirects.getStore()?.();
        if (Array.isArray(redirects) && redirects.length === 1 && typeof redirects[0] === 'string' && redirects[0].length <= 256) {
          const value = redirects[0];
          try {
            const url = new URL(value);
            if (url.href === value && input.redirect_uris?.length === 1 && input.redirect_uris[0] === value &&
                /^https:\/\/chatgpt\.com\/(?:connector\/oauth\/[A-Za-z0-9_-]{1,128}|connector_platform_oauth_redirect)$/.test(value)) {
              const line = JSON.stringify({ event: 'abit_oauth_redirect_denied', redirectUri: value });
              appendPrivateDiagnostic(diagnosticPath, line);
              console.warn(line);
            }
          } catch { /* Malformed URLs and diagnostic failures must retain the original denial. */ }
        }
        throw new InvalidClientMetadataError('Redirect URI is not allowed');
      }
      if (input.token_endpoint_auth_method && !['none', 'client_secret_post'].includes(input.token_endpoint_auth_method)) throw new InvalidClientMetadataError('Unsupported client authentication method');
      if (input.grant_types?.some(x => !['authorization_code', 'refresh_token'].includes(x)) || input.response_types?.some(x => x !== 'code')) throw new InvalidClientMetadataError('Unsupported OAuth flow');
      if (input.scope && input.scope !== SCOPE) throw new InvalidClientMetadataError('Unsupported scope');
      if (input.client_name && (input.client_name.length > 120 || /[\u0000-\u001f]/.test(input.client_name))) throw new InvalidClientMetadataError('Invalid client name');
      const client = {
        client_id: input.client_id || randomUUID(), client_id_issued_at: input.client_id_issued_at || time(),
        client_name: input.client_name || 'MCP client', redirect_uris: [...input.redirect_uris],
        token_endpoint_auth_method: input.token_endpoint_auth_method || 'client_secret_post',
        grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], scope: SCOPE
      };
      if (input.client_secret) { client.client_secret = input.client_secret; client.client_secret_expires_at = input.client_secret_expires_at; }
      const stored = { ...client }; delete stored.client_secret;
      db.prepare('INSERT INTO auth_clients(client_id,metadata,secret_enc) VALUES (?,?,?)').run(client.client_id, JSON.stringify(stored), client.client_secret ? encrypt(client.client_secret, 'client:' + client.client_id) : null);
      return client;
    }
  };
  const provider = {
    clientsStore,
    async authorize(client, params, res) {
      checkResource(params.resource); scopeOf(params.scopes);
      if (!client.redirect_uris.includes(params.redirectUri) || !redirectAllowed(params.redirectUri)) throw new InvalidRequestError('An exact registered redirect URI is required');
      if (!/^[A-Za-z0-9_-]{43}$/.test(params.codeChallenge) || (params.state && params.state.length > 2048)) throw new InvalidRequestError('Invalid authorization parameters');
      cleanup();
      const request = random(), session = sessionRecord(res.req);
      db.prepare('INSERT INTO auth_requests(request_hash,client_id,params,sid,expires_at) VALUES (?,?,?,?,?)').run(sha(request), client.client_id, JSON.stringify({ redirectUri: params.redirectUri, challenge: params.codeChallenge, state: params.state || '', scope: SCOPE, resource }), session?.sid || null, time() + ttl.request);
      const next = '/consent?request=' + request;
      res.redirect(303, session ? next : '/login?returnTo=' + encodeURIComponent(next));
    },
    async challengeForAuthorizationCode(client, code) {
      const row = db.prepare('SELECT * FROM auth_codes WHERE code_hash=?').get(sha(code));
      if (!row || row.client_id !== client.client_id || row.used || row.expires_at <= time()) throw new InvalidGrantError('Authorization code is unavailable');
      readGrant(row.grant_id);
      return row.challenge;
    },
    async exchangeAuthorizationCode(client, code, _verifier, redirectUri, target) {
      checkResource(target);
      if (adAuthorization) {
        const preview=db.prepare('SELECT * FROM auth_codes WHERE code_hash=?').get(sha(code));
        if (!preview || preview.client_id!==client.client_id || preview.used || preview.expires_at<=time() || !redirectUri || preview.redirect_uri!==redirectUri) throw new InvalidGrantError('Authorization code is unavailable');
        const grant=readGrant(preview.grant_id);
        if (grant.client_id!==preview.client_id) throw new InvalidGrantError('Authorization code is unavailable');
        await requireWorkGrant(grant,InvalidGrantError);
      }
      return transaction(() => {
        const row = db.prepare('SELECT * FROM auth_codes WHERE code_hash=?').get(sha(code));
        if (!row || row.client_id !== client.client_id || row.used || row.expires_at <= time() || !redirectUri || redirectUri !== row.redirect_uri) throw new InvalidGrantError('Authorization code is unavailable');
        const grant = readGrant(row.grant_id);
        if (grant.client_id !== row.client_id) throw new InvalidGrantError('Authorization code is unavailable');
        db.prepare('UPDATE auth_codes SET used=1 WHERE code_hash=?').run(row.code_hash);
        return issueTokens(grant);
      });
    },
    async exchangeRefreshToken(client, token, scopes, target) {
      checkResource(target); scopeOf(scopes);
      if (adAuthorization) {
        const preview=db.prepare('SELECT * FROM auth_tokens WHERE token_hash=? AND kind=?').get(sha(token),'refresh');
        if (!preview || preview.client_id!==client.client_id || preview.resource!==resource || preview.scope!==SCOPE) throw new InvalidGrantError('Refresh token is unavailable');
        const grant=readGrant(preview.grant_id);
        if (grant.client_id!==preview.client_id) throw new InvalidGrantError('Refresh token is unavailable');
        // Replay still revokes immediately, even while the directory is unavailable.
        if (!preview.consumed) await requireWorkGrant(grant,InvalidGrantError);
      }
      const outcome = transaction(() => {
        const row = db.prepare('SELECT * FROM auth_tokens WHERE token_hash=? AND kind=?').get(sha(token), 'refresh');
        if (!row || row.client_id !== client.client_id || row.resource !== resource || row.scope !== SCOPE) throw new InvalidGrantError('Refresh token is unavailable');
        const grant = readGrant(row.grant_id);
        if (grant.client_id !== row.client_id) throw new InvalidGrantError('Refresh token is unavailable');
        if (row.consumed) {
          // Retain replay detection for migrated families even after a consumed
          // legacy token's historical deadline, without changing that record.
          if (!persistentGrant(grant) && row.expires_at <= time()) throw new InvalidGrantError('Refresh token is unavailable');
          db.prepare('UPDATE auth_grants SET revoked=1 WHERE gid=?').run(row.grant_id);
          return { replay: true };
        }
        if (!(persistentGrant(grant) && row.expires_at === 0) && row.expires_at <= time()) throw new InvalidGrantError('Refresh token is unavailable');
        db.prepare('UPDATE auth_tokens SET consumed=1 WHERE token_hash=?').run(row.token_hash);
        return { tokens: issueTokens(grant) };
      });
      if (outcome.replay) throw new InvalidGrantError('Refresh token reuse detected; sign in again');
      return outcome.tokens;
    },
    async verifyAccessToken(token) {
      const row = db.prepare('SELECT * FROM auth_tokens WHERE token_hash=? AND kind=?').get(sha(token), 'access');
      if (!row || row.expires_at <= time() || row.resource !== resource || row.scope !== SCOPE) throw new InvalidTokenError('Access token is unavailable');
      let grant;
      try { grant = readGrant(row.grant_id); } catch { throw new InvalidTokenError('Access token is unavailable'); }
      if (grant.client_id !== row.client_id) throw new InvalidTokenError('Access token is unavailable');
      const workProof=adAuthorization ? await requireWorkGrant(grant,InvalidTokenError) : null;
      try { grant=readGrant(row.grant_id); } catch { throw new InvalidTokenError('Access token is unavailable'); }
      if (row.expires_at<=time()) throw new InvalidTokenError('Access token is unavailable');
      return { token, clientId: row.client_id, scopes: [SCOPE], expiresAt: workProof ? Math.min(row.expires_at,workProof.expiresAt) : row.expires_at, resource: new URL(resource), extra: { grantId: grant.gid } };
    },
    async revokeToken(client, request) {
      const row = db.prepare('SELECT * FROM auth_tokens WHERE token_hash=?').get(sha(request.token));
      if (row?.client_id === client.client_id) db.prepare('UPDATE auth_grants SET revoked=1 WHERE gid=?').run(row.grant_id);
    }
  };
  async function authenticateBearer(req) {
    const h = header(req, 'authorization'), raw = req.rawHeaders;
    if (raw && raw.filter((x, i) => i % 2 === 0 && x.toLowerCase() === 'authorization').length > 1) return null;
    if (typeof h !== 'string' || !/^Bearer ar_at_[A-Za-z0-9_-]{43}$/i.test(h)) return null;
    try {
      const verified = await provider.verifyAccessToken(h.slice(7));
      return { ...principal(readGrant(verified.extra.grantId), 'grant', SCOPE), expiresAt: verified.expiresAt };
    } catch (error) {
      if (error instanceof InvalidTokenError || error instanceof InvalidGrantError) return null;
      throw error;
    }
  }
  const enrollment = createMfaEnrollment({ db, time, ttl: ttl.request, encrypt, decrypt, mac, origin, secure, page, setCookie, getCookie: cookie, sameOrigin, withinRate, meshBaseUrl, tlsCa, adapter: enrollmentMesh, identityAllowed: recoveryEnrollmentAllowed });
  const setupBackend = invitationBackend || createMeshInvitationBackend({ baseUrl: meshBaseUrl, tlsCa });
  const ownerSetup = createOwnerInvitation({
    db, time, ttl: 900, mac, page, setCookie, getCookie: cookie, sameOrigin, withinRate, secure,
    provision: async approval => {
      const row = db.prepare('SELECT * FROM auth_sessions WHERE sid=? AND user_id=? AND (expires_at=0 OR expires_at>?)').get(approval.adminSessionId, approval.adminUserId, time());
      if (!row) throw Object.assign(new Error('Setup administrator session expired.'), { code: 'SETUP_AUTHORITY_EXPIRED' });
      const context = principal(row, 'session', 'dashboard');
      return setupBackend.provision({ ...approval, userId: context.userId, meshCookie: context.meshCookie });
    }
  });
  function rejectLoginForm(res, message) {
    return res.status(403).type('html').send(page('Request could not be completed',
      '<p role="alert">' + escapeHtml(message) + '</p>' +
      '<p>If you started connecting ABiT Remote in ChatGPT, go back to ChatGPT and select Connect again to start a fresh request.</p>' +
      '<p>For standalone ABiT Remote access, <a href="/login">open a new sign-in form</a>.</p>'));
  }
  function consumeLoginForm(req, res) {
    const raw = cookie(req, loginCookie);
    const form = raw ? db.prepare('SELECT * FROM auth_login_forms WHERE form_hash=?').get(sha(raw)) : null;
    if (!sameOrigin(req) || !form || form.expires_at <= time() || typeof req.body?.csrf !== 'string' || !same(form.csrf_hash, sha(req.body.csrf))) {
      rejectLoginForm(res, 'This sign-in form could not be verified. It may have expired.'); return null;
    }
    const consumed = db.prepare('DELETE FROM auth_login_forms WHERE form_hash=?').run(form.form_hash);
    if (consumed.changes !== 1) { rejectLoginForm(res, 'This sign-in form was already used.'); return null; }
    setCookie(res, loginCookie, '', 0);
    return form;
  }
  async function finishLogin(req, res, result, form) {
    if (isLocalRecovery(result.identity._id)) form = { ...form, return_to: '/console/' };
    if (adAuthorization) {
      try { await requireDashboardWorkUserId(result.identity._id); }
      catch (error) { return showLogin(req,res,form.return_to,error?.code==='AD_DIRECTORY_UNAVAILABLE'?'Company directory authorization is temporarily unavailable. Try again shortly.':'Your company account is not currently authorized.',error?.code==='AD_DIRECTORY_UNAVAILABLE'?503:403); }
    }
    enrollment.clear(req, res);
    google?.clear(req, res); entraSignIn?.clear(req, res);
    const sid = randomUUID(), sessionToken = random(), userId = result.identity._id;
    const ordinaryPasswordLogin = req.body?.username !== undefined && !isLocalRecovery(userId) && !!adConfiguration && rememberEligible(form.return_to);
    const remembered = ordinaryPasswordLogin && req.body?.remember_me === '1';
    const sessionExpiry = remembered ? 0 : time() + ttl.session;
    const name = String(result.identity.name || userId).slice(0, 256), email = String(result.identity.email || '').slice(0, 320);
    transaction(() => {
      db.prepare('INSERT INTO auth_sessions(sid,token_hash,user_id,display_name,email,cookie_enc,expires_at) VALUES (?,?,?,?,?,?,?)').run(sid, sha(sessionToken), userId, name, email, encrypt(result.cookie, 'session:' + sid + ':' + userId), sessionExpiry);
      if (form.previous_sid) db.prepare('DELETE FROM auth_sessions WHERE sid=?').run(form.previous_sid);
      const next = new URL(form.return_to, issuer);
      const pending = next.pathname === '/consent' ? next.searchParams.get('request') : null;
      if (pending) db.prepare('UPDATE auth_requests SET sid=? WHERE request_hash=? AND (sid IS NULL OR sid=?) AND used=0 AND expires_at>?').run(sid, sha(pending), form.previous_sid, time());
    });
    if (form.previous_sid) { rememberedMeshChecks.delete(form.previous_sid); onSessionEnded?.(form.previous_sid); }
    if(remembered)rememberedMeshChecks.set(sid,{until:time()+300});
    setCookie(res, sessionCookie, sessionToken, remembered ? rememberedCookieSeconds : ordinaryPasswordLogin ? null : ttl.session);
    return res.redirect(303, form.return_to);
  }
  const google = googleClientId ? createGoogleSignIn({
    clientId: googleClientId, meshBaseUrl, origin, tlsCa, adapter: googleMesh,
    db, encrypt, decrypt, time, ttl: ttl.request, secure, setCookie, getCookie: cookie, withinRate,
    consumeLoginForm, currentSessionId: req => sessionRecord(req)?.sid || null,
    finishLogin, showLogin, safeError
  }) : null;
  const entraSignIn = entraConfiguration ? createEntraSignIn({
    configuration: entraConfiguration, meshBaseUrl, origin, tlsCa, adapter: entraMesh,
    db, encrypt, decrypt, time, ttl: ttl.request, secure, setCookie, getCookie: cookie, withinRate,
    consumeLoginForm, currentSessionId: req => sessionRecord(req)?.sid || null,
    finishLogin, showLogin, safeError
  }) : null;

  // Trusted directory/admin integration hook. It is deliberately not an HTTP route.
  // A caller must already have verified the directory event; this method does not
  // claim to poll the directory or detect membership changes automatically.
  function revokeWorkIdentity(userId, reason = 'admin-revoked') {
    const prefix = adConfiguration ? 'user/console/~ad:' + adConfiguration.domainSid + '-' : entraConfiguration ? 'user/console/~entra:' + entraConfiguration.tenantId + ':' : null;
    const validSuffix = typeof userId === 'string' && prefix && (adConfiguration ? /^[1-9][0-9]{0,9}$/.test(userId.slice(prefix.length)) && Number(userId.slice(prefix.length)) <= 4294967295 : /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(userId.slice(prefix.length)));
    if (closed || !prefix || typeof userId !== 'string' || !userId.startsWith(prefix) ||
        !validSuffix ||
        !['directory-disabled', 'directory-group-removed', 'directory-ineligible', 'admin-revoked'].includes(reason)) throw new Error('A verified work-account identity and revocation reason are required.');
    const ended = db.prepare('SELECT sid FROM auth_sessions WHERE user_id=?').all(userId);
    const revokedGrants = transaction(() => {
      const changed = db.prepare('UPDATE auth_grants SET revoked=1 WHERE user_id=? AND revoked=0').run(userId).changes;
      db.prepare('DELETE FROM auth_sessions WHERE user_id=?').run(userId);
      return changed;
    });
    adAuthorization?.forget(userId);
    for (const session of ended) { rememberedMeshChecks.delete(session.sid); onSessionEnded?.(session.sid); }
    notifyWorkIdentityEnded(userId);
    return { userId, reason, revokedGrants, endedSessions: ended.length };
  }

  const erpPair=secure && adConfiguration && staffSignInEnabled && devicePairing ?
    createPairingSessions({time,cookie,setCookie,same,sameOrigin}):null;
  function erpApproval(target){
    return !!erpPair && /^\/pair\/approve(?:\?code=[A-Z2-9]{4}-?[A-Z2-9]{4})?$/i.test(target);
  }
  let pairing = null;
  try {
    pairing = devicePairing ? createDevicePairing({
    db, dbPath: databasePath, encrypt, decrypt, time,
    publicUrl: origin, meshBaseUrl, tlsCa,
    authenticateDashboard:req=>authenticateDashboard(req)||erpPair?.current(req),
    dashboardCsrf:req=>dashboardCsrf(req)||erpPair?.current(req)?.csrf,
    requireDashboardCsrf(req){
      if(!sessionRecord(req)&&erpPair)return erpPair.confirm(req);
      return requireDashboardCsrf(req);
    },
    resolveDashboardSession(sid, userId) {
      if(userId.startsWith('user/console/~erp:')&&sid.startsWith('erp-'))return erpPair?.resolve(sid,userId);
      const row = db.prepare('SELECT * FROM auth_sessions WHERE sid=? AND user_id=?').get(sid, userId);
      return row && (row.expires_at === 0 || row.expires_at > time()) && !disabledAdIdentity(row.user_id) ? principal(row, 'session', 'dashboard') : null;
    },
    artifacts: devicePairing.artifacts, backend: devicePairing.backend
    }) : null;
  } catch (error) {
    enrollment.close(); db.close(); key.fill(0); throw error;
  }
  function install(app) {
    if (installed || closed) throw new Error('Auth can be installed once on an open instance');
    installed = true;
    const forms = express.Router();
    forms.use(['/login', '/consent', '/logout', '/mfa/setup', '/mfa/cancel', '/setup', '/api/setup/approve', GOOGLE_CALLBACK], (req, res, next) => {
      // Native form POSTs serialize Origin as null under no-referrer; preserve it for same-origin CSRF checks.
      res.set({ 'Cache-Control': 'no-store', 'Pragma': 'no-cache', 'Referrer-Policy': 'same-origin', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': formCsp() });
      next();
    }, express.urlencoded({ extended: false, limit: '12kb', parameterLimit: 12 }));
    if (adAuthorization) forms.use(async (req,res,next) => {
      // Sign-in/account switching stays available even after an old account loses access.
      if (req.path.startsWith('/login') || req.path==='/logout' || req.path===GOOGLE_CALLBACK ||
          ['/token','/register','/revoke','/mcp'].includes(req.path) || req.path.startsWith('/.well-known/')) return next();
      const row=sessionRecord(req);if(!row)return next();
      if (isLocalRecovery(row.user_id)) {
        if (req.path === '/') return res.redirect(303, '/console/');
        if (!localRecoveryRoute(req.path)) return safeError(res,403,'Administrator recovery is limited to the management console. Sign in with your company account for other access.');
      }
      try { await requireDashboardWorkUserId(row.user_id); return next(); }
      catch(error) {
        const unavailable=error?.code==='AD_DIRECTORY_UNAVAILABLE',status=unavailable?503:403;
        res.set('Cache-Control','no-store');
        if(req.path.startsWith('/api/'))return res.status(status).json({error:{code:unavailable?'AD_DIRECTORY_UNAVAILABLE':'AD_DIRECTORY_DENIED'}});
        return safeError(res,status,unavailable?'Company directory authorization is temporarily unavailable.':'Your company account is not currently authorized.');
      }
    });
    if (adConfiguration) {
      forms.use(['/setup', '/api/setup/approve'], (_req,res) => safeError(res,404,'Account settings are managed in your company directory.'));
      forms.use(['/mfa/setup', '/mfa/cancel'], (req,res,next) => {
        if (!isLocalRecovery(enrollment.currentUserId(req))) return safeError(res,404,'Account settings are managed in your company directory.');
        return next();
      });
    }
    google?.install(forms);
    entraSignIn?.install(forms);
    enrollment.install(forms);
    ownerSetup.install(forms);
    forms.post('/api/setup/approve', (req, res, next) => {
      try { requireDashboardCsrf(req); next(); } catch { return res.status(403).json({ error: { code: 'SETUP_APPROVAL_DENIED' } }); }
    }, express.json({ limit: '12kb', inflate: false }), async (req, res) => {
      if (!withinRate(req, 'setup-approve', 15)) return res.status(429).json({ error: { code: 'SETUP_APPROVAL_RATE' } });
      const body = req.body;
      if (!body || Array.isArray(body) || Object.keys(body).some(name => !['requestId', 'username', 'groupId', 'displayName', 'email'].includes(name)) ||
          typeof body.requestId !== 'string' || typeof body.username !== 'string' || typeof body.groupId !== 'string' ||
          (body.displayName !== undefined && (typeof body.displayName !== 'string' || body.displayName.length > 256 || /[\0\r\n]/.test(body.displayName))) ||
          (body.email !== undefined && (typeof body.email !== 'string' || body.email.length > 320 || (body.email !== '' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email))))) return res.status(400).json({ error: { code: 'INVALID_SETUP_APPROVAL' } });
      const context = authenticateDashboard(req);
      try {
        const target = { username: body.username, groupId: body.groupId, rights: INVITED_GROUP_RIGHTS, userId: context.userId, meshCookie: context.meshCookie };
        await setupBackend.authorize(target);
        const result = ownerSetup.approve({ requestId: body.requestId, username: body.username, groupId: body.groupId, rights: INVITED_GROUP_RIGHTS,
          adminSessionId: context.sessionId, adminUserId: context.userId, displayName: body.displayName || '', email: body.email || '' });
        return res.json(result);
      } catch (error) {
        const code = /^[A-Z0-9_]{1,64}$/.test(error?.code || '') ? error.code : 'SETUP_APPROVAL_FAILED';
        return res.status(code === 'SETUP_ADMIN_REQUIRED' ? 403 : 400).json({ error: { code } });
      }
    });
    forms.get('/login', (req, res) => {
      if (!withinRate(req, 'form', 80)) return safeError(res, 429, 'Please wait before trying again.');
      try { showLogin(req, res, normalizeReturn(req.query.returnTo), req.query.setup === 'complete' ? 'Authenticator configured. Sign in with your password and current verification code.' : req.query.setup === 'account-created' ? 'Account created. Sign in with your chosen password to set up your authenticator.' : ''); }
      catch (error) { if (error instanceof InvalidRequestError) safeError(res, 400, error.message); else throw error; }
    });
    forms.post('/login', async (req, res) => {
      const form = consumeLoginForm(req, res);
      if (!form) return;
      if (!withinRate(req, 'login', 15)) return safeError(res, 429, 'Too many sign-in attempts. Please wait.');
      const { username, password, token, mode } = req.body;
      if (typeof username !== 'string' || !username.trim() || username.length > 256 || typeof password !== 'string' || !password || password.length > 4096 || (token !== undefined && (typeof token !== 'string' || token.length > 512))) return showLogin(req, res, form.return_to, 'Enter a valid username, password and optional verification code.', 400);
      erpPair?.clear(req,res);
      const recovery = !!adConfiguration && adGoogleMigration && mode === 'local-recovery' && username.trim().toLowerCase() === 'imran';
      if (mode !== undefined && !recovery) {
        delete req.body.password; delete req.body.token;
        return showLogin(req,res,form.return_to,'Sign in could not be completed with these account details.',400);
      }
      if(erpApproval(form.return_to)&&!isAdUpn(username.trim(),adConfiguration)&&!recovery&&!token){
        const email=username.trim().toLowerCase();
        delete req.body.password;
        if(form.previous_sid||sessionRecord(req))return showLogin(req,res,form.return_to,'Sign out of your Windows account before pairing with ERPNext.',409);
        if(/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)&&!email.endsWith('@'+adConfiguration.upnSuffix.toLowerCase())){
          try{
            meshLogin ||= (await import('./abit-mesh-client.mjs')).loginMesh;
            const result=await meshLogin({baseUrl:meshBaseUrl,username:'erp-pair:'+email,password,tlsCa});
            if(erpPair.issue(req,res,result,email))return res.redirect(303,form.return_to);
          }catch{ /* Provider failures must never fall back to a Windows account. */ }
        }
        return showLogin(req,res,form.return_to,'Pairing sign-in failed. Verify your approved ERPNext email and password.',401);
      }
      if (adConfiguration && staffSignInEnabled && portalPassword && !recovery && !token &&
          !isAdUpn(username.trim(),adConfiguration) && ['/', '/attended'].includes(form.return_to) &&
          /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(username.trim())) {
        delete req.body.password; delete req.body.token;
        if(form.previous_sid||sessionRecord(req))return showLogin(req,res,form.return_to,'Sign out of the current server account before switching accounts.',409);
        try{return await portalPassword(req,res,username.trim().toLowerCase(),password,form.return_to,req.body?.remember_me === '1' && rememberEligible(form.return_to));}
        catch(error){return showLogin(req,res,form.return_to,error.status===503?'Portal verification temporarily unavailable. Please try again.':'Sign-in failed. Check your approved email and ERP password.',error.status===503?503:401);}
      }
      if (adConfiguration && !recovery && (!isAdUpn(username.trim(), adConfiguration) || (token !== undefined && token !== ''))) {
        delete req.body.password; delete req.body.token;
        return showLogin(req, res, form.return_to, 'Enter your full company account and its Windows password.', 400);
      }
      let result;
      try {
        meshLogin ||= (await import('./abit-mesh-client.mjs')).loginMesh;
        result = await meshLogin({ baseUrl: meshBaseUrl, username: username.trim(), password, ...(token ? { token } : {}), tlsCa });
      } catch (error) {
        const mfa = error?.code === 'MFA_REQUIRED' || error?.code === 'MFA_INVALID';
        return showLogin(req, res, form.return_to, recovery ? 'Sign in failed. Check the administrator password and current authenticator code.' : adConfiguration ? 'Sign in failed. Check your company account and Windows password. After failed retries, wait 15 minutes before trying again, or contact your administrator.' : mfa ? 'Your account requires a valid verification code. Re-enter your password and verification code.' : 'Sign in failed. Check your credentials and verification code.', 401);
      } finally {
        delete req.body.password; delete req.body.token;
      }
      if (!result || typeof result.cookie !== 'string' || result.cookie.length < 8 || result.cookie.length > 65536 || typeof result.identity?._id !== 'string' || !result.identity._id.startsWith('user/') || result.identity._id.length > 512) return showLogin(req, res, form.return_to, 'The device service did not confirm a valid account.', 502);
      if (disabledAdIdentity(result.identity._id)) return showLogin(req,res,form.return_to,'The account sign-in provider is unavailable.',401);
      if (recovery && !isLocalRecovery(result.identity._id)) return showLogin(req,res,form.return_to,'The device service did not confirm the recovery account.',502);
      if (adConfiguration && !recovery && (!isAdNativeIdentity(result.identity, adConfiguration) ||
          result.identity.email.toLowerCase() !== username.trim().toLowerCase() || result.enrollmentRequired === true)) return showLogin(req,res,form.return_to,'The device service did not confirm your company account.',502);
      if (recovery) form.return_to = '/console/';
      if (result.enrollmentRequired === true) {
        transaction(() => {
          if (form.previous_sid) db.prepare('DELETE FROM auth_sessions WHERE sid=?').run(form.previous_sid);
          const next = new URL(form.return_to, issuer);
          const pending = next.pathname === '/consent' ? next.searchParams.get('request') : null;
          if (pending && form.previous_sid) db.prepare('UPDATE auth_requests SET sid=NULL WHERE request_hash=? AND sid=? AND used=0').run(sha(pending), form.previous_sid);
        });
        if (form.previous_sid) onSessionEnded?.(form.previous_sid);
        google?.clear(req, res); entraSignIn?.clear(req, res);
        setCookie(res, sessionCookie, '', 0);
        return enrollment.begin(req, res, result, form.return_to);
      }
      return finishLogin(req, res, result, form);
    });
    forms.get('/consent', (req, res) => {
      const session = sessionRecord(req);
      if (isLocalRecovery(session?.user_id)) return safeError(res,403,'Administrator recovery cannot authorize an AI client. Sign in with your company account.');
      const request = typeof req.query.request === 'string' ? req.query.request : '';
      if (!/^[A-Za-z0-9_-]{43}$/.test(request)) return safeError(res, 400, 'Invalid authorization request.');
      if (!session) return res.redirect(303, '/login?returnTo=' + encodeURIComponent('/consent?request=' + request));
      const row = db.prepare('SELECT * FROM auth_requests WHERE request_hash=?').get(sha(request));
      if (!row || row.used || row.expires_at <= time()) return safeError(res, 400, 'Authorization request expired. Start the connection again.');
      if (row.sid && row.sid !== session.sid) return safeError(res, 403, 'This authorization request belongs to another session.');
      if (!row.sid) {
        const bound = db.prepare('UPDATE auth_requests SET sid=? WHERE request_hash=? AND sid IS NULL').run(session.sid, row.request_hash);
        if (bound.changes !== 1) return safeError(res, 403, 'Authorization request is already bound.');
      }
      const client = clientsStore.getClient(row.client_id), params = JSON.parse(row.params);
      const target = consentRedirect(client, params.redirectUri);
      if (!target) return safeError(res, 403, 'Authorization callback is unavailable.');
      const csrf = dashboardCsrf(req);
      res.set('Content-Security-Policy', formCsp(target.origin));
      res.type('html').send(page('Connect an AI client', '<p>Signed in as <strong>' + escapeHtml(session.display_name) + '</strong></p><p>' + escapeHtml(session.email) +
        '</p><p>Client: <strong>' + escapeHtml(client.client_name) + '</strong></p><p>Access: tools on devices permitted to this account.</p>' +
        (persistentAuthorization ? '<p>This connection renews automatically until its access is revoked.</p>' : '') + '<p class="detail">Resource: ' + escapeHtml(resource) +
        '<br>Return address: ' + escapeHtml(params.redirectUri) + '</p><form method="post" action="/consent"><input type="hidden" name="request" value="' + request +
        '"><input type="hidden" name="csrf" value="' + csrf + '"><button name="decision" value="allow">Allow connection</button><button name="decision" value="deny">Deny</button></form><p><a href="/login?returnTo=' +
        encodeURIComponent('/consent?request=' + request) + '">Use a different account</a></p>'));
    });
    forms.post('/consent', (req, res) => {
      try { requireDashboardCsrf(req); } catch { return safeError(res, 403, 'Invalid consent form or origin.'); }
      const session = sessionRecord(req), request = req.body.request;
      if (isLocalRecovery(session?.user_id)) return safeError(res,403,'Administrator recovery cannot authorize an AI client. Sign in with your company account.');
      if (typeof request !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(request)) return safeError(res, 400, 'Invalid authorization request.');
      const row = db.prepare('SELECT * FROM auth_requests WHERE request_hash=?').get(sha(request));
      if (!row || row.used || row.expires_at <= time() || row.sid !== session.sid) return safeError(res, 403, 'Authorization request is unavailable for this session.');
      const params = JSON.parse(row.params), target = consentRedirect(clientsStore.getClient(row.client_id), params.redirectUri);
      if (!target) return safeError(res, 403, 'Authorization callback is unavailable.');
      if (params.state) target.searchParams.set('state', params.state);
      if (!['allow', 'deny'].includes(req.body.decision)) return safeError(res, 400, 'Choose Allow or Deny.');
      const code = 'ar_code_' + random();
      const accepted = transaction(() => {
        const claim = db.prepare('UPDATE auth_requests SET used=1 WHERE request_hash=? AND used=0 AND sid=? AND expires_at>?').run(row.request_hash, session.sid, time());
        if (claim.changes !== 1) return false;
        if (req.body.decision === 'deny') return true;
        const gid = randomUUID();
        const meshCookie = decrypt(session.cookie_enc, 'session:' + session.sid + ':' + session.user_id);
        db.prepare('INSERT INTO auth_grants(gid,client_id,user_id,display_name,email,cookie_enc,scope,resource,expires_at) VALUES (?,?,?,?,?,?,?,?,?)').run(gid, row.client_id, session.user_id, session.display_name, session.email, encrypt(meshCookie, 'grant:' + gid + ':' + session.user_id), SCOPE, resource, persistentAuthorization ? 0 : time() + ttl.refresh);
        db.prepare('INSERT INTO auth_codes(code_hash,grant_id,client_id,redirect_uri,challenge,expires_at) VALUES (?,?,?,?,?,?)').run(sha(code), gid, row.client_id, params.redirectUri, params.challenge, time() + ttl.code);
        return true;
      });
      if (!accepted) return safeError(res, 403, 'Authorization request was already used.');
      if (req.body.decision === 'deny') target.searchParams.set('error', 'access_denied');
      else target.searchParams.set('code', code);
      res.set('Content-Security-Policy', formCsp(target.origin));
      res.redirect(303, target.href);
    });
    forms.post('/logout', (req, res) => {
      try { requireDashboardCsrf(req); } catch { return safeError(res, 403, 'Invalid sign-out form or origin.'); }
      const session = sessionRecord(req);
      if (session) { db.prepare('DELETE FROM auth_sessions WHERE sid=?').run(session.sid); rememberedMeshChecks.delete(session.sid); onSessionEnded?.(session.sid); }
      google?.clear(req, res); entraSignIn?.clear(req, res);
      erpPair?.clear(req,res);
      setCookie(res, sessionCookie, '', 0);
      res.redirect(303, '/login');
    });
    app.use(forms);
    if (pairing) app.use(pairing.router);
    // Keep request-local access to the original redirect field; SDK schema parsing can normalize URLs.
    app.use('/register', (req, _res, next) => registrationRedirects.run(() => req.body?.redirect_uris, next));
    app.use(mcpAuthRouter({
      provider, issuerUrl: issuer, resourceServerUrl: new URL(resource),
      scopesSupported: [SCOPE], resourceName: 'ABiT Remote Platform',
      clientRegistrationOptions: { clientSecretExpirySeconds: 0 }
    }));
  }
  // Separate, opt-in staff-only custody. Only hashes and authenticated encryption
  // reach disk; passwords and browser cookie values never do.
  function staffRememberStore(){
    db.exec('CREATE TABLE IF NOT EXISTS auth_staff_remembered (session_hash TEXT PRIMARY KEY, data_enc TEXT NOT NULL)');
    return Object.freeze({
      load(){return db.prepare('SELECT session_hash,data_enc FROM auth_staff_remembered').all().map(row=>({key:row.session_hash,...JSON.parse(decrypt(row.data_enc,'staff-remember:'+row.session_hash))}));},
      save(key,value){db.prepare('INSERT INTO auth_staff_remembered(session_hash,data_enc) VALUES (?,?) ON CONFLICT(session_hash) DO UPDATE SET data_enc=excluded.data_enc').run(key,encrypt(JSON.stringify(value),'staff-remember:'+key));},
      remove(key){db.prepare('DELETE FROM auth_staff_remembered WHERE session_hash=?').run(key);}
    });
  }
  cleanup();
  if(rememberedMeshRenew&&adConfiguration){
    rememberedMeshTimer=setInterval(async()=>{
      if(rememberedMeshSweep||closed)return;
      rememberedMeshSweep=true;
      try{
        for(const row of db.prepare('SELECT * FROM auth_sessions WHERE expires_at=0').all()){
          if(closed)break;
          try{await renewRememberedMesh(row);}catch{/* identity failure already recorded and closed; transient retry is bounded */}
        }
        // Drop cache entries for sessions no longer present.
        if(!closed)for(const sid of rememberedMeshChecks.keys())if(!db.prepare('SELECT 1 FROM auth_sessions WHERE sid=? AND expires_at=0').get(sid))rememberedMeshChecks.delete(sid);
      }finally{rememberedMeshSweep=false;}
    },60000);rememberedMeshTimer.unref();
  }
  return {
    clearPairing:(req,res)=>erpPair?.clear(req,res),
    install, authenticateBearer, authenticateDashboard, dashboardCsrf, requireDashboardCsrf, devicePairing: pairing, revokeWorkIdentity, requireWorkIdentity, staffRememberStore,
    close() { if (!closed) { closed = true; clearInterval(rememberedMeshTimer); rememberedMeshChecks.clear(); erpPair?.close(); adAuthorization?.close(); registrationRedirects.disable(); pairing?.close(); enrollment.close(); db.close(); key.fill(0); } }
  };
}
