import http from 'node:http';
import https from 'node:https';
import { createHash, randomBytes } from 'node:crypto';
import { MeshClient } from './abit-mesh-client.mjs';

export const GOOGLE_CALLBACK = '/console/auth-oidc-callback';
const GOOGLE_AUTHORIZATION = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_ISSUER = 'https://accounts.google.com';
const COOKIE_NAMES = new Set(['xid', 'xid.sig']);
const digest = value => createHash('sha256').update(value).digest('hex');
const fail = () => Object.assign(new Error('Google sign-in could not be verified. Start sign-in again.'), { code: 'GOOGLE_SIGNIN_FAILED' });
const opaque = value => typeof value === 'string' && /^[A-Za-z0-9_-]{16,512}$/.test(value);

export function validateGoogleClientId(value) {
  if (typeof value !== 'string' || value.length > 256 || !/^[0-9]+(?:-[A-Za-z0-9_-]+)?\.apps\.googleusercontent\.com$/.test(value)) {
    throw new Error('Google sign-in requires a configured Web application client ID');
  }
  return value;
}

function updateCookies(jar, lines = []) {
  for (const line of lines) {
    const pair = line.split(';', 1)[0], split = pair.indexOf('=');
    if (split < 1) continue;
    const name = pair.slice(0, split), value = pair.slice(split + 1);
    if (!COOKIE_NAMES.has(name)) continue;
    if (/[;\r\n\0]/.test(value) || value.length > 32768) throw fail();
    if (!value || /(?:^|;)\s*max-age\s*=\s*0(?:;|$)/i.test(line)) jar.delete(name);
    else jar.set(name, value);
  }
}
function cookieHeader(jar) {
  if (!jar.has('xid') || !jar.has('xid.sig')) throw fail();
  const value = [...jar].map(([name, item]) => name + '=' + item).join('; ');
  if (value.length > 65536) throw fail();
  return value;
}
function cookieJar(value) {
  if (typeof value !== 'string' || value.length > 65536 || /[\r\n\0]/.test(value)) throw fail();
  const jar = new Map();
  for (const pair of value.split(';')) {
    const i = pair.indexOf('='), name = pair.slice(0, i).trim();
    if (i < 1 || !COOKIE_NAMES.has(name) || jar.has(name)) throw fail();
    jar.set(name, pair.slice(i + 1).trim());
  }
  cookieHeader(jar);
  return jar;
}
function getPrivate(url, { cookie, tlsCa, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const request = (url.protocol === 'https:' ? https : http).request(url, {
      method: 'GET', headers: { Accept: 'text/html', ...(cookie ? { Cookie: cookie } : {}) },
      ca: tlsCa, rejectUnauthorized: true
    }, response => {
      let size = 0;
      response.on('data', chunk => {
        size += chunk.length;
        if (size > 128 * 1024) { request.destroy(); reject(fail()); }
      });
      response.on('end', () => resolve({ status: response.statusCode, headers: response.headers }));
      response.on('error', () => reject(fail()));
    });
    const timer = setTimeout(() => { request.destroy(); reject(fail()); }, timeoutMs);
    request.on('close', () => clearTimeout(timer));
    request.on('error', () => reject(fail()));
    request.end();
  });
}

/** Native Mesh OIDC owns token exchange and JWT verification. Never return its cookies to a browser. */
export function createMeshGoogleBackend({ baseUrl, publicUrl, clientId, tlsCa, timeoutMs = 20000, meshFactory } = {}) {
  validateGoogleClientId(clientId);
  const base = new URL(baseUrl), publicOrigin = new URL(publicUrl).origin;
  if (base.username || base.password || base.search || base.hash || base.pathname !== '/console/' ||
      (base.protocol !== 'https:' && !(base.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname)))) throw new Error('Invalid private Google sign-in backend');
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60000) throw new Error('Invalid Google sign-in timeout');
  const callback = publicOrigin + GOOGLE_CALLBACK;
  return {
    async begin() {
      const response = await getPrivate(new URL('auth-oidc', base), { tlsCa, timeoutMs });
      if (![302, 303].includes(response.status) || typeof response.headers.location !== 'string') throw fail();
      const url = new URL(response.headers.location);
      if (url.origin + url.pathname !== GOOGLE_AUTHORIZATION || url.username || url.password || url.hash) throw fail();
      const p = url.searchParams;
      for (const name of new Set(p.keys())) if (p.getAll(name).length !== 1) throw fail();
      const scopes = p.get('scope')?.split(' ').filter(Boolean).sort();
      if (p.get('client_id') !== clientId || p.get('redirect_uri') !== callback || p.get('response_type') !== 'code' ||
          JSON.stringify(scopes) !== JSON.stringify(['email', 'openid', 'profile']) ||
          p.get('code_challenge_method') !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(p.get('code_challenge') || '') ||
          p.get('prompt') !== 'select_account' || p.has('login_hint') || !opaque(p.get('state')) || !opaque(p.get('nonce'))) throw fail();
      const jar = new Map();
      updateCookies(jar, response.headers['set-cookie']);
      return { url: url.href, state: p.get('state'), cookie: cookieHeader(jar) };
    },
    async complete({ cookie, code, state, iss }) {
      if (!opaque(state) || typeof code !== 'string' || !code || code.length > 8192 || /[\r\n\0]/.test(code)) throw fail();
      if (iss !== undefined && iss !== GOOGLE_ISSUER) throw fail();
      const jar = cookieJar(cookie), url = new URL('auth-oidc-callback', base), deadline = Date.now() + timeoutMs;
      url.searchParams.set('code', code); url.searchParams.set('state', state);
      // Preserve the received issuer for native validation; never infer an omitted value.
      if (iss !== undefined) url.searchParams.set('iss', iss);
      const response = await getPrivate(url, { cookie: cookieHeader(jar), tlsCa, timeoutMs });
      if (response.status < 200 || response.status >= 400) throw fail();
      updateCookies(jar, response.headers['set-cookie']);
      const verifiedCookie = cookieHeader(jar);
      const client = meshFactory ? meshFactory({ cookie: verifiedCookie }) : new MeshClient({
        baseUrl: base.href, cookie: verifiedCookie, tlsCa, timeoutMs: Math.max(1, deadline - Date.now())
      });
      try {
        const identity = await client.connect();
        if (!/^user\/console\/~oidc:[A-Za-z0-9_-]{1,255}$/.test(identity?._id || '') || identity?.emailVerified !== true ||
            typeof identity.email !== 'string' || identity.email.length > 320 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(identity.email)) throw fail();
        // A real ordinary read proves this is an authenticated session, not a restricted MFA session.
        await client.listDevices();
        return { cookie: verifiedCookie, identity };
      } finally { client.close(); }
    }
  };
}

/** One-use OIDC flow; Mesh state/nonce/PKCE cookie is encrypted in durable auth storage. */
export function createGoogleSignIn({
  clientId, meshBaseUrl, origin, tlsCa, adapter, db, encrypt, decrypt, time, ttl,
  secure, setCookie, getCookie, withinRate, consumeLoginForm, currentSessionId,
  finishLogin, showLogin, safeError
}) {
  validateGoogleClientId(clientId);
  const backend = adapter || createMeshGoogleBackend({ baseUrl: meshBaseUrl, publicUrl: origin, clientId, tlsCa });
  const cookieName = secure ? '__Host-abit_remote_google' : 'abit_remote_google';
  const lifetime = Math.min(ttl, 600);
  db.exec('CREATE TABLE IF NOT EXISTS auth_google_flows (binding_hash TEXT PRIMARY KEY, state_hash TEXT UNIQUE NOT NULL, transaction_enc TEXT NOT NULL, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0)');
  const cleanup = () => db.prepare('DELETE FROM auth_google_flows WHERE expires_at<=?').run(time());
  const clear = (req, res) => {
    const old = getCookie(req, cookieName);
    if (old) db.prepare('DELETE FROM auth_google_flows WHERE binding_hash=?').run(digest(old));
    setCookie(res, cookieName, '', 0);
  };
  cleanup();
  return {
    clear,
    install(forms) {
      forms.post('/login/google', async (req, res) => {
        const form = consumeLoginForm(req, res);
        if (!form) return;
        if (!withinRate(req, 'google-login', 15)) return safeError(res, 429, 'Too many sign-in attempts. Please wait.');
        if ((currentSessionId(req) || null) !== form.previous_sid) return safeError(res, 409, 'This browser changed accounts. Open Sign in again.');
        cleanup(); clear(req, res);
        let result;
        try { result = await backend.begin(); } catch { return showLogin(req, res, form.return_to, 'Google sign-in is temporarily unavailable. Try again shortly.', 503); }
        const binding = randomBytes(32).toString('base64url'), hash = digest(binding);
        if (!result || !opaque(result.state) || typeof result.cookie !== 'string' || !result.cookie ||
            typeof result.url !== 'string' || !result.url.startsWith(GOOGLE_AUTHORIZATION + '?')) return safeError(res, 502, 'Google sign-in could not be started.');
        db.prepare('INSERT INTO auth_google_flows(binding_hash,state_hash,transaction_enc,expires_at) VALUES(?,?,?,?)').run(
          hash, digest(result.state), encrypt(JSON.stringify({ cookie: result.cookie, returnTo: form.return_to, previousSid: form.previous_sid }), 'google-flow:' + hash), time() + lifetime
        );
        setCookie(res, cookieName, binding, lifetime);
        res.redirect(303, result.url);
      });
      forms.get(GOOGLE_CALLBACK, async (req, res) => {
        if (req.path !== GOOGLE_CALLBACK) return safeError(res, 404, 'Sign-in callback was not found.');
        cleanup();
        const binding = getCookie(req, cookieName), query = new URL(req.originalUrl, origin).searchParams;
        const allowed = new Set(['code', 'state', 'scope', 'authuser', 'prompt', 'hd', 'iss', 'error', 'error_description', 'error_uri']);
        if (req.originalUrl.length > 12288 || [...query.keys()].some(name => !allowed.has(name) || query.getAll(name).length !== 1) ||
            !opaque(query.get('state')) || (query.has('iss') && query.get('iss') !== GOOGLE_ISSUER)) return safeError(res, 400, 'Invalid Google sign-in response. Open Sign in again.');
        const hash = binding ? digest(binding) : null;
        const flow = hash ? db.prepare('SELECT * FROM auth_google_flows WHERE binding_hash=? AND state_hash=? AND used=0 AND expires_at>?').get(hash, digest(query.get('state')), time()) : null;
        if (!flow) return safeError(res, 403, 'Google sign-in expired or belongs to another browser. Open Sign in again.');
        const consumed = db.prepare('UPDATE auth_google_flows SET used=1 WHERE binding_hash=? AND state_hash=? AND used=0 AND expires_at>?').run(hash, flow.state_hash, time());
        if (consumed.changes !== 1) return safeError(res, 403, 'Google sign-in response was already used.');
        setCookie(res, cookieName, '', 0);
        const discard = () => db.prepare('DELETE FROM auth_google_flows WHERE binding_hash=?').run(hash);
        let transaction;
        try { transaction = JSON.parse(decrypt(flow.transaction_enc, 'google-flow:' + hash)); }
        catch { discard(); return safeError(res, 403, 'Google sign-in expired. Open Sign in again.'); }
        if ((currentSessionId(req) || null) !== transaction.previousSid) { discard(); return safeError(res, 409, 'This browser changed accounts. Open Sign in again.'); }
        if (query.has('error')) { discard(); return showLogin(req, res, transaction.returnTo, 'Google sign-in was cancelled. Choose an account to continue.', 401); }
        const code = query.get('code');
        if (!code || code.length > 8192 || /[\r\n\0]/.test(code)) { discard(); return safeError(res, 400, 'Google did not return a valid sign-in response.'); }
        let result;
        try {
          result = await backend.complete({
            cookie: transaction.cookie, code, state: query.get('state'),
            ...(query.has('iss') ? { iss: query.get('iss') } : {})
          });
          if (!result || result.enrollmentRequired === true || typeof result.cookie !== 'string' || result.cookie.length < 8 || result.cookie.length > 65536 ||
              !/^user\/console\/~oidc:[A-Za-z0-9_-]{1,255}$/.test(result.identity?._id || '') || result.identity?.emailVerified !== true) throw fail();
        } catch { discard(); return showLogin(req, res, transaction.returnTo, 'Google sign-in could not be verified. Please try again.', 401); }
        if ((currentSessionId(req) || null) !== transaction.previousSid || !db.prepare('SELECT 1 FROM auth_google_flows WHERE binding_hash=? AND used=1 AND expires_at>?').get(hash,time())) { discard(); return safeError(res, 409, 'This browser changed accounts. Open Sign in again.'); }
        discard();
        return finishLogin(req, res, result, { return_to: transaction.returnTo, previous_sid: transaction.previousSid });
      });
    }
  };
}
