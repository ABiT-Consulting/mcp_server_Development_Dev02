import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createRemoteAuth } from '../src/abit-remote-auth.mjs';

const PASSWORD = 'synthetic-auth-test-password';
const digest = value => createHash('sha256').update(value).digest('base64url');
const hidden = (html, name) => {
  const match = html.match(new RegExp('name="' + name + '" value="([^"]+)"'));
  assert.ok(match, 'Expected form field ' + name);
  return match[1];
};
const cookieHeader = jar => [...jar].map(([name, value]) => name + '=' + value).join('; ');

async function fixture(t, overrides = {}) {
  const folder = mkdtempSync(join(tmpdir(), 'abit-auth-test-'));
  let clock = Date.now();
  const calls = [];
  const f = { folder, auth: null, calls, advance: seconds => { clock += seconds * 1000; } };
  const server = createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  f.base = 'http://127.0.0.1:' + server.address().port;
  f.publicUrl = overrides.publicUrl || f.base;
  f.resource = f.publicUrl + '/mcp';
  f.options = {
    dbPath: join(folder, 'auth.sqlite'), keyFile: join(folder, 'auth.key'),
    publicUrl: f.publicUrl, meshBaseUrl: 'http://127.0.0.1:39999', now: () => clock,
    loginMesh: async options => {
      calls.push({ username: options.username, hasPassword: options.password === PASSWORD, hasToken: Boolean(options.token) });
      if (options.password !== PASSWORD) throw Object.assign(new Error('Sensitive provider text must not be returned'), { code: 'AUTH_FAILED' });
      if (options.username === 'mfa' && options.token !== '123456') throw Object.assign(new Error('MFA is required'), { code: options.token ? 'MFA_INVALID' : 'MFA_REQUIRED' });
      return { cookie: 'synthetic-mesh-cookie-' + options.username, identity: { _id: 'user//' + options.username, name: options.username, email: options.username + '@example.invalid' } };
    },
    ...overrides
  };
  function mount() {
    const app = express();
    f.auth = createRemoteAuth(f.options);
    f.auth.install(app);
    app.get('/who', async (req, res) => {
      const identity = await f.auth.authenticateBearer(req);
      if (!identity) return res.status(401).json({ error: 'unauthorized' });
      res.json({ userId: identity.userId, scope: identity.scope });
    });
    app.get('/session', (req, res) => {
      const identity = f.auth.authenticateDashboard(req);
      if (!identity) return res.status(401).json({ error: 'unauthorized' });
      res.json({ userId: identity.userId, csrf: f.auth.dashboardCsrf(req) });
    });
    app.post('/api/change', express.json(), (req, res) => {
      try { f.auth.requireDashboardCsrf(req); res.json({ ok: true }); }
      catch { res.status(403).json({ error: 'csrf' }); }
    });
    app.use((error, req, res, next) => { res.status(error.status || 500).json({ error: 'request_failed' }); });
    server.removeAllListeners('request'); server.on('request', app);
  }
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    f.auth?.close();
    rmSync(folder, { recursive: true, force: true });
  });
  mount();
  f.restart = () => { f.auth.close(); mount(); };
  f.call = async (path, { method = 'GET', form, json, headers = {}, jar } = {}) => {
    const h = { ...headers };
    if (jar?.size) h.Cookie = cookieHeader(jar);
    if (method !== 'GET' && !Object.hasOwn(h, 'Origin')) h.Origin = f.publicUrl;
    let body;
    if (form) { h['Content-Type'] = 'application/x-www-form-urlencoded'; body = new URLSearchParams(Object.entries(form).filter(([, value]) => value !== undefined)); }
    if (json) { h['Content-Type'] = 'application/json'; body = JSON.stringify(json); }
    const response = await fetch(f.base + path, { method, headers: h, body, redirect: 'manual' });
    if (jar) for (const line of response.headers.getSetCookie()) {
      const first = line.split(';')[0], split = first.indexOf('='), name = first.slice(0, split), value = first.slice(split + 1);
      if (!value) jar.delete(name); else jar.set(name, value);
    }
    const text = await response.text();
    let data;
    if (response.headers.get('content-type')?.includes('application/json')) data = JSON.parse(text);
    return { status: response.status, headers: response.headers, text, data, location: response.headers.get('location') };
  };
  return f;
}
async function login(f, jar, username = 'alice', returnTo = '/', token) {
  const form = await f.call('/login?returnTo=' + encodeURIComponent(returnTo), { jar });
  assert.equal(form.status, 200, form.text);
  const result = await f.call('/login', { method: 'POST', jar, form: { csrf: hidden(form.text, 'csrf'), username, password: PASSWORD, token } });
  assert.equal(result.status, 303, result.text);
  assert.equal(result.location, returnTo);
  return result;
}
const diagnosticFile = f => join(f.folder, 'oauth-redirect-diagnostics.jsonl');
function registeredClientCount(f) {
  const database = new DatabaseSync(f.options.dbPath, { readOnly: true });
  try { return database.prepare('SELECT COUNT(*) AS count FROM auth_clients').get().count; }
  finally { database.close(); }
}
async function register(f, options = {}) {
  const result = await f.call('/register', { method: 'POST', json: { client_name: 'ABiT test client', redirect_uris: ['http://127.0.0.1:48999/callback'], token_endpoint_auth_method: 'none', ...options } });
  assert.equal(result.status, 201, result.text);
  return result.data;
}
async function pending(f, jar, client, options = {}) {
  const verifier = randomBytes(32).toString('base64url');
  const fields = { client_id: client.client_id, redirect_uri: client.redirect_uris[0], response_type: 'code', code_challenge: digest(verifier), code_challenge_method: 'S256', scope: 'mcp:tools', state: 'fixture-state', resource: f.resource, ...options };
  const result = await f.call('/authorize?' + new URLSearchParams(fields), { jar });
  assert.equal(result.status, 303, result.text);
  assert.ok(result.location.startsWith('/consent?'), result.location);
  const consent = await f.call(result.location, { jar });
  assert.equal(consent.status, 200, consent.text);
  return { client, verifier, redirect: fields.redirect_uri, path: result.location, request: hidden(consent.text, 'request'), csrf: hidden(consent.text, 'csrf'), html: consent.text };
}
async function approve(f, jar, p, decision = 'allow') {
  const result = await f.call('/consent', { method: 'POST', jar, form: { request: p.request, csrf: p.csrf, decision } });
  assert.equal(result.status, 303, result.text);
  const url = new URL(result.location);
  assert.equal(url.searchParams.get('state'), 'fixture-state');
  return { code: url.searchParams.get('code'), error: url.searchParams.get('error'), response: result };
}
async function exchange(f, p, code, overrides = {}) {
  return f.call('/token', { method: 'POST', form: { grant_type: 'authorization_code', client_id: p.client.client_id, client_secret: p.client.client_secret, code, code_verifier: p.verifier, redirect_uri: p.redirect, resource: f.resource, ...overrides } });
}
async function grant(f, username = 'alice', clientOptions) {
  const jar = new Map();
  const client = await register(f, clientOptions);
  await login(f, jar, username);
  const p = await pending(f, jar, client);
  const { code } = await approve(f, jar, p);
  const response = await exchange(f, p, code);
  assert.equal(response.status, 200, response.text);
  return { jar, client, p, code, tokens: response.data };
}
const bearer = token => ({ Authorization: 'Bearer ' + token });

test('real HTTP discovery, login, explicit consent and PKCE issue an encrypted durable user grant', async t => {
  const f = await fixture(t), jar = new Map(), client = await register(f);
  const metadata = await f.call('/.well-known/oauth-authorization-server');
  assert.equal(metadata.data.authorization_endpoint, f.base + '/authorize');
  assert.deepEqual(metadata.data.code_challenge_methods_supported, ['S256']);
  const resourceMetadata = await f.call('/.well-known/oauth-protected-resource/mcp');
  assert.equal(resourceMetadata.data.resource, f.resource);
  const verifier = randomBytes(32).toString('base64url');
  const authorize = await f.call('/authorize?' + new URLSearchParams({ client_id: client.client_id, redirect_uri: client.redirect_uris[0], response_type: 'code', code_challenge: digest(verifier), code_challenge_method: 'S256', resource: f.resource, state: 'fixture-state' }), { jar });
  assert.equal(authorize.status, 303);
  assert.ok(authorize.location.startsWith('/login?'));
  const next = new URL(authorize.location, f.base).searchParams.get('returnTo');
  await login(f, jar, 'alice', next);
  const consent = await f.call(next, { jar });
  assert.match(consent.text, /alice@example.invalid/);
  assert.match(consent.text, /ABiT test client/);
  assert.doesNotMatch(consent.text, /synthetic-mesh-cookie/);
  const p = { client, verifier, redirect: client.redirect_uris[0], request: hidden(consent.text, 'request'), csrf: hidden(consent.text, 'csrf') };
  const { code } = await approve(f, jar, p);
  const tokens = await exchange(f, p, code);
  assert.equal(tokens.status, 200, tokens.text);
  assert.equal(tokens.data.scope, 'mcp:tools');
  const who = await f.call('/who', { headers: bearer(tokens.data.access_token) });
  assert.equal(who.data.userId, 'user//alice');
  assert.doesNotMatch(who.text, /cookie|password|refresh_token/);
  const internal = await f.auth.authenticateBearer({ headers: { authorization: 'Bearer ' + tokens.data.access_token } });
  assert.equal(internal.meshCookie, 'synthetic-mesh-cookie-alice');
  assert.equal(readFileSync(f.options.keyFile).length, 32);
  for (const file of readdirSync(f.folder).filter(name => name !== 'auth.key')) {
    const bytes = readFileSync(join(f.folder, file)).toString('utf8');
    for (const secret of [PASSWORD, internal.meshCookie, tokens.data.access_token, tokens.data.refresh_token, code]) assert.ok(!bytes.includes(secret), 'Sensitive value was persisted without protection');
  }
});

test('login and dashboard writes require same-origin CSRF; form replay and open returns fail', async t => {
  const f = await fixture(t), jar = new Map();
  for (const path of ['https://evil.invalid/', '//evil.invalid/', '/\\evil.invalid/']) assert.equal((await f.call('/login?returnTo=' + encodeURIComponent(path))).status, 400);
  const form = await f.call('/login', { jar }), csrf = hidden(form.text, 'csrf');
  const fields = { csrf, username: 'alice', password: PASSWORD };
  assert.equal((await f.call('/login', { method: 'POST', jar, form: fields, headers: { Origin: 'https://evil.invalid' } })).status, 403);
  assert.equal(f.calls.length, 0);
  assert.equal((await f.call('/login', { method: 'POST', jar, form: { ...fields, csrf: 'wrong' } })).status, 403);
  const signed = await f.call('/login', { method: 'POST', jar, form: fields });
  assert.equal(signed.status, 303);
  assert.match(signed.headers.getSetCookie().join(';'), /HttpOnly; SameSite=Lax/);
  const replay = await f.call('/login', { method: 'POST', jar, form: fields });
  assert.equal(replay.status, 403);
  assert.match(replay.text, /go back to ChatGPT and select Connect again/);
  assert.match(replay.text, /href="\/login">open a new sign-in form/);
  assert.equal(f.calls.length, 1);
  const session = await f.call('/session', { jar });
  assert.equal((await f.call('/api/change', { method: 'POST', jar, json: {} })).status, 403);
  assert.equal((await f.call('/api/change', { method: 'POST', jar, json: {}, headers: { 'X-CSRF-Token': session.data.csrf, Origin: 'https://evil.invalid' } })).status, 403);
  assert.equal((await f.call('/api/change', { method: 'POST', jar, json: {}, headers: { 'X-CSRF-Token': session.data.csrf } })).status, 200);
  assert.equal((await f.call('/logout', { method: 'POST', jar, form: { csrf: 'wrong' } })).status, 403);
  assert.equal((await f.call('/logout', { method: 'POST', jar, form: { csrf: session.data.csrf } })).status, 303);
  assert.equal((await f.call('/session', { jar })).status, 401);
});

test('MFA challenge requires a new transient password and verification code, without bypass', async t => {
  const f = await fixture(t), jar = new Map();
  const first = await f.call('/login', { jar });
  const challenge = await f.call('/login', { method: 'POST', jar, form: { csrf: hidden(first.text, 'csrf'), username: 'mfa', password: PASSWORD } });
  assert.equal(challenge.status, 401);
  assert.match(challenge.text, /verification code/i);
  assert.doesNotMatch(challenge.text, new RegExp(PASSWORD));
  assert.equal((await f.call('/session', { jar })).status, 401);
  const success = await f.call('/login', { method: 'POST', jar, form: { csrf: hidden(challenge.text, 'csrf'), username: 'mfa', password: PASSWORD, token: '123456' } });
  assert.equal(success.status, 303, success.text);
  assert.equal((await f.call('/session', { jar })).data.userId, 'user//mfa');
  assert.equal(f.calls.length, 2);
  assert.deepEqual(f.calls.map(x => x.hasToken), [false, true]);
});

test('PKCE mismatch and authorization-code replay fail without issuing another token', async t => {
  const f = await fixture(t), jar = new Map(), client = await register(f);
  await login(f, jar);
  const p = await pending(f, jar, client), { code } = await approve(f, jar, p);
  assert.equal((await exchange(f, p, code, { code_verifier: randomBytes(32).toString('base64url') })).status, 400);
  const first = await exchange(f, p, code);
  assert.equal(first.status, 200, first.text);
  assert.equal((await exchange(f, p, code)).status, 400);
  assert.equal((await f.call('/who', { headers: bearer(first.data.access_token) })).status, 200);
});

test('code and authorization enforce exact client, redirect, resource and S256', async t => {
  const f = await fixture(t), jar = new Map(), client = await register(f), other = await register(f);
  await login(f, jar);
  const p = await pending(f, jar, client), { code } = await approve(f, jar, p);
  for (const change of [{ client_id: other.client_id }, { redirect_uri: 'http://127.0.0.1:48998/callback' }, { resource: f.base + '/other' }, { resource: undefined }]) {
    assert.equal((await exchange(f, p, code, change)).status, 400);
  }
  assert.equal((await exchange(f, p, code)).status, 200);
  const base = { client_id: client.client_id, redirect_uri: client.redirect_uris[0], response_type: 'code', code_challenge: digest(p.verifier), code_challenge_method: 'S256', resource: f.resource };
  for (const change of [{ redirect_uri: 'http://127.0.0.1:48998/callback' }, { resource: f.base + '/other' }, { code_challenge_method: 'plain' }, { scope: 'admin' }]) {
    const result = await f.call('/authorize?' + new URLSearchParams({ ...base, ...change }), { jar });
    assert.ok([302, 400].includes(result.status), result.text);
    if (result.status === 302) assert.ok(new URL(result.location).searchParams.has('error'));
  }
});

test('refresh rotation detects reuse and revokes only that grant family', async t => {
  const f = await fixture(t), alice = await grant(f), bob = await grant(f, 'bob');
  const refresh = token => f.call('/token', { method: 'POST', form: { grant_type: 'refresh_token', client_id: alice.client.client_id, refresh_token: token, resource: f.resource } });
  const rotated = await refresh(alice.tokens.refresh_token);
  assert.equal(rotated.status, 200, rotated.text);
  assert.notEqual(rotated.data.refresh_token, alice.tokens.refresh_token);
  assert.equal((await f.call('/who', { headers: bearer(rotated.data.access_token) })).status, 200);
  assert.equal((await refresh(alice.tokens.refresh_token)).status, 400);
  assert.equal((await f.call('/who', { headers: bearer(rotated.data.access_token) })).status, 401);
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 401);
  assert.equal((await f.call('/who', { headers: bearer(bob.tokens.access_token) })).data.userId, 'user//bob');
});

test('another OAuth client cannot refresh or revoke a user grant', async t => {
  const f = await fixture(t), alice = await grant(f), other = await register(f);
  const denied = await f.call('/token', { method: 'POST', form: { grant_type: 'refresh_token', client_id: other.client_id, refresh_token: alice.tokens.refresh_token, resource: f.resource } });
  assert.equal(denied.status, 400);
  const revoke = await f.call('/revoke', { method: 'POST', form: { client_id: other.client_id, token: alice.tokens.access_token } });
  assert.equal(revoke.status, 200);
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 200);
  assert.equal((await f.call('/revoke', { method: 'POST', form: { client_id: alice.client.client_id, token: alice.tokens.refresh_token } })).status, 200);
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 401);
});

test('expiry applies to access, dashboard session, authorization code and refresh grant', async t => {
  const f = await fixture(t, { accessTtlSeconds: 2, sessionTtlSeconds: 5, codeTtlSeconds: 1, refreshTtlSeconds: 10 });
  const alice = await grant(f);
  const pendingCode = await pending(f, alice.jar, alice.client);
  const { code } = await approve(f, alice.jar, pendingCode);
  f.advance(3);
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 401);
  assert.equal((await f.call('/session', { jar: alice.jar })).status, 200);
  assert.equal((await exchange(f, pendingCode, code)).status, 400);
  f.advance(8);
  assert.equal((await f.call('/session', { jar: alice.jar })).status, 401);
  const refresh = await f.call('/token', { method: 'POST', form: { grant_type: 'refresh_token', client_id: alice.client.client_id, refresh_token: alice.tokens.refresh_token, resource: f.resource } });
  assert.equal(refresh.status, 400);
});


function refreshTokens(f, client, token, overrides = {}) {
  return f.call('/token', { method: 'POST', form: {
    grant_type: 'refresh_token', client_id: client.client_id, client_secret: client.client_secret,
    refresh_token: token, resource: f.resource, ...overrides
  } });
}
function withAuthDatabase(f, run) {
  const database = new DatabaseSync(f.options.dbPath);
  try { return run(database); } finally { database.close(); }
}
function snapshotAuthRecords(f) {
  return withAuthDatabase(f, database => Object.fromEntries([
    'auth_meta', 'auth_clients', 'auth_sessions', 'auth_login_forms', 'auth_login_rate',
    'auth_requests', 'auth_grants', 'auth_codes', 'auth_tokens'
  ].map(table => [table, JSON.parse(JSON.stringify(database.prepare('SELECT * FROM ' + table + ' ORDER BY rowid').all()))])));
}

test('persistent authorization requires an explicit boolean policy', async t => {
  for (const persistentAuthorization of ['true', 1, 0, null]) {
    await assert.rejects(fixture(t, { persistentAuthorization }), /persistentAuthorization must be a boolean/);
  }
});

test('persistent authorization refreshes on day 8, day 31 and after a year idle across restarts', async t => {
  const f = await fixture(t, { persistentAuthorization: true }), alice = await grant(f);
  assert.match(alice.p.html, /renews automatically until its access is revoked/);
  let tokens = alice.tokens;
  assert.equal(tokens.expires_in, 600);
  for (const idleDays of [8, 23, 365]) {
    f.advance(idleDays * 86400);
    f.restart();
    assert.equal((await f.call('/who', { headers: bearer(tokens.access_token) })).status, 401);
    assert.equal((await f.call('/session', { jar: alice.jar })).status, 401);
    const renewed = await refreshTokens(f, alice.client, tokens.refresh_token);
    assert.equal(renewed.status, 200, renewed.text);
    assert.notEqual(renewed.data.refresh_token, tokens.refresh_token);
    assert.equal(renewed.data.expires_in, 600);
    tokens = renewed.data;
    assert.equal((await f.call('/who', { headers: bearer(tokens.access_token) })).data.userId, 'user//alice');
    const ctx = await f.auth.authenticateBearer({ headers: { authorization: 'Bearer ' + tokens.access_token } });
    assert.equal(ctx.expiresAt, Math.floor(f.options.now() / 1000) + 600);
  }
  const records = snapshotAuthRecords(f);
  assert.equal(records.auth_grants[0].expires_at, 0);
  assert.ok(records.auth_tokens.filter(row => row.kind === 'refresh').every(row => row.expires_at === 0));
  assert.ok(records.auth_tokens.filter(row => row.kind === 'access').every(row => row.expires_at > 0));
});

test('persistent grants keep authorization codes, dashboard sessions and access tokens short lived', async t => {
  const f = await fixture(t, { persistentAuthorization: true, accessTtlSeconds: 2, sessionTtlSeconds: 5, codeTtlSeconds: 1, refreshTtlSeconds: 10 });
  const alice = await grant(f), p = await pending(f, alice.jar, alice.client), { code } = await approve(f, alice.jar, p);
  f.advance(3);
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 401);
  assert.equal((await f.call('/session', { jar: alice.jar })).status, 200);
  assert.equal((await exchange(f, p, code)).status, 400);
  f.advance(8);
  assert.equal((await f.call('/session', { jar: alice.jar })).status, 401);
  const renewed = await refreshTokens(f, alice.client, alice.tokens.refresh_token);
  assert.equal(renewed.status, 200, renewed.text);
  assert.equal(renewed.data.expires_in, 2);
});

test('persistent refresh still enforces client, resource, scope and explicit family revocation', async t => {
  const f = await fixture(t, { persistentAuthorization: true }), alice = await grant(f), bob = await grant(f, 'bob');
  for (const [client, overrides] of [
    [bob.client, {}],
    [alice.client, { resource: f.base + '/different' }],
    [alice.client, { scope: 'ungranted-scope' }]
  ]) {
    assert.equal((await refreshTokens(f, client, alice.tokens.refresh_token, overrides)).status, 400);
  }
  assert.equal((await f.call('/revoke', { method: 'POST', form: { client_id: bob.client.client_id, token: alice.tokens.refresh_token } })).status, 200);
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 200);
  const renewed = await refreshTokens(f, alice.client, alice.tokens.refresh_token);
  assert.equal(renewed.status, 200, renewed.text);
  assert.equal((await f.call('/revoke', { method: 'POST', form: { client_id: alice.client.client_id, token: renewed.data.refresh_token } })).status, 200);
  f.restart();
  assert.equal((await f.call('/who', { headers: bearer(renewed.data.access_token) })).status, 401);
  assert.equal((await refreshTokens(f, alice.client, renewed.data.refresh_token)).status, 400);
  assert.equal((await f.call('/who', { headers: bearer(bob.tokens.access_token) })).data.userId, 'user//bob');
});


test('persistent refresh rejects mismatched stored bindings without consuming or revoking the real family', async t => {
  const f = await fixture(t, { persistentAuthorization: true }), alice = await grant(f), other = await register(f);
  const tokenHash = createHash('sha256').update(alice.tokens.refresh_token).digest('hex');
  const original = withAuthDatabase(f, db => db.prepare('SELECT * FROM auth_tokens WHERE token_hash=?').get(tokenHash));
  for (const [field, value, client] of [
    ['client_id', other.client_id, other],
    ['resource', f.base + '/different', alice.client],
    ['scope', 'ungranted-scope', alice.client]
  ]) {
    withAuthDatabase(f, db => db.prepare('UPDATE auth_tokens SET ' + field + '=? WHERE token_hash=?').run(value, tokenHash));
    assert.equal((await refreshTokens(f, client, alice.tokens.refresh_token)).status, 400);
    withAuthDatabase(f, db => db.prepare('UPDATE auth_tokens SET ' + field + '=? WHERE token_hash=?').run(original[field], tokenHash));
    assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 200);
  }
  const saved = withAuthDatabase(f, db => db.prepare('SELECT consumed FROM auth_tokens WHERE token_hash=?').get(tokenHash));
  assert.equal(saved.consumed, 0);
  assert.equal((await refreshTokens(f, alice.client, alice.tokens.refresh_token)).status, 200);
});

test('persistent replay revokes only its family after long idle and gateway restart', async t => {
  const f = await fixture(t, { persistentAuthorization: true }), alice = await grant(f), bob = await grant(f, 'bob');
  const firstRotation = await refreshTokens(f, alice.client, alice.tokens.refresh_token);
  assert.equal(firstRotation.status, 200);
  f.advance(31 * 86400);
  f.restart();
  const aliceRenewed = await refreshTokens(f, alice.client, firstRotation.data.refresh_token);
  const bobRenewed = await refreshTokens(f, bob.client, bob.tokens.refresh_token);
  assert.equal(aliceRenewed.status, 200);
  assert.equal(bobRenewed.status, 200);
  const replay = await refreshTokens(f, alice.client, alice.tokens.refresh_token);
  assert.equal(replay.status, 400);
  assert.equal(replay.data.error, 'invalid_grant');
  f.restart();
  assert.equal((await f.call('/who', { headers: bearer(aliceRenewed.data.access_token) })).status, 401);
  assert.equal((await refreshTokens(f, alice.client, aliceRenewed.data.refresh_token)).status, 400);
  assert.equal((await f.call('/who', { headers: bearer(bobRenewed.data.access_token) })).data.userId, 'user//bob');
});

test('persistent mode never treats a zero access deadline as an unlimited access token', async t => {
  const f = await fixture(t, { persistentAuthorization: true }), alice = await grant(f);
  withAuthDatabase(f, db => db.prepare("UPDATE auth_tokens SET expires_at=0 WHERE kind='access'").run());
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 401);
  assert.equal((await refreshTokens(f, alice.client, alice.tokens.refresh_token)).status, 200);
});

test('deleting a registered client invalidates its persistent grant immediately', async t => {
  const f = await fixture(t, { persistentAuthorization: true }), alice = await grant(f);
  withAuthDatabase(f, db => db.prepare('DELETE FROM auth_clients WHERE client_id=?').run(alice.client.client_id));
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 401);
  assert.equal((await refreshTokens(f, alice.client, alice.tokens.refresh_token)).data.error, 'invalid_client');
});

test('bounded mode fails closed on persistent records without changing them', async t => {
  const f = await fixture(t, { persistentAuthorization: true }), alice = await grant(f), before = snapshotAuthRecords(f);
  f.options.persistentAuthorization = false;
  f.restart();
  assert.deepEqual(snapshotAuthRecords(f), before);
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 401);
  assert.equal((await refreshTokens(f, alice.client, alice.tokens.refresh_token)).status, 400);
  f.options.persistentAuthorization = true;
  f.restart();
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 200);
});

test('legacy migration preserves identities, secrets, hashes, finite tokens and consumed replay history', async t => {
  const f = await fixture(t), alice = await grant(f);
  const rotated = await refreshTokens(f, alice.client, alice.tokens.refresh_token);
  assert.equal(rotated.status, 200);
  const before = snapshotAuthRecords(f), expected = structuredClone(before);
  expected.auth_grants[0].expires_at = 0;
  for (const row of expected.auth_tokens) if (row.kind === 'refresh' && row.consumed === 0) row.expires_at = 0;
  f.options.persistentAuthorization = true;
  f.restart();
  assert.deepEqual(snapshotAuthRecords(f), expected);
  f.restart();
  assert.deepEqual(snapshotAuthRecords(f), expected);
  assert.equal((await f.call('/who', { headers: bearer(rotated.data.access_token) })).data.userId, 'user//alice');
  f.advance(8 * 86400);
  f.restart();
  assert.equal((await f.call('/who', { headers: bearer(rotated.data.access_token) })).status, 401);
  const renewed = await refreshTokens(f, alice.client, rotated.data.refresh_token);
  assert.equal(renewed.status, 200, renewed.text);
  assert.equal((await f.call('/who', { headers: bearer(renewed.data.access_token) })).data.userId, 'user//alice');
  assert.equal((await refreshTokens(f, alice.client, alice.tokens.refresh_token)).status, 400);
  assert.equal((await f.call('/who', { headers: bearer(renewed.data.access_token) })).status, 401);
});


test('legacy migration excludes expired, revoked and incorrectly bound authorization', async t => {
  const cases = [
    ['grant at expiry boundary', (db, f, a) => db.prepare('UPDATE auth_grants SET expires_at=? WHERE client_id=?').run(Math.floor(f.options.now() / 1000), a.client.client_id)],
    ['revoked grant', (db, _f, a) => db.prepare('UPDATE auth_grants SET revoked=1 WHERE client_id=?').run(a.client.client_id)],
    ['deleted client', (db, _f, a) => db.prepare('DELETE FROM auth_clients WHERE client_id=?').run(a.client.client_id)],
    ['consumed refresh only', (db, _f, a) => db.prepare("UPDATE auth_tokens SET consumed=1 WHERE client_id=? AND kind='refresh'").run(a.client.client_id)],
    ['refresh at expiry boundary', (db, f, a) => db.prepare("UPDATE auth_tokens SET expires_at=? WHERE client_id=? AND kind='refresh'").run(Math.floor(f.options.now() / 1000), a.client.client_id)],
    ['foreign refresh client', (db, _f, a) => db.prepare("UPDATE auth_tokens SET client_id='missing-client' WHERE client_id=? AND kind='refresh'").run(a.client.client_id)],
    ['foreign refresh resource', (db, _f, a) => db.prepare("UPDATE auth_tokens SET resource='https://foreign.invalid/mcp' WHERE client_id=? AND kind='refresh'").run(a.client.client_id)],
    ['foreign refresh scope', (db, _f, a) => db.prepare("UPDATE auth_tokens SET scope='foreign' WHERE client_id=? AND kind='refresh'").run(a.client.client_id)],
    ['foreign grant resource', (db, _f, a) => db.prepare("UPDATE auth_grants SET resource='https://foreign.invalid/mcp' WHERE client_id=?").run(a.client.client_id)],
    ['foreign grant scope', (db, _f, a) => db.prepare("UPDATE auth_grants SET scope='foreign' WHERE client_id=?").run(a.client.client_id)]
  ];
  for (const [name, change] of cases) await t.test(name, async t => {
    const f = await fixture(t), alice = await grant(f);
    withAuthDatabase(f, db => change(db, f, alice));
    const before = snapshotAuthRecords(f);
    f.options.persistentAuthorization = true;
    f.restart();
    assert.deepEqual(snapshotAuthRecords(f), before);
    assert.equal((await refreshTokens(f, alice.client, alice.tokens.refresh_token)).status, 400);
  });
});

test('legacy migration is atomic if a database update fails', async t => {
  const f = await fixture(t), alice = await grant(f), before = snapshotAuthRecords(f);
  withAuthDatabase(f, db => db.exec("CREATE TRIGGER reject_persistent_migration BEFORE UPDATE OF expires_at ON auth_grants WHEN NEW.expires_at=0 BEGIN SELECT RAISE(ABORT,'synthetic migration failure'); END;"));
  f.options.persistentAuthorization = true;
  assert.throws(() => f.restart(), /synthetic migration failure/);
  assert.deepEqual(snapshotAuthRecords(f), before);
  withAuthDatabase(f, db => db.exec('DROP TRIGGER reject_persistent_migration'));
  f.restart();
  assert.equal((await refreshTokens(f, alice.client, alice.tokens.refresh_token)).status, 200);
});

test('a valid legacy authorization code adopts persistent policy only on its authenticated exchange', async t => {
  const f = await fixture(t), jar = new Map(), client = await register(f);
  await login(f, jar);
  const p = await pending(f, jar, client), { code } = await approve(f, jar, p), before = snapshotAuthRecords(f);
  f.options.persistentAuthorization = true;
  f.restart();
  assert.deepEqual(snapshotAuthRecords(f), before);
  assert.equal((await exchange(f, p, code, { code_verifier: 'incorrect' })).status, 400);
  assert.deepEqual(snapshotAuthRecords(f), before);
  const tokens = await exchange(f, p, code);
  assert.equal(tokens.status, 200, tokens.text);
  assert.equal(snapshotAuthRecords(f).auth_grants[0].expires_at, 0);
  assert.equal((await exchange(f, p, code)).status, 400);
  f.advance(31 * 86400);
  f.restart();
  assert.equal((await refreshTokens(f, client, tokens.data.refresh_token)).status, 200);
});

test('consent is session-bound, and explicit account switching changes the granted identity', async t => {
  const f = await fixture(t), alice = await grant(f), bobJar = new Map();
  await login(f, bobJar, 'bob');
  const p = await pending(f, alice.jar, alice.client);
  assert.equal((await f.call(p.path, { jar: bobJar })).status, 403);
  const bobSession = await f.call('/session', { jar: bobJar });
  assert.equal((await f.call('/consent', { method: 'POST', jar: bobJar, form: { request: p.request, csrf: bobSession.data.csrf, decision: 'allow' } })).status, 403);
  await login(f, alice.jar, 'bob', p.path);
  const consent = await f.call(p.path, { jar: alice.jar });
  assert.match(consent.text, /bob@example.invalid/);
  assert.doesNotMatch(consent.text, /alice@example.invalid/);
  const changed = { ...p, csrf: hidden(consent.text, 'csrf') };
  const { code } = await approve(f, alice.jar, changed);
  const token = await exchange(f, changed, code);
  assert.equal(token.status, 200, token.text);
  assert.equal((await f.call('/who', { headers: bearer(token.data.access_token) })).data.userId, 'user//bob');
  // Separate, previously authorized OAuth grants retain their original identity.
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).data.userId, 'user//alice');
});

test('explicit denial and consent replay issue no authorization code', async t => {
  const f = await fixture(t), jar = new Map(), client = await register(f);
  await login(f, jar);
  const p = await pending(f, jar, client);
  const denied = await approve(f, jar, p, 'deny');
  assert.equal(denied.error, 'access_denied');
  assert.equal(denied.code, null);
  assert.equal((await f.call('/consent', { method: 'POST', jar, form: { csrf: p.csrf, request: p.request, decision: 'allow' } })).status, 403);
});

test('consent policies permit only the active registered callback origin for both decisions', async t => {
  for (const googleEnabled of [false, true]) for (const decision of ['allow', 'deny']) {
    await t.test((googleEnabled ? 'Google enabled ' : 'Local sign-in ') + decision, async t => {
      const callback = 'https://chatgpt.com/connector/oauth/consent_policy_fixture';
      const unselected = 'https://unselected.example.invalid/callback';
      const f = await fixture(t, {
        publicUrl: 'https://mcp.example.invalid', allowedRedirectUris: [callback, unselected],
        googleClientId: googleEnabled ? '123456789-syntheticclient.apps.googleusercontent.com' : undefined,
        googleMesh: { begin() { throw new Error('No external Google call expected'); }, complete() { throw new Error('No external Google call expected'); } }
      });
      const jar = new Map(), client = await register(f, { redirect_uris: [callback, unselected] });
      const base = (await f.call('/login')).headers.get('content-security-policy');
      assert.equal(base, googleEnabled
        ? "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self' https://accounts.google.com; frame-ancestors 'none'; base-uri 'none'"
        : "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
      await login(f, jar);
      const p = await pending(f, jar, client), page = await f.call(p.path, { jar });
      const consentPolicy = page.headers.get('content-security-policy');
      const directives = policy => policy.split(';').map(value => value.trim());
      const formTargets = policy => directives(policy).find(value => value.startsWith('form-action ')).split(/\s+/).slice(1);
      assert.deepEqual(formTargets(consentPolicy), [...formTargets(base), 'https://chatgpt.com']);
      assert.deepEqual(directives(consentPolicy).filter(value => !value.startsWith('form-action ')), directives(base).filter(value => !value.startsWith('form-action ')));
      assert.ok(!consentPolicy.includes('unselected.example.invalid'));
      const result = await approve(f, jar, p, decision);
      assert.equal(result.response.headers.get('content-security-policy'), consentPolicy);
      const target = new URL(result.response.location);
      assert.equal(target.origin + target.pathname, callback);
      assert.equal(target.searchParams.get('state'), 'fixture-state');
      if (decision === 'allow') assert.equal((await exchange(f, p, result.code)).status, 200);
      else { assert.equal(result.code, null); assert.equal(result.error, 'access_denied'); }
      for (const path of ['/login', '/mfa/setup', '/setup']) {
        assert.equal((await f.call(path, { jar })).headers.get('content-security-policy'), base, path);
      }
      const badLogout = await f.call('/logout', { method: 'POST', jar, form: { csrf: 'invalid' } });
      assert.equal(badLogout.status, 403);
      assert.equal(badLogout.headers.get('content-security-policy'), base);
    });
  }
});

test('invalid consent submissions retain the base policy and cannot replace stored OAuth state or callback', async t => {
  const callback = 'https://chatgpt.com/connector/oauth/consent_guard_fixture';
  const f = await fixture(t, { publicUrl: 'https://mcp.example.invalid', allowedRedirectUris: [callback] });
  const jar = new Map(), client = await register(f, { redirect_uris: [callback] });
  await login(f, jar);
  const base = (await f.call('/login')).headers.get('content-security-policy');
  const p = await pending(f, jar, client), form = { request: p.request, csrf: p.csrf, decision: 'allow' };
  const other = new Map();
  await login(f, other, 'bob');
  const otherSession = await f.call('/session', { jar: other });
  const denied = [
    await f.call('/consent', { method: 'POST', jar, form, headers: { Origin: 'https://evil.example.invalid' } }),
    await f.call('/consent', { method: 'POST', jar, form: { ...form, csrf: 'wrong' } }),
    await f.call('/consent', { method: 'POST', jar, form: { ...form, request: randomBytes(32).toString('base64url') } }),
    await f.call('/consent', { method: 'POST', jar: other, form: { ...form, csrf: otherSession.data.csrf } }),
    await f.call(p.path, { jar: other })
  ];
  for (const result of denied) {
    assert.equal(result.status, 403);
    assert.equal(result.location, null);
    assert.equal(result.headers.get('content-security-policy'), base);
  }
  const database = new DatabaseSync(f.options.dbPath, { readOnly: true });
  try {
    assert.equal(database.prepare('SELECT COUNT(*) AS count FROM auth_codes').get().count, 0);
    assert.equal(database.prepare('SELECT COUNT(*) AS count FROM auth_grants').get().count, 0);
    assert.equal(database.prepare('SELECT used FROM auth_requests').get().used, 0);
  } finally { database.close(); }
  const result = await f.call('/consent', { method: 'POST', jar, form: { ...form, state: 'attacker-state', redirect_uri: 'https://evil.example.invalid/callback' } });
  assert.equal(result.status, 303);
  const target = new URL(result.location);
  assert.equal(target.origin + target.pathname, callback);
  assert.equal(target.searchParams.get('state'), 'fixture-state');
  assert.ok(!result.headers.get('content-security-policy').includes('evil.example.invalid'));
  const replay = await f.call('/consent', { method: 'POST', jar, form });
  assert.equal(replay.status, 403);
  assert.equal(replay.headers.get('content-security-policy'), base);
});

test('consent rechecks current registration and exact allowlist before policy expansion or code issuance', async t => {
  for (const change of ['allowlist removal', 'client removal', 'registered redirect removal']) {
    await t.test(change, async t => {
      const callback = 'https://chatgpt.com/connector/oauth/consent_revocation_fixture';
      const other = 'https://unselected.example.invalid/callback';
      const f = await fixture(t, { publicUrl: 'https://mcp.example.invalid', allowedRedirectUris: [callback, other] });
      const jar = new Map(), client = await register(f, { redirect_uris: [callback, other] });
      await login(f, jar);
      const base = (await f.call('/login')).headers.get('content-security-policy');
      const p = await pending(f, jar, client);
      if (change === 'allowlist removal') { f.options.allowedRedirectUris = [other]; f.restart(); }
      else {
        const database = new DatabaseSync(f.options.dbPath);
        try {
          if (change === 'client removal') database.prepare('DELETE FROM auth_clients WHERE client_id=?').run(client.client_id);
          else database.prepare('UPDATE auth_clients SET metadata=? WHERE client_id=?').run(JSON.stringify({ ...client, redirect_uris: [other] }), client.client_id);
        } finally { database.close(); }
      }
      const page = await f.call(p.path, { jar });
      const submitted = await f.call('/consent', { method: 'POST', jar, form: { request: p.request, csrf: p.csrf, decision: 'allow' } });
      for (const result of [page, submitted]) {
        assert.equal(result.status, 403);
        assert.equal(result.location, null);
        assert.equal(result.headers.get('content-security-policy'), base);
      }
      const database = new DatabaseSync(f.options.dbPath, { readOnly: true });
      try {
        assert.equal(database.prepare('SELECT COUNT(*) AS count FROM auth_codes').get().count, 0);
        assert.equal(database.prepare('SELECT COUNT(*) AS count FROM auth_grants').get().count, 0);
        assert.equal(database.prepare('SELECT used FROM auth_requests').get().used, 0);
      } finally { database.close(); }
    });
  }
});

test('production registration is exact-HTTPS allowlisted and cookies are Secure', async t => {
  const f = await fixture(t, { publicUrl: 'https://mcp.example.invalid', allowedRedirectUris: ['https://client.example.invalid/callback'] });
  for (const redirect of ['http://127.0.0.1:48999/callback', 'https://unknown.example.invalid/callback', 'https://client.example.invalid/callback/extra', 'https://client.example.invalid/callback#fragment']) {
    const result = await f.call('/register', { method: 'POST', json: { redirect_uris: [redirect], token_endpoint_auth_method: 'none' } });
    assert.equal(result.status, 400, result.text);
  }
  const registered = await register(f, { redirect_uris: ['https://client.example.invalid/callback'] });
  assert.equal(registered.redirect_uris[0], 'https://client.example.invalid/callback');
  const loginForm = await f.call('/login');
  assert.match(loginForm.headers.get('set-cookie'), /^__Host-abit_remote_login=/);
  assert.match(loginForm.headers.get('set-cookie'), /; Secure/);
  assert.match(loginForm.headers.get('content-security-policy'), /form-action 'self'/);
});

test('public registration denies all redirects until an allowlist is configured', async t => {
  const f = await fixture(t, { publicUrl: 'https://mcp.example.invalid' });
  const result = await f.call('/register', { method: 'POST', json: { redirect_uris: ['https://client.example.invalid/callback'], token_endpoint_auth_method: 'none' } });
  assert.equal(result.status, 400);
  assert.throws(() => createRemoteAuth({ ...f.options, publicUrl: 'http://mcp.example.invalid' }), /HTTPS/);
});

test('denied public ChatGPT callbacks have a private diagnostic without registration or public reflection', async t => {
  const events = [];
  const warning = t.mock.method(console, 'warn', (...args) => events.push(args));
  const redirects = ['https://chatgpt.com/connector/oauth/fixture_Abit-123', 'https://chatgpt.com/connector_platform_oauth_redirect'];
  const f = await fixture(t, { publicUrl: 'https://mcp.example.invalid' });
  for (const redirect of redirects) {
    const result = await f.call('/register', { method: 'POST', json: { redirect_uris: [redirect], client_name: 'private-fixture-name', token_endpoint_auth_method: 'client_secret_post' } });
    assert.equal(result.status, 400);
    assert.deepEqual(result.data, { error: 'invalid_client_metadata', error_description: 'Redirect URI is not allowed' });
    assert.equal(registeredClientCount(f), 0);
  }
  assert.deepEqual(events, redirects.map(redirectUri => [JSON.stringify({ event: 'abit_oauth_redirect_denied', redirectUri })]));
  const expectedLines = events.map(([line]) => line).join('\n') + '\n';
  assert.equal(readFileSync(diagnosticFile(f), 'utf8'), expectedLines);
  const diagnosticInfo = lstatSync(diagnosticFile(f));
  assert.equal(diagnosticInfo.isFile(), true);
  assert.equal(diagnosticInfo.isSymbolicLink(), false);
  assert.equal(diagnosticInfo.nlink, 1);
  if (process.platform !== 'win32') {
    assert.equal(diagnosticInfo.mode & 0o7777, 0o600);
    assert.equal(diagnosticInfo.uid, process.geteuid());
  }

  const allowed = await fixture(t, { publicUrl: 'https://mcp.example.invalid', allowedRedirectUris: [redirects[0]] });
  const registered = await register(allowed, { redirect_uris: [redirects[0]] });
  assert.deepEqual(registered.redirect_uris, [redirects[0]]);
  assert.equal(registeredClientCount(allowed), 1);
  assert.equal(events.length, 2, 'Allowed callbacks must not produce denial diagnostics');
  assert.equal(existsSync(diagnosticFile(allowed)), false);

  warning.mock.restore();
  t.mock.method(console, 'warn', () => { throw new Error('Synthetic diagnostic sink failure'); });
  const denied = await f.call('/register', { method: 'POST', json: { redirect_uris: [redirects[0]], token_endpoint_auth_method: 'none' } });
  assert.equal(denied.status, 400);
  assert.deepEqual(denied.data, { error: 'invalid_client_metadata', error_description: 'Redirect URI is not allowed' });
  assert.equal(registeredClientCount(f), 0);
  assert.equal(readFileSync(diagnosticFile(f), 'utf8'), expectedLines + events[0][0] + '\n');
});

test('redirect diagnostics exclude unsafe, ambiguous and noncanonical values', async t => {
  const events = [];
  t.mock.method(console, 'warn', (...args) => events.push(args));
  const safe = 'https://chatgpt.com/connector/oauth/fixture_Abit-123';
  const cases = [
    ['foreign host', ['https://example.invalid/connector/oauth/fixture']],
    ['suffix host', ['https://chatgpt.com.example.invalid/connector/oauth/fixture']],
    ['userinfo', ['https://private-user@chatgpt.com/connector/oauth/fixture']],
    ['password', ['https://private-user:private-secret@chatgpt.com/connector/oauth/fixture']],
    ['HTTP', [safe.replace('https:', 'http:')]],
    ['custom port', [safe.replace('chatgpt.com', 'chatgpt.com:8443')]],
    ['explicit default port', [safe.replace('chatgpt.com', 'chatgpt.com:443')]],
    ['query', [safe + '?state=private-secret']],
    ['empty query', [safe + '?']],
    ['fragment', [safe + '#private-secret']],
    ['empty fragment', [safe + '#']],
    ['uppercase scheme', [safe.replace('https:', 'HTTPS:')]],
    ['uppercase host', [safe.replace('chatgpt.com', 'CHATGPT.COM')]],
    ['path normalization', ['https://chatgpt.com/unused/../connector/oauth/fixture']],
    ['backslash', ['https://chatgpt.com/connector\\oauth/fixture']],
    ['embedded control', [safe.replace('chatgpt', 'chat\tgpt')]],
    ['trailing newline', [safe + '\n']],
    ['surrounding whitespace', [' ' + safe + ' ']],
    ['encoded identifier', ['https://chatgpt.com/connector/oauth/%66ixture']],
    ['encoded slash', ['https://chatgpt.com/connector%2Foauth/fixture']],
    ['unapproved path', ['https://chatgpt.com/oauth/callback']],
    ['extra segment', [safe + '/extra']],
    ['empty callback identifier', ['https://chatgpt.com/connector/oauth/']],
    ['long identifier', ['https://chatgpt.com/connector/oauth/' + 'a'.repeat(129)]],
    ['overlong URI', ['https://chatgpt.com/connector/oauth/' + 'a'.repeat(300)]],
    ['two safe values', [safe, 'https://chatgpt.com/connector_platform_oauth_redirect']],
    ['mixed values', [safe, 'https://example.invalid/callback']],
    ['duplicate values', [safe, safe]],
    ['too many values', Array(9).fill(safe)],
    ['empty array', []],
    ['non-string value', [null]],
    ['not an array', safe],
    ['malformed URL', ['not-a-url']],
    ['missing redirects', undefined]
  ];
  for (const [name, redirect_uris] of cases) {
    await t.test(name, async t => {
      const f = await fixture(t, { publicUrl: 'https://mcp.example.invalid' });
      events.length = 0;
      const result = await f.call('/register', { method: 'POST', json: { redirect_uris, token_endpoint_auth_method: 'none' } });
      assert.equal(result.status, 400, result.text);
      assert.equal(result.data.error, 'invalid_client_metadata');
      assert.equal(events.length, 0, 'Unsafe callback metadata must not be logged');
      assert.equal(existsSync(diagnosticFile(f)), false);
      assert.equal(registeredClientCount(f), 0);
      for (const value of Array.isArray(redirect_uris) ? redirect_uris : [redirect_uris]) {
        if (typeof value === 'string' && value.length) assert.ok(!result.text.includes(value), 'Input must not be reflected in the error');
      }
    });
  }
});

test('concurrent registrations keep diagnostic redirect fields isolated per request', async t => {
  const events = [];
  t.mock.method(console, 'warn', (...args) => events.push(args));
  const f = await fixture(t, { publicUrl: 'https://mcp.example.invalid' });
  const first = 'https://chatgpt.com/connector/oauth/concurrent_first';
  const second = 'https://chatgpt.com/connector/oauth/concurrent_second';
  const requests = [[first], [first + '\n'], [second], [second + '?state=private-secret'], [first, second]];
  const responses = await Promise.all(requests.map(redirect_uris => f.call('/register', {
    method: 'POST', json: { redirect_uris, token_endpoint_auth_method: 'none' }
  })));
  for (const response of responses) {
    assert.equal(response.status, 400);
    assert.deepEqual(response.data, { error: 'invalid_client_metadata', error_description: 'Redirect URI is not allowed' });
  }
  assert.deepEqual(events.map(([event]) => JSON.parse(event)).sort((a, b) => a.redirectUri.localeCompare(b.redirectUri)),
    [first, second].map(redirectUri => ({ event: 'abit_oauth_redirect_denied', redirectUri })));
  assert.equal(registeredClientCount(f), 0);
  assert.deepEqual(readFileSync(diagnosticFile(f), 'utf8').trimEnd().split('\n').sort(), events.map(([line]) => line).sort());
});

test('accepted and unsafe redirects leave an existing diagnostic file unchanged', async t => {
  t.mock.method(console, 'warn', () => {});
  const allowed = 'https://chatgpt.com/connector/oauth/allowed_fixture';
  const denied = 'https://chatgpt.com/connector/oauth/denied_fixture';
  const f = await fixture(t, { publicUrl: 'https://mcp.example.invalid', allowedRedirectUris: [allowed] });
  assert.equal((await f.call('/register', { method: 'POST', json: { redirect_uris: [denied], token_endpoint_auth_method: 'none' } })).status, 400);
  const before = readFileSync(diagnosticFile(f), 'utf8');
  assert.equal((await f.call('/register', { method: 'POST', json: { redirect_uris: [denied + '?state=private-secret'], token_endpoint_auth_method: 'none' } })).status, 400);
  assert.equal(readFileSync(diagnosticFile(f), 'utf8'), before);
  await register(f, { redirect_uris: [allowed] });
  assert.equal(readFileSync(diagnosticFile(f), 'utf8'), before);
  assert.equal(registeredClientCount(f), 1);
});

test('unsafe existing diagnostic targets stay untouched and registration remains denied', async t => {
  const events = [];
  t.mock.method(console, 'warn', (...args) => events.push(args));
  const cases = ['directory', 'symlink', 'dangling symlink', 'hardlink', 'oversized file', 'nonprivate mode', 'readonly mode', 'wrong owner'];
  for (const name of cases) {
    await t.test(name, { skip: process.platform === 'win32' && ['nonprivate mode', 'readonly mode', 'wrong owner'].includes(name) }, async t => {
      const f = await fixture(t, { publicUrl: 'https://mcp.example.invalid' });
      const target = join(f.folder, 'unrelated-target.txt'), log = diagnosticFile(f);
      const sentinel = 'Unrelated fixture data must remain unchanged\n';
      writeFileSync(target, sentinel, { mode: 0o600 });
      if (name === 'directory') mkdirSync(log);
      else if (name === 'symlink' || name === 'dangling symlink') {
        try { symlinkSync(name === 'symlink' ? target : join(f.folder, 'absent-target.txt'), log, 'file'); }
        catch (error) { if (process.platform === 'win32' && ['EPERM', 'EACCES'].includes(error.code)) { t.skip('Windows file-symlink privilege unavailable'); return; } throw error; }
      } else if (name === 'hardlink') linkSync(target, log);
      else {
        writeFileSync(log, name === 'oversized file' ? 'x'.repeat(65536) : sentinel, { mode: 0o600 });
        if (name === 'nonprivate mode') chmodSync(log, 0o644);
        if (name === 'readonly mode') chmodSync(log, 0o400);
        if (name === 'wrong owner') { const owner = process.geteuid(); t.mock.method(process, 'geteuid', () => owner + 1); }
      }
      const before = lstatSync(log), previousBytes = before.isFile() ? readFileSync(log) : undefined;
      events.length = 0;
      const result = await f.call('/register', { method: 'POST', json: { redirect_uris: ['https://chatgpt.com/connector/oauth/private_file_fixture'], token_endpoint_auth_method: 'none' } });
      assert.equal(result.status, 400);
      assert.deepEqual(result.data, { error: 'invalid_client_metadata', error_description: 'Redirect URI is not allowed' });
      assert.equal(registeredClientCount(f), 0);
      assert.equal(events.length, 1, 'Console diagnostic remains independent of the blocked file sink');
      assert.equal(readFileSync(target, 'utf8'), sentinel);
      const after = lstatSync(log);
      assert.equal(after.ino, before.ino);
      assert.equal(after.mode, before.mode);
      assert.equal(after.size, before.size);
      if (before.isFile()) assert.deepEqual(readFileSync(log), previousBytes);
      if (before.isSymbolicLink()) assert.equal(after.isSymbolicLink(), true);
      if (before.isDirectory()) assert.deepEqual(readdirSync(log), []);
      if (name === 'dangling symlink') assert.equal(existsSync(join(f.folder, 'absent-target.txt')), false);
    });
  }
});

test('confidential clients require their issued secret; secret is encrypted on disk', async t => {
  const f = await fixture(t), jar = new Map(), client = await register(f, { token_endpoint_auth_method: 'client_secret_post' });
  assert.ok(client.client_secret);
  assert.equal(client.client_secret_expires_at, 0);
  await login(f, jar);
  const p = await pending(f, jar, client), { code } = await approve(f, jar, p);
  const denied = await exchange(f, p, code, { client_secret: 'incorrect-secret' });
  assert.equal(denied.status, 400);
  assert.equal(denied.data.error, 'invalid_client');
  const result = await exchange(f, p, code);
  assert.equal(result.status, 200, result.text);
  for (const file of readdirSync(f.folder).filter(name => name !== 'auth.key')) assert.ok(!readFileSync(join(f.folder, file)).includes(Buffer.from(client.client_secret)), 'Client secret was persisted unencrypted');
});

test('registered clients survive 31 days while user tokens still expire and revoke', async t => {
  const f = await fixture(t), alice = await grant(f, 'alice', { token_endpoint_auth_method: 'client_secret_post' });
  assert.equal(alice.client.client_secret_expires_at, 0);
  const future = Date.now() + 31 * 86400 * 1000;
  f.advance(31 * 86400);
  t.mock.method(Date, 'now', () => future);
  f.restart();
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 401);
  const expired = await f.call('/token', { method: 'POST', form: {
    grant_type: 'refresh_token', client_id: alice.client.client_id, client_secret: alice.client.client_secret,
    refresh_token: alice.tokens.refresh_token, resource: f.resource
  } });
  assert.equal(expired.status, 400);
  assert.equal(expired.data.error, 'invalid_grant');

  const jar = new Map();
  await login(f, jar);
  const p = await pending(f, jar, alice.client), { code } = await approve(f, jar, p);
  for (const client_secret of [undefined, 'incorrect-secret']) {
    const denied = await exchange(f, p, code, { client_secret });
    assert.equal(denied.status, 400);
    assert.equal(denied.data.error, 'invalid_client');
  }
  const result = await exchange(f, p, code);
  assert.equal(result.status, 200, result.text);
  assert.equal((await f.call('/who', { headers: bearer(result.data.access_token) })).status, 200);
  const revoked = await f.call('/revoke', { method: 'POST', form: {
    client_id: alice.client.client_id, client_secret: alice.client.client_secret, token: result.data.refresh_token
  } });
  assert.equal(revoked.status, 200);
  assert.equal((await f.call('/who', { headers: bearer(result.data.access_token) })).status, 401);

  const database = new DatabaseSync(f.options.dbPath);
  try {
    const stored = database.prepare('SELECT metadata FROM auth_clients WHERE client_id=?').get(alice.client.client_id);
    assert.equal(JSON.parse(stored.metadata).client_secret_expires_at, 0);
    database.prepare('DELETE FROM auth_clients WHERE client_id=?').run(alice.client.client_id);
  } finally { database.close(); }
  const deleted = await exchange(f, p, code);
  assert.equal(deleted.status, 400);
  assert.equal(deleted.data.error, 'invalid_client');

  const bob = await grant(f, 'bob');
  assert.equal(Object.hasOwn(bob.client, 'client_secret'), false);
  assert.equal(Object.hasOwn(bob.client, 'client_secret_expires_at'), false);
  assert.equal((await f.call('/who', { headers: bearer(bob.tokens.access_token) })).data.userId, 'user//bob');
});

test('restart restores clients, dashboard sessions and OAuth grants from encrypted storage', async t => {
  const f = await fixture(t), alice = await grant(f);
  const oldCsrf = (await f.call('/session', { jar: alice.jar })).data.csrf;
  f.restart();
  assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).data.userId, 'user//alice');
  const session = await f.call('/session', { jar: alice.jar });
  assert.equal(session.data.userId, 'user//alice');
  assert.equal(session.data.csrf, oldCsrf);
  const refreshed = await f.call('/token', { method: 'POST', form: { grant_type: 'refresh_token', client_id: alice.client.client_id, refresh_token: alice.tokens.refresh_token, resource: f.resource } });
  assert.equal(refreshed.status, 200, refreshed.text);
});

test('bearer checks reject malformed, duplicated, foreign-audience and wrong-scope tokens', async t => {
  const f = await fixture(t), alice = await grant(f);
  assert.equal((await f.call('/who', { headers: bearer('invented-token') })).status, 401);
  assert.equal(await f.auth.authenticateBearer({ headers: { authorization: 'Bearer ' + alice.tokens.access_token }, rawHeaders: ['Authorization', 'Bearer one', 'authorization', 'Bearer two'] }), null);
  const database = new DatabaseSync(f.options.dbPath);
  try {
    const hash = createHash('sha256').update(alice.tokens.access_token).digest('hex');
    database.prepare('UPDATE auth_tokens SET resource=? WHERE token_hash=?').run(f.base + '/different', hash);
    assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 401);
    database.prepare('UPDATE auth_tokens SET resource=?,scope=? WHERE token_hash=?').run(f.resource, 'ungranted-scope', hash);
    assert.equal((await f.call('/who', { headers: bearer(alice.tokens.access_token) })).status, 401);
  } finally { database.close(); }
});

test('expired consent and login forms cannot be used later', async t => {
  const f = await fixture(t, { requestTtlSeconds: 1 }), jar = new Map(), client = await register(f);
  const form = await f.call('/login', { jar });
  f.advance(2);
  const expired = await f.call('/login', { method: 'POST', jar, form: {
    csrf: hidden(form.text, 'csrf'), username: 'alice', password: PASSWORD, returnTo: '/unverified-return'
  } });
  assert.equal(expired.status, 403);
  assert.match(expired.text, /go back to ChatGPT and select Connect again/);
  assert.match(expired.text, /href="\/login">open a new sign-in form/);
  assert.doesNotMatch(expired.text, /unverified-return/);
  assert.equal(expired.location, null);
  assert.equal(f.calls.length, 0);
  await login(f, jar);
  const p = await pending(f, jar, client);
  f.advance(2);
  assert.equal((await f.call('/consent', { method: 'POST', jar, form: { csrf: p.csrf, request: p.request, decision: 'allow' } })).status, 403);
});

const SETUP_KEY = 'JBSWY3DPEHPK3PXP';
async function enrollmentFixture(t, overrides = {}) {
  const enrolled = new Set(['alice']), operations = [];
  const f = await fixture(t, {
    loginMesh: async ({ username, password, token }) => {
      if (password !== PASSWORD) throw Object.assign(new Error('Invalid password'), { code: 'AUTH_FAILED' });
      if (enrolled.has(username) && username !== 'alice' && token !== '123456') throw Object.assign(new Error('Verification required'), { code: token ? 'MFA_INVALID' : 'MFA_REQUIRED' });
      return {
        cookie: 'synthetic-mesh-cookie-' + username,
        identity: { _id: 'user//' + username, name: username },
        ...(!enrolled.has(username) ? { enrollmentRequired: true } : {})
      };
    },
    enrollmentMesh: async ({ operation, userId, cookie, secret, token }) => {
      operations.push({ operation, userId });
      assert.equal(cookie, 'synthetic-mesh-cookie-' + userId.split('/').at(-1));
      if (operation === 'begin') return { secret: SETUP_KEY };
      assert.equal(secret, SETUP_KEY);
      if (token === '123456') enrolled.add(userId.split('/').at(-1));
      return { success: token === '123456' };
    },
    ...overrides
  });
  f.enrolled = enrolled; f.operations = operations;
  f.beginSetup = async (jar, username = 'new-user', returnTo = '/') => {
    const form = await f.call('/login?returnTo=' + encodeURIComponent(returnTo), { jar });
    const result = await f.call('/login', { method: 'POST', jar, form: { csrf: hidden(form.text, 'csrf'), username, password: PASSWORD } });
    assert.equal(result.status, 303, result.text); assert.equal(result.location, '/mfa/setup');
    return result;
  };
  return f;
}
async function setupForm(f, jar) {
  const response = await f.call('/mfa/setup', { jar });
  assert.equal(response.status, 200, response.text);
  return { response, csrf: hidden(response.text, 'csrf') };
}

test('pending MFA uses a separate encrypted limited session with no dashboard or OAuth authority', async t => {
  const f = await enrollmentFixture(t), jar = new Map();
  await f.beginSetup(jar);
  assert.equal(jar.has('abit_remote_session'), false);
  assert.equal(jar.has('abit_remote_enrollment'), true);
  assert.equal((await f.call('/session', { jar })).status, 401);
  assert.equal((await f.call('/who', { headers: bearer(jar.get('abit_remote_enrollment')) })).status, 401);
  assert.equal((await f.call('/api/change', { method: 'POST', jar, json: {} })).status, 403);
  const { response } = await setupForm(f, jar);
  assert.match(response.text, /JBSW Y3DP EHPK 3PXP/);
  assert.match(response.headers.get('cache-control'), /no-store/);
  assert.match(response.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.doesNotMatch(response.text, /synthetic-mesh-cookie/);
  const other = await f.call('/mfa/setup', { jar: new Map() });
  assert.equal(other.status, 303); assert.doesNotMatch(other.text, /JBSW/);
  const client = await register(f);
  const authorization = await f.call('/authorize?' + new URLSearchParams({
    client_id: client.client_id, redirect_uri: client.redirect_uris[0], response_type: 'code',
    code_challenge: digest(randomBytes(32)), code_challenge_method: 'S256', resource: f.resource
  }), { jar });
  assert.equal(authorization.status, 303); assert.ok(authorization.location.startsWith('/login?'));
  for (const file of readdirSync(f.folder).filter(name => name !== 'auth.key')) {
    const bytes = readFileSync(join(f.folder, file)).toString('utf8');
    for (const value of [PASSWORD, SETUP_KEY, 'synthetic-mesh-cookie-new-user', jar.get('abit_remote_enrollment')]) assert.ok(!bytes.includes(value), 'Enrollment credential persisted without encryption/hash');
  }
});

test('MFA setup validates same-origin CSRF and requires a fresh password plus OTP login after success', async t => {
  const f = await enrollmentFixture(t), jar = new Map();
  await f.beginSetup(jar, 'new-user', '/devices');
  const { csrf } = await setupForm(f, jar);
  const fields = { csrf, token: '123456' };
  assert.equal((await f.call('/mfa/setup', { method: 'POST', jar, form: fields, headers: { Origin: 'https://evil.invalid' } })).status, 403);
  assert.equal((await f.call('/mfa/setup', { method: 'POST', jar, form: { ...fields, csrf: 'wrong' } })).status, 403);
  assert.equal((await f.call('/mfa/setup', { method: 'POST', jar, form: { csrf, token: 'x' } })).status, 400);
  assert.equal(f.operations.filter(x => x.operation === 'verify').length, 0);
  const done = await f.call('/mfa/setup', { method: 'POST', jar, form: fields });
  assert.equal(done.status, 303); assert.equal(done.location, '/login?returnTo=%2Fdevices&setup=complete');
  assert.equal(jar.has('abit_remote_enrollment'), false); assert.equal(jar.has('abit_remote_session'), false);
  assert.equal((await f.call('/session', { jar })).status, 401);
  const fresh = await f.call(done.location, { jar });
  assert.match(fresh.text, /password and current verification code/);
  const passwordOnly = await f.call('/login', { method: 'POST', jar, form: { csrf: hidden(fresh.text, 'csrf'), username: 'new-user', password: PASSWORD } });
  assert.equal(passwordOnly.status, 401);
  assert.equal((await f.call('/session', { jar })).status, 401);
  const signedIn = await f.call('/login', { method: 'POST', jar, form: { csrf: hidden(passwordOnly.text, 'csrf'), username: 'new-user', password: PASSWORD, token: '123456' } });
  assert.equal(signedIn.status, 303); assert.equal(signedIn.location, '/devices');
  assert.equal((await f.call('/session', { jar })).data.userId, 'user//new-user');
});

test('MFA setup limits incorrect codes and never retries an uncertain mutation', async t => {
  const f = await enrollmentFixture(t), jar = new Map();
  await f.beginSetup(jar);
  const { csrf } = await setupForm(f, jar);
  for (let i = 1; i <= 5; i++) {
    const result = await f.call('/mfa/setup', { method: 'POST', jar, form: { csrf, token: '000000' } });
    assert.equal(result.status, i === 5 ? 429 : 401);
  }
  assert.equal(jar.has('abit_remote_enrollment'), false);
  assert.equal(f.operations.filter(x => x.operation === 'verify').length, 5);
  assert.equal((await f.call('/session', { jar })).status, 401);

  let dispatches = 0;
  const g = await enrollmentFixture(t, { enrollmentMesh: async ({ operation }) => {
    if (operation === 'begin') return { secret: SETUP_KEY };
    dispatches++; throw Object.assign(new Error('Connection interrupted'), { code: 'OUTCOME_UNKNOWN' });
  } });
  const other = new Map(); await g.beginSetup(other);
  const challenge = await setupForm(g, other);
  const outcome = await g.call('/mfa/setup', { method: 'POST', jar: other, form: { csrf: challenge.csrf, token: '123456' } });
  assert.equal(outcome.status, 502);
  assert.equal(other.has('abit_remote_enrollment'), false); assert.equal(dispatches, 1);
  assert.equal((await g.call('/session', { jar: other })).status, 401);
});

test('MFA setup expiry, cancellation and restart invalidate pending cookies without granting access', async t => {
  const f = await enrollmentFixture(t, { requestTtlSeconds: 2 }), jar = new Map();
  await f.beginSetup(jar); const first = await setupForm(f, jar);
  f.advance(3);
  assert.equal((await f.call('/mfa/setup', { method: 'POST', jar, form: { csrf: first.csrf, token: '123456' } })).status, 403);
  await f.beginSetup(jar); const second = await setupForm(f, jar);
  assert.equal((await f.call('/mfa/cancel', { method: 'POST', jar, form: { csrf: second.csrf } })).status, 303);
  assert.equal(jar.has('abit_remote_enrollment'), false);
  await f.beginSetup(jar); await setupForm(f, jar);
  f.restart();
  assert.equal((await f.call('/mfa/setup', { jar })).location, '/login');
  assert.equal((await f.call('/session', { jar })).status, 401);
  assert.equal(f.operations.filter(x => x.operation === 'verify').length, 0);
});

test('changing accounts to a pending MFA user clears the old dashboard identity and preserves OAuth handoff', async t => {
  const f = await enrollmentFixture(t), jar = new Map(), client = await register(f);
  await login(f, jar, 'alice');
  const p = await pending(f, jar, client);
  await f.beginSetup(jar, 'new-user', p.path);
  assert.equal((await f.call('/session', { jar })).status, 401);
  const refused = await f.call('/consent', { method: 'POST', jar, form: { request: p.request, csrf: p.csrf, decision: 'allow' } });
  assert.equal(refused.status, 403);
  const { csrf } = await setupForm(f, jar);
  const done = await f.call('/mfa/setup', { method: 'POST', jar, form: { csrf, token: '123456' } });
  const fresh = await f.call(done.location, { jar });
  const signedIn = await f.call('/login', { method: 'POST', jar, form: { csrf: hidden(fresh.text, 'csrf'), username: 'new-user', password: PASSWORD, token: '123456' } });
  assert.equal(signedIn.location, p.path);
  const consent = await f.call(p.path, { jar });
  assert.equal(consent.status, 200); assert.match(consent.text, /new-user/);
  const next = { ...p, csrf: hidden(consent.text, 'csrf') };
  const { code } = await approve(f, jar, next);
  const token = await exchange(f, next, code);
  assert.equal(token.status, 200, token.text);
  assert.equal((await f.call('/who', { headers: bearer(token.data.access_token) })).data.userId, 'user//new-user');
});

test('concurrent MFA verification is serialized per account and cannot replace an in-flight enrollment', async t => {
  let started, release, dispatches = 0;
  const entered = new Promise(resolve => { started = resolve; });
  const f = await enrollmentFixture(t, { enrollmentMesh: async ({ operation }) => {
    if (operation === 'begin') return { secret: SETUP_KEY };
    dispatches++; started(); return await new Promise(resolve => { release = resolve; });
  } });
  const jar = new Map(); await f.beginSetup(jar);
  const { csrf } = await setupForm(f, jar);
  const first = f.call('/mfa/setup', { method: 'POST', jar, form: { csrf, token: '123456' } });
  await entered;
  assert.equal((await f.call('/mfa/setup', { method: 'POST', jar, form: { csrf, token: '123456' } })).status, 409);
  assert.equal((await f.call('/mfa/cancel', { method: 'POST', jar, form: { csrf } })).status, 409);
  const loginForm = await f.call('/login', { jar });
  const switchAccount = await f.call('/login', { method: 'POST', jar, form: { csrf: hidden(loginForm.text, 'csrf'), username: 'another-new-user', password: PASSWORD } });
  assert.equal(switchAccount.status, 409);
  release({ success: true }); assert.equal((await first).status, 303);
  assert.equal(dispatches, 1); assert.equal((await f.call('/session', { jar })).status, 401);
});

const ownerPassword = 'Synthetic-Owner-Password-93!';
async function setupRequest(f, jar) {
  const page = await f.call('/setup', { jar });
  assert.equal(page.status, 200, page.text);
  const requestId = page.text.match(/data-setup-request-id="true">([^<]+)</)?.[1];
  assert.ok(requestId); return requestId;
}
async function setupFixture(t, overrides = {}) {
  const approved = [], provisioned = [];
  const f = await fixture(t, {
    invitationBackend: {
      async authorize(input) {
        approved.push({ ...input });
        if (input.userId !== 'user//admin') throw Object.assign(new Error('Administrator required'), { code: 'SETUP_ADMIN_REQUIRED' });
        return { userId: 'user//' + input.username, rights: 131087 };
      },
      async provision(input) { provisioned.push({ ...input }); return { userId: 'user//' + input.username }; }
    }, ...overrides
  });
  f.setupAuthorized = approved; f.setupProvisioned = provisioned; return f;
}
async function approveSetup(f, admin, requestId, extra = {}) {
  const session = await f.call('/session', { jar: admin });
  return f.call('/api/setup/approve', { method: 'POST', jar: admin,
    headers: { 'X-CSRF-Token': session.data.csrf },
    json: { requestId, username: 'imran', groupId: 'mesh//pilot', displayName: 'Muhammad Imran', email: 'imran@example.invalid', ...extra }
  });
}

test('setup approval requires full administrator identity, same-origin CSRF and fixed server privileges', async t => {
  const f = await setupFixture(t), owner = new Map(), admin = new Map(), ordinary = new Map();
  const requestId = await setupRequest(f, owner);
  assert.equal((await f.call('/api/setup/approve', { method: 'POST', json: { requestId, username: 'imran', groupId: 'mesh//pilot' } })).status, 403);
  await login(f, ordinary, 'alice');
  assert.equal((await approveSetup(f, ordinary, requestId)).status, 403);
  await login(f, admin, 'admin');
  const session = await f.call('/session', { jar: admin });
  const body = { requestId, username: 'imran', groupId: 'mesh//pilot' };
  assert.equal((await f.call('/api/setup/approve', { method: 'POST', jar: admin, json: body })).status, 403);
  assert.equal((await f.call('/api/setup/approve', { method: 'POST', jar: admin, json: body, headers: { Origin: 'https://evil.invalid', 'X-CSRF-Token': session.data.csrf } })).status, 403);
  assert.equal((await approveSetup(f, admin, requestId, { rights: 4294967295 })).status, 400);
  const allowed = await approveSetup(f, admin, requestId);
  assert.equal(allowed.status, 200, allowed.text); assert.equal(allowed.data.state, 'approved');
  assert.equal(f.setupAuthorized.at(-1).rights, 131087);
  assert.equal(f.setupAuthorized.at(-1).userId, 'user//admin');
  assert.equal(f.setupAuthorized.at(-1).meshCookie, 'synthetic-mesh-cookie-admin');
  assert.doesNotMatch(allowed.text, /cookie|session|password|token/i);
  const other = await f.call('/setup', { jar: new Map() });
  assert.doesNotMatch(other.text, /Choose your account password/);
  const bound = await f.call('/setup', { jar: owner });
  assert.match(bound.text, /Choose your account password/); assert.match(bound.text, /imran/);
  assert.doesNotMatch(bound.text, /synthetic-mesh-cookie|adminSessionId/);
});

test('user-chosen setup password reaches only the private pinned provisioner and grants no session', async t => {
  const f = await setupFixture(t), owner = new Map(), admin = new Map();
  const requestId = await setupRequest(f, owner);
  await login(f, admin, 'admin');
  assert.equal((await approveSetup(f, admin, requestId)).status, 200);
  const page = await f.call('/setup', { jar: owner });
  const completed = await f.call('/setup', { method: 'POST', jar: owner, form: { csrf: hidden(page.text, 'csrf'), password: ownerPassword, passwordConfirm: ownerPassword,
    username: 'attacker', groupId: 'mesh//another', rights: '4294967295' } });
  assert.equal(completed.status, 303, completed.text);
  assert.equal(completed.location, '/login?setup=account-created');
  assert.equal(f.setupProvisioned.length, 1);
  const sent = f.setupProvisioned[0];
  assert.equal(sent.username, 'imran'); assert.equal(sent.password, ownerPassword);
  assert.equal(sent.groupId, 'mesh//pilot'); assert.equal(sent.rights, 131087);
  assert.equal(sent.adminUserId, 'user//admin'); assert.equal(sent.userId, 'user//admin');
  assert.equal(sent.meshCookie, 'synthetic-mesh-cookie-admin');
  assert.equal(sent.email, 'imran@example.invalid'); assert.equal(sent.emailVerified, undefined); assert.equal(sent.siteadmin, undefined);
  assert.equal((await f.call('/session', { jar: owner })).status, 401);
  assert.equal(owner.has('abit_remote_session'), false); assert.equal(owner.has('abit_remote_enrollment'), false);
  const next = await f.call(completed.location, { jar: owner });
  assert.match(next.text, /chosen password to set up your authenticator/);
  for (const file of readdirSync(f.folder).filter(name => name !== 'auth.key')) {
    const stored = readFileSync(join(f.folder, file)).toString('utf8');
    assert.ok(!stored.includes(ownerPassword)); assert.ok(!stored.includes('synthetic-mesh-cookie-admin'));
  }
});

test('revoked setup approver session fails closed before account creation and cannot be replayed', async t => {
  const f = await setupFixture(t), owner = new Map(), admin = new Map();
  const requestId = await setupRequest(f, owner);
  await login(f, admin, 'admin'); await approveSetup(f, admin, requestId);
  const form = await f.call('/setup', { jar: owner }), csrf = hidden(form.text, 'csrf');
  const session = await f.call('/session', { jar: admin });
  assert.equal((await f.call('/logout', { method: 'POST', jar: admin, form: { csrf: session.data.csrf } })).status, 303);
  const result = await f.call('/setup', { method: 'POST', jar: owner, form: { csrf, password: ownerPassword, passwordConfirm: ownerPassword } });
  assert.equal(result.status, 502); assert.equal(f.setupProvisioned.length, 0);
  assert.equal((await f.call('/setup', { method: 'POST', jar: owner, form: { csrf, password: ownerPassword, passwordConfirm: ownerPassword } })).status, 403);
  assert.equal((await f.call('/session', { jar: owner })).status, 401);
});

test('device pairing uses the real auth session and rejects approval after account switching', async t => {
  const assets=mkdtempSync(join(tmpdir(),'abit-auth-pairing-')), agent=Buffer.alloc(1024,4);
  const nativePath=join(assets,'agent.exe');writeFileSync(nativePath,agent);
  t.after(()=>rmSync(assets,{recursive:true,force:true}));
  let groupCount=0;
  const f=await fixture(t,{
    publicUrl:'https://mcp.example.test',
    devicePairing:{
      artifacts:{
        nativeAgent:{path:nativePath,size:agent.length,sha384:createHash('sha384').update(agent).digest('hex')},
        bootstrap:{url:'https://mcp.example.test/install/windows-bootstrap.ps1',sha256:'a'.repeat(64)},
        nodeRuntime:{version:'24.24.0',url:'https://nodejs.org/dist/v24.24.0/node-v24.24.0-win-x64.zip',sha256:'97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc'}
      },
      backend:{
        async provision(input){
          groupCount++;
          const groupId='mesh//'+Buffer.alloc(48,groupCount).toString('base64');
          input.onGroupCreated(groupId);
          const settings=Buffer.from('synthetic native package '+groupCount);
          return {groupId,ownerUserId:input.userId,settingsBase64:settings.toString('base64'),settingsSha384:createHash('sha384').update(settings).digest('hex')};
        },
        async checkOnline(){return {online:false};}
      }
    }
  });
  const jar=new Map();
  await login(f,jar,'alice','/pair/approve');
  async function challenge(){
    const response=await f.call('/pair/device/start',{method:'POST',headers:{Origin:''},json:{hostname:'TEST-SERVER',platform:'win32',architecture:'x64'}});
    assert.equal(response.status,201,response.text);return response.data;
  }
  const first=await challenge(), form=await f.call('/pair/approve?code='+first.userCode,{jar});
  assert.equal(form.status,200,form.text);
  assert.match(form.text,/alice@example.invalid/);
  assert.equal(form.headers.get('referrer-policy'),'same-origin');
  const decision=await f.call('/pair/approve',{method:'POST',jar,form:{
    csrf:hidden(form.text,'csrf'),sessionId:hidden(form.text,'sessionId'),userCode:first.userCode,decision:'approve'
  }});
  assert.equal(decision.status,200,decision.text);
  const packageReply=await f.call('/pair/device/package',{method:'POST',headers:{Origin:'',Authorization:'Bearer '+first.deviceToken},json:{pairingId:first.pairingId}});
  assert.equal(packageReply.status,200,packageReply.text);
  assert.equal(packageReply.data.ownerUserId,'user//alice');
  assert.doesNotMatch(packageReply.text,/synthetic-mesh-cookie|csrf|auth.key/);
  f.restart();
  const replay=await f.call('/pair/device/package',{method:'POST',headers:{Origin:'',Authorization:'Bearer '+first.deviceToken},json:{pairingId:first.pairingId}});
  assert.equal(replay.status,409,replay.text);
  const second=await challenge(), staleForm=await f.call('/pair/approve?code='+second.userCode,{jar});
  await login(f,jar,'bob','/pair/approve');
  const stale=await f.call('/pair/approve',{method:'POST',jar,form:{
    csrf:hidden(staleForm.text,'csrf'),sessionId:hidden(staleForm.text,'sessionId'),userCode:second.userCode,decision:'approve'
  }});
  assert.equal(stale.status,403,stale.text);
  assert.equal(groupCount,1);
  const fresh=await f.call('/pair/approve?code='+second.userCode,{jar});
  const secondDecision=await f.call('/pair/approve',{method:'POST',jar,form:{
    csrf:hidden(fresh.text,'csrf'),sessionId:hidden(fresh.text,'sessionId'),userCode:second.userCode,decision:'approve'
  }});
  assert.equal(secondDecision.status,200,secondDecision.text);
  await login(f,jar,'alice','/pair/approve');
  const expiredOwner=await f.call('/pair/device/package',{method:'POST',headers:{Origin:'',Authorization:'Bearer '+second.deviceToken},json:{pairingId:second.pairingId}});
  assert.equal(expiredOwner.status,409,expiredOwner.text);
  assert.equal(expiredOwner.data.error.code,'PAIRING_APPROVAL_SESSION_EXPIRED');
});

test('ERPNext credentials authorize only one pairing, without dashboard or command privileges', async t => {
  const assets=mkdtempSync(join(tmpdir(),'abit-auth-pairing-')), agent=Buffer.alloc(1024,4);
  const nativePath=join(assets,'agent.exe');writeFileSync(nativePath,agent);
  t.after(()=>rmSync(assets,{recursive:true,force:true}));
  let groupCount=0;
  const f=await fixture(t,{
    publicUrl:'https://mcp.example.test',
    ad:{realm:'ABITCONS.COM',upnSuffix:'abitcons.com',dcHostname:'devserver16.abitcons.com',searchBase:'DC=abitcons,DC=com',domainSid:'S-1-5-21-111-222-333',netbiosDomain:'ABITCONSULTING',requiredGroupSids:['S-1-5-21-111-222-333-513']},
    staffSignInEnabled:true,
    loginMesh:async({username,password})=>{
      assert.equal(username,'erp-pair:operator@example.test');
      assert.equal(password,PASSWORD);
      return {cookie:'synthetic-private-session',identity:{_id:'user/console/~erp:'+'a'.repeat(64),email:'operator@example.test'}};
    },
    devicePairing:{
      artifacts:{
        nativeAgent:{path:nativePath,size:agent.length,sha384:createHash('sha384').update(agent).digest('hex')},
        bootstrap:{url:'https://mcp.example.test/install/windows-bootstrap.ps1',sha256:'a'.repeat(64)},
        nodeRuntime:{version:'24.24.0',url:'https://nodejs.org/dist/v24.24.0/node-v24.24.0-win-x64.zip',sha256:'97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc'}
      },
      backend:{
        async provision(input){
          groupCount++;
          const groupId='mesh/console/'+Buffer.alloc(48,groupCount).toString('base64');
          input.onGroupCreated(groupId);
          const settings=Buffer.from('synthetic native package '+groupCount);
          return {groupId,ownerUserId:input.userId,settingsBase64:settings.toString('base64'),settingsSha384:createHash('sha384').update(settings).digest('hex')};
        },
        async checkOnline(){return {online:false};}
      }
    }
  });
  const jar=new Map();

  async function challenge(){
    const response=await f.call('/pair/device/start',{method:'POST',headers:{Origin:''},json:{hostname:'TEST-SERVER',platform:'win32',architecture:'x64'}});
    assert.equal(response.status,201,response.text);return response.data;
  }
  const first=await challenge(),target='/pair/approve?code='+first.userCode;
  await login(f,jar,'operator@example.test',target);
  assert.equal((await f.call('/session',{jar})).status,401);
  assert.equal((await f.call('/api/device-pairings',{jar})).status,401);
  const view=await f.call(target,{jar});
  assert.equal(view.status,200,view.text);
  assert.match(view.text,/operator@example.test/);
  const form={csrf:hidden(view.text,'csrf'),sessionId:hidden(view.text,'sessionId'),userCode:first.userCode,decision:'approve'};
  assert.equal((await f.call('/pair/approve',{method:'POST',jar,form:{...form,csrf:'bad'}})).status,403);
  const approval=await f.call('/pair/approve',{method:'POST',jar,form});
  assert.equal(approval.status,200,approval.text);
  const reply=await f.call('/pair/device/package',{method:'POST',headers:{Origin:'',Authorization:'Bearer '+first.deviceToken},json:{pairingId:first.pairingId}});
  assert.equal(reply.status,200,reply.text);
  assert.equal(reply.data.ownerUserId,'user/console/~erp:'+'a'.repeat(64));
  assert.doesNotMatch(reply.text,/synthetic-private-session/);
  assert.equal((await f.call('/pair/approve',{method:'POST',jar,form})).status,401);
  const next=await challenge();
  await login(f,jar,'operator@example.test','/pair/approve');
  f.advance(181);
  assert.equal((await f.call('/pair/approve?code='+next.userCode,{jar})).status,303);
});

test('AD login is blank and remembered dashboard session survives gateway expiry and restart, but logout/revocation ends it', async t => {
  const domainSid='S-1-5-21-111-222-333', userId='user/console/~ad:'+domainSid+'-1001';
  const f=await fixture(t,{
    sessionTtlSeconds:5,
    ad:{realm:'ABITCONS.COM',upnSuffix:'abitcons.com',dcHostname:'devserver16.abitcons.com',searchBase:'DC=abitcons,DC=com',domainSid,netbiosDomain:'ABITCONSULTING',requiredGroupSids:[domainSid+'-513']},
    adStatusCheck:async()=>({allowed:true}),
    loginMesh:async({username,password})=>{assert.equal(username,'fixture@abitcons.com');assert.equal(password,PASSWORD);return {cookie:'synthetic-ad-cookie',identity:{_id:userId,name:'Fixture',email:username}};}
  });
  async function signIn(remember){
    const jar=new Map(),form=await f.call('/login',{jar});
    const input=form.text.match(/<input id="username"[^>]*>/)?.[0];
    assert.ok(input);assert.doesNotMatch(input,/placeholder=|value=/);
    assert.match(form.text,/type="checkbox" name="remember_me" value="1"/);
    assert.doesNotMatch(form.text,/name="remember_me"[^>]*checked/);
    const r=await f.call('/login',{method:'POST',jar,form:{csrf:hidden(form.text,'csrf'),username:'fixture@abitcons.com',password:PASSWORD,remember_me:remember?'1':undefined}});
    assert.equal(r.status,303,r.text);
    const c=r.headers.getSetCookie().find(s=>s.startsWith('abit_remote_session='));
    assert.ok(c); assert.match(c,/HttpOnly; SameSite=Lax/);
    if(remember)assert.match(c,/Max-Age=34560000/);else assert.doesNotMatch(c,/Max-Age/);
    return jar;
  }
  const ordinary=await signIn(false),remembered=await signIn(true);
  f.advance(6);
  assert.equal((await f.call('/session',{jar:ordinary})).status,401);
  f.restart();
  const session=await f.call('/session',{jar:remembered});assert.equal(session.status,200);
  assert.match(session.headers.getSetCookie().join(';'),/Max-Age=34560000/);
  const old=new Map(remembered);
  assert.equal((await f.call('/logout',{method:'POST',jar:remembered,form:{csrf:session.data.csrf}})).status,303);
  assert.equal((await f.call('/session',{jar:old})).status,401);
  const revoked=await signIn(true);
  f.auth.revokeWorkIdentity(userId,'admin-revoked');
  assert.equal((await f.call('/session',{jar:revoked})).status,401);
});

test('remembered AD provider renewal checks the exact immutable identity, coalesces calls and stops revoked access', async t=>{
  const domainSid='S-1-5-21-111-222-333',userId='user/console/~ad:'+domainSid+'-1001';
  let calls=0,allowed=true,mismatch=false;
  const f=await fixture(t,{
    ad:{realm:'ABITCONS.COM',upnSuffix:'abitcons.com',dcHostname:'devserver16.abitcons.com',searchBase:'DC=abitcons,DC=com',domainSid,netbiosDomain:'ABITCONSULTING',requiredGroupSids:[domainSid+'-513']},
    adStatusCheck:async()=>({allowed}),
    loginMesh:async({username})=>({cookie:'synthetic-original-mesh-cookie',identity:{_id:userId,email:username}}),
    renewMesh:async input=>{calls++;assert.equal(input.userId,userId);assert.equal(input.password,undefined);
      return {cookie:'synthetic-renewed-mesh-cookie-'+calls,identity:{_id:mismatch?'user/console/~ad:'+domainSid+'-1002':userId}};}
  });
  const jar=new Map(),form=await f.call('/login',{jar});
  const signed=await f.call('/login',{method:'POST',jar,form:{csrf:hidden(form.text,'csrf'),username:'fixture@abitcons.com',password:PASSWORD,remember_me:'1'}});
  assert.equal(signed.status,303,signed.text);
  const context=()=>f.auth.authenticateDashboard({headers:{cookie:cookieHeader(jar)}});
  f.advance(301);
  const c=context();
  await Promise.all([f.auth.requireWorkIdentity(c),f.auth.requireWorkIdentity(c)]);
  assert.equal(calls,1);
  assert.equal(context().meshCookie,'synthetic-renewed-mesh-cookie-1');
  f.restart(); await f.auth.requireWorkIdentity(context()); assert.equal(calls,2);
  f.advance(301);mismatch=true;
  await assert.rejects(f.auth.requireWorkIdentity(context()),e=>e.code==='AD_DIRECTORY_DENIED');
  assert.equal(context(),null);
  assert.equal(calls,3);
});

test('remembered ERP custody encrypts provider token and CSRF at rest; deleting session removes the durable record',async t=>{
 const f=await fixture(t),storage=f.auth.staffRememberStore();
 const key='fixture-hash',providerSid='private-erp-session-fixture-987654321',csrf='fixture-private-csrf-123456789';
 storage.save(key,{ctx:{scope:'attended-only'},tokens:{sid:providerSid},csrf});
 const database=new DatabaseSync(f.options.dbPath,{readOnly:true});
 const row=database.prepare('SELECT session_hash,data_enc FROM auth_staff_remembered').get();database.close();
 assert.equal(row.session_hash,key);
 assert.ok(!row.data_enc.includes(providerSid)&&!row.data_enc.includes(csrf));
 f.restart();const restored=f.auth.staffRememberStore();
 assert.equal(restored.load()[0].tokens.sid,providerSid);
 restored.remove(key);assert.deepEqual(restored.load(),[]);
});
