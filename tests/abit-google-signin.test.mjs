import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { Issuer } from 'openid-client';
import { createServer } from 'node:http';
import { randomBytes, createHash } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRemoteAuth } from '../src/abit-remote-auth.mjs';
import { createMeshGoogleBackend, GOOGLE_CALLBACK } from '../src/abit-google-signin.mjs';

const CLIENT = '123456789-syntheticclient.apps.googleusercontent.com';
const opaque = () => randomBytes(32).toString('base64url');
const sha256 = value => createHash('sha256').update(value).digest('base64url');
const hidden = html => html.match(/name="csrf" value="([^"]+)"/)?.[1];
const subject = '101234567890123456789';
const user = (sub = subject, extra = {}) => ({ _id: 'user/console/~oidc:' + sub, name: 'Google test user', email: sub + '@gmail.com', emailVerified: true, siteadmin: 0, ...extra });
function googleUrl(origin, changes = {}) {
  const p = new URLSearchParams({
    client_id: CLIENT, redirect_uri: origin + GOOGLE_CALLBACK, response_type: 'code',
    scope: 'openid profile email', code_challenge: opaque(), code_challenge_method: 'S256',
    state: opaque(), nonce: opaque(), prompt: 'select_account', ...changes
  });
  return 'https://accounts.google.com/o/oauth2/v2/auth?' + p;
}
const cookies = jar => [...jar].map(([k, v]) => k + '=' + v).join('; ');

async function fixture(t, overrides = {}) {
  const directory = mkdtempSync(join(tmpdir(), 'abit-google-auth-'));
  const server = createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const f = { directory, base: 'http://127.0.0.1:' + server.address().port, calls: [], ended: [], selected: subject };
  let clock = Date.now(), auth;
  f.advance = seconds => { clock += seconds * 1000; };
  f.backend = {
    async begin() {
      const url = googleUrl(f.base), state = new URL(url).searchParams.get('state');
      f.calls.push({ action: 'begin', state });
      return { url, state, cookie: 'synthetic-private-mesh-flow-' + state };
    },
    async complete(input) {
      f.calls.push({ action: 'complete', ...input });
      if (f.pause) await f.pause;
      if (f.resultError) throw new Error('secret-provider-response-never-render-this');
      return { cookie: 'synthetic-private-mesh-user-' + f.selected, identity: user(f.selected), ...f.resultOverride };
    }
  };
  const options = {
    publicUrl: f.base, meshBaseUrl: 'http://127.0.0.1:39999/console/',
    dbPath: join(directory, 'auth.sqlite'), keyFile: join(directory, 'auth.key'),
    googleClientId: CLIENT, googleMesh: f.backend, now: () => clock,
    loginMesh: async () => ({ cookie: 'synthetic-local-mesh-cookie', identity: { _id: 'user/console/local', name: 'Local admin' } }),
    onSessionEnded: sid => f.ended.push(sid), ...overrides
  };
  f.options = options;
  function mount() {
    const app = express();
    auth = createRemoteAuth(options);
    auth.install(app);
    app.get('/session', (req, res) => {
      const ctx = auth.authenticateDashboard(req);
      if (!ctx) return res.sendStatus(401);
      res.json({ userId: ctx.userId, sessionId: ctx.sessionId, csrf: auth.dashboardCsrf(req) });
    });
    app.get('/who', async (req, res) => {
      const ctx = await auth.authenticateBearer(req);
      if (!ctx) return res.sendStatus(401);
      res.json({ userId: ctx.userId });
    });
    app.use((error, req, res, next) => res.status(500).send('Safe fixture error'));
    server.removeAllListeners('request'); server.on('request', app);
  }
  mount();
  f.restart = () => { auth.close(); mount(); };
  f.call = async (path, { method = 'GET', jar, form, json, headers = {} } = {}) => {
    const h = { ...headers };
    if (jar?.size) h.Cookie = cookies(jar);
    if (method !== 'GET' && !Object.hasOwn(h, 'Origin')) h.Origin = f.base;
    let body;
    if (form) { h['Content-Type'] = 'application/x-www-form-urlencoded'; body = new URLSearchParams(form); }
    if (json) { h['Content-Type'] = 'application/json'; body = JSON.stringify(json); }
    const response = await fetch(f.base + path, { method, headers: h, body, redirect: 'manual' });
    if (jar) for (const line of response.headers.getSetCookie()) {
      const pair = line.split(';', 1)[0], i = pair.indexOf('='), name = pair.slice(0, i), value = pair.slice(i + 1);
      if (!value) jar.delete(name); else jar.set(name, value);
    }
    const text = await response.text();
    return { status: response.status, text, location: response.headers.get('location'), headers: response.headers, data: response.headers.get('content-type')?.includes('application/json') ? JSON.parse(text) : null };
  };
  f.start = async (jar, returnTo = '/') => {
    const login = await f.call('/login?returnTo=' + encodeURIComponent(returnTo), { jar });
    assert.equal(login.status, 200, login.text);
    const response = await f.call('/login/google', { method: 'POST', jar, form: { csrf: hidden(login.text) } });
    assert.equal(response.status, 303, response.text);
    return { response, state: new URL(response.location).searchParams.get('state'), jar };
  };
  f.finish = (flow, options = {}) => f.call(GOOGLE_CALLBACK + '?' + new URLSearchParams({ state: flow.state, code: 'synthetic-code', ...options.query }), { jar: options.jar || flow.jar });
  t.after(async () => { await new Promise(resolve => server.close(resolve)); auth.close(); rmSync(directory, { recursive: true, force: true }); });
  return f;
}

test('Google is opt-in; a missing registration exposes no sign-in route', async t => {
  const f = await fixture(t, { googleClientId: undefined });
  assert.doesNotMatch((await f.call('/login')).text, /Continue with Google/);
  assert.equal((await f.call('/login/google', { method: 'POST', form: { csrf: 'x' } })).status, 404);
  assert.equal((await f.call(GOOGLE_CALLBACK)).status, 404);
});

test('Google browser handoff uses a one-use encrypted flow and creates a real provider-subject session', async t => {
  const f = await fixture(t), jar = new Map(), flow = await f.start(jar);
  assert.match(flow.response.headers.getSetCookie().join(';'), /abit_remote_google=.*HttpOnly; SameSite=Lax/);
  assert.ok(!cookies(jar).includes('synthetic-private-mesh'));
  assert.match(flow.response.headers.get('content-security-policy'), /form-action 'self' https:\/\/accounts.google.com/);
  const encrypted = readdirSync(f.directory).filter(x => x !== 'auth.key').map(x => readFileSync(join(f.directory, x)).toString('utf8')).join('');
  assert.ok(!encrypted.includes('synthetic-private-mesh-flow-'));
  assert.ok(!encrypted.includes(flow.state));
  assert.equal((await f.call('/session', { jar })).status, 401);
  f.restart();
  const completed = await f.finish(flow);
  assert.equal(completed.status, 303, completed.text);
  assert.equal(completed.location, '/');
  assert.ok(!completed.headers.getSetCookie().join(';').includes('synthetic-private-mesh'));
  assert.equal((await f.call('/session', { jar })).data.userId, user()._id);
  assert.equal((await f.finish(flow)).status, 403);
  assert.equal(f.calls.filter(x => x.action === 'complete').length, 1);
});

test('cross-origin start, missing CSRF, used forms, missing binding and foreign state do not authenticate', async t => {
  const f = await fixture(t), jar = new Map();
  const form = await f.call('/login', { jar });
  for (const options of [
    { headers: { Origin: 'https://evil.invalid' }, form: { csrf: hidden(form.text) } },
    { form: { csrf: 'wrong' } }
  ]) assert.equal((await f.call('/login/google', { method: 'POST', jar, ...options })).status, 403);
  assert.equal(f.calls.length, 0);
  const start = await f.call('/login/google', { method: 'POST', jar, form: { csrf: hidden(form.text) } });
  assert.equal(start.status, 303);
  assert.equal((await f.call('/login/google', { method: 'POST', jar, form: { csrf: hidden(form.text) } })).status, 403);
  const flow = { state: new URL(start.location).searchParams.get('state'), jar };
  assert.equal((await f.finish(flow, { jar: new Map() })).status, 403);
  assert.equal((await f.finish(flow, { query: { state: opaque() } })).status, 403);
  assert.equal(f.calls.filter(x => x.action === 'complete').length, 0);
  assert.equal((await f.finish(flow)).status, 303);
});

test('expiry, duplicate callback fields and an unexpected issuer fail without a provider exchange', async t => {
  const f = await fixture(t), jar = new Map(), flow = await f.start(jar);
  const base = GOOGLE_CALLBACK + '?state=' + flow.state + '&code=first';
  assert.equal((await f.call(base + '&code=second', { jar })).status, 400);
  assert.equal((await f.call(base + '&iss=https%3A%2F%2Fevil.invalid', { jar })).status, 400);
  f.advance(601);
  assert.equal((await f.finish(flow)).status, 403);
  assert.equal(f.calls.filter(x => x.action === 'complete').length, 0);
  assert.equal((await f.call('/session', { jar })).status, 401);
});

test('denial and provider errors are safe, consume the flow and never grant a session', async t => {
  const f = await fixture(t), jar = new Map();
  let flow = await f.start(jar);
  const denied = await f.finish(flow, { query: { error: 'access_denied', error_description: '<script>provider-secret</script>' } });
  assert.equal(denied.status, 401); assert.doesNotMatch(denied.text, /provider-secret/);
  assert.equal((await f.finish(flow)).status, 403);
  flow = await f.start(jar); f.resultError = true;
  const failed = await f.finish(flow);
  assert.equal(failed.status, 401); assert.doesNotMatch(failed.text, /secret-provider-response/);
  assert.equal((await f.call('/session', { jar })).status, 401);
});

test('local identity, unverified identity and restricted enrollment cannot masquerade as Google sign-in', async t => {
  const f = await fixture(t), jar = new Map();
  for (const resultOverride of [
    { identity: { _id: 'user/console/imran', emailVerified: true } },
    { identity: user(subject, { emailVerified: false }) },
    { enrollmentRequired: true }
  ]) {
    f.resultOverride = resultOverride;
    assert.equal((await f.finish(await f.start(jar))).status, 401);
    assert.equal((await f.call('/session', { jar })).status, 401);
  }
});

test('choosing a new account replaces only its browser session and closes the previous session authority', async t => {
  const f = await fixture(t), jar = new Map();
  assert.equal((await f.finish(await f.start(jar))).status, 303);
  const first = (await f.call('/session', { jar })).data;
  f.selected = '109876543210987654321';
  assert.equal((await f.finish(await f.start(jar))).status, 303);
  const second = (await f.call('/session', { jar })).data;
  assert.equal(second.userId, user(f.selected)._id);
  assert.notEqual(first.sessionId, second.sessionId);
  assert.deepEqual(f.ended, [first.sessionId]);
  assert.equal((await f.call('/logout', { method: 'POST', jar, form: { csrf: second.csrf } })).status, 303);
  assert.deepEqual(f.ended, [first.sessionId, second.sessionId]);
  assert.equal((await f.call('/session', { jar })).status, 401);
});

test('a local login invalidates an in-flight Google callback even when both began unauthenticated', async t => {
  const f = await fixture(t), jar = new Map(), flow = await f.start(jar);
  let release;
  f.pause = new Promise(resolve => { release = resolve; });
  const pending = f.finish(flow, { jar: new Map(jar) });
  while (!f.calls.some(x => x.action === 'complete')) await new Promise(resolve => setTimeout(resolve, 5));
  const form = await f.call('/login', { jar });
  const local = await f.call('/login', { method: 'POST', jar, form: { csrf: hidden(form.text), username: 'local', password: 'synthetic' } });
  assert.equal(local.status, 303);
  release();
  assert.equal((await pending).status, 409);
  assert.equal((await f.call('/session', { jar })).data.userId, 'user/console/local');
});

test('Google login resumes exact MCP consent and grants only the selected provider subject', async t => {
  const f = await fixture(t), jar = new Map();
  const registered = await f.call('/register', { method: 'POST', json: { client_name: 'Google flow test', redirect_uris: ['http://127.0.0.1:48999/callback'], token_endpoint_auth_method: 'none' } });
  assert.equal(registered.status, 201);
  const client = registered.data, verifier = opaque();
  const authorization = await f.call('/authorize?' + new URLSearchParams({
    client_id: client.client_id, redirect_uri: client.redirect_uris[0], response_type: 'code',
    code_challenge: sha256(verifier), code_challenge_method: 'S256', state: 'connector-state', resource: f.base + '/mcp'
  }), { jar });
  const returnTo = new URL(authorization.location, f.base).searchParams.get('returnTo');
  const flow = await f.start(jar, returnTo), complete = await f.finish(flow);
  assert.equal(complete.location, returnTo);
  const consent = await f.call(returnTo, { jar });
  assert.match(consent.text, /Google flow test/);
  assert.match(consent.text, new RegExp(subject + '@gmail.com'));
  const request = new URL(returnTo, f.base).searchParams.get('request');
  const approved = await f.call('/consent', { method: 'POST', jar, form: { request, csrf: hidden(consent.text), decision: 'allow' } });
  assert.equal(approved.status, 303);
  const code = new URL(approved.location).searchParams.get('code');
  const exchanged = await f.call('/token', { method: 'POST', form: {
    grant_type: 'authorization_code', client_id: client.client_id, code, code_verifier: verifier,
    redirect_uri: client.redirect_uris[0], resource: f.base + '/mcp'
  } });
  assert.equal(exchanged.status, 200, exchanged.text);
  const token = exchanged.data.access_token;
  assert.equal((await f.call('/who', { headers: { Authorization: 'Bearer ' + token } })).data.userId, user()._id);
  f.selected = '109876543210987654321';
  assert.equal((await f.finish(await f.start(jar))).status, 303);
  assert.equal((await f.call('/session', { jar })).data.userId, user(f.selected)._id);
  assert.equal((await f.call('/who', { headers: { Authorization: 'Bearer ' + token } })).data.userId, user()._id);
});

async function nativeFixture(t) {
  const publicUrl = 'https://mcp.abit.ai', calls = [];
  const f = { publicUrl, calls, identity: user(), reads: 0, closes: 0, location: googleUrl(publicUrl), readError: null };
  const server = createServer((req, res) => {
    calls.push({ path: req.url, cookie: req.headers.cookie });
    if (req.url === '/console/auth-oidc') {
      res.writeHead(302, { Location: f.location, 'Set-Cookie': ['xid=synthetic-flow; HttpOnly', 'xid.sig=synthetic-flow-signature; HttpOnly'] }); res.end();
    } else if (req.url.startsWith('/console/auth-oidc-callback?')) {
      res.writeHead(200, { 'Content-Type': 'text/html', 'Set-Cookie': ['xid=synthetic-real-user; HttpOnly', 'xid.sig=synthetic-user-signature; HttpOnly'] });
      res.end('<meta http-equiv="refresh" content="0;url=/console/">');
    } else { res.writeHead(404); res.end(); }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  f.backend = createMeshGoogleBackend({
    baseUrl: 'http://127.0.0.1:' + server.address().port + '/console/', publicUrl, clientId: CLIENT,
    meshFactory: options => {
      f.sessionCookie = options.cookie;
      return {
        connect: async () => f.identity,
        listDevices: async () => { f.reads++; if (f.readError) throw f.readError; return []; },
        close: () => { f.closes++; }
      };
    }
  });
  t.after(() => new Promise(resolve => server.close(resolve)));
  return f;
}

test('native relay keeps signed cookies private and verifies identity plus ordinary read after a 200 callback', async t => {
  const f = await nativeFixture(t), begun = await f.backend.begin();
  assert.equal(f.calls[0].cookie, undefined);
  assert.match(begun.cookie, /xid=synthetic-flow/);
  const complete = await f.backend.complete({ cookie: begun.cookie, code: 'code', state: begun.state });
  assert.equal(complete.identity._id, user()._id);
  assert.equal(f.reads, 1); assert.equal(f.closes, 1);
  assert.match(f.calls[1].cookie, /xid=synthetic-flow/);
  assert.match(complete.cookie, /xid=synthetic-real-user/);
});

test('native relay rejects weakened authorization parameters and external redirects before browser handoff', async t => {
  const f = await nativeFixture(t);
  for (const changes of [
    { nonce: '' }, { code_challenge_method: 'plain' }, { prompt: 'none' },
    { redirect_uri: 'https://evil.invalid/callback' }, { scope: 'openid email profile https://mail.google.com/' },
    { client_id: 'other-client' }, { login_hint: 'old@gmail.com' }
  ]) {
    f.location = googleUrl(f.publicUrl, changes);
    await assert.rejects(f.backend.begin(), { code: 'GOOGLE_SIGNIN_FAILED' });
  }
  f.location = googleUrl(f.publicUrl).replace('https://accounts.google.com/', 'https://evil.invalid/');
  await assert.rejects(f.backend.begin(), { code: 'GOOGLE_SIGNIN_FAILED' });
});

test('native callback status alone is insufficient: local IDs, unverified claims and MFA restrictions fail', async t => {
  const f = await nativeFixture(t), begun = await f.backend.begin();
  for (const identity of [
    { _id: 'user/console/admin', emailVerified: true, email: 'owner@gmail.com' },
    user(subject, { emailVerified: false }), user(subject, { email: 'invalid' })
  ]) {
    f.identity = identity;
    await assert.rejects(f.backend.complete({ cookie: begun.cookie, code: 'code', state: begun.state }), { code: 'GOOGLE_SIGNIN_FAILED' });
  }
  assert.equal(f.reads, 0);
  f.identity = user(); f.readError = Object.assign(new Error('Restricted MFA'), { code: 'MFA_SETUP_REQUIRED' });
  await assert.rejects(f.backend.complete({ cookie: begun.cookie, code: 'code', state: begun.state }), { code: 'MFA_SETUP_REQUIRED' });
  assert.equal(f.closes, 4);
});

test('Google callback preserves the validated response issuer through the private native relay', async t => {
  const native = await nativeFixture(t), f = await fixture(t, { googleMesh: native.backend });
  const jar = new Map(), flow = await f.start(jar);
  const result = await f.finish(flow, { query: { iss: 'https://accounts.google.com' } });
  assert.equal(result.status, 303, result.text);
  const callback = new URL(native.calls[1].path, native.publicUrl);
  assert.equal(callback.pathname, GOOGLE_CALLBACK);
  assert.deepEqual([...callback.searchParams.keys()].sort(), ['code', 'iss', 'state']);
  assert.equal(callback.searchParams.get('iss'), 'https://accounts.google.com');
  assert.equal(callback.searchParams.get('code'), 'synthetic-code');
  assert.equal(callback.searchParams.get('state'), flow.state);
  assert.equal((await f.call('/session', { jar })).data.userId, user()._id);
  assert.equal(native.reads, 1);
});

test('Google callback and native relay do not invent a missing response issuer', async t => {
  const native = await nativeFixture(t), f = await fixture(t, { googleMesh: native.backend });
  const flow = await f.start(new Map());
  assert.equal((await f.finish(flow)).status, 303);
  const callback = new URL(native.calls[1].path, native.publicUrl);
  assert.equal(callback.searchParams.has('iss'), false);
  assert.equal(callback.searchParams.get('state'), flow.state);
});

test('native Google relay rejects an invalid issuer before contacting the native callback', async t => {
  const f = await nativeFixture(t), begun = await f.backend.begin();
  for (const iss of ['https://evil.invalid', 'https://accounts.google.com/', '', null, ['https://accounts.google.com']]) {
    await assert.rejects(f.backend.complete({ cookie: begun.cookie, code: 'synthetic-code', state: begun.state, iss }), { code: 'GOOGLE_SIGNIN_FAILED' });
  }
  assert.equal(f.calls.length, 1);
  assert.equal(f.reads, 0);
});

test('OpenID client requires the response issuer before any authorization-code exchange', async () => {
  const issuer = new Issuer({
    issuer: 'https://accounts.google.com',
    authorization_response_iss_parameter_supported: true,
    token_endpoint: 'https://oauth2.googleapis.com/token'
  });
  const callback = 'https://mcp.abit.ai' + GOOGLE_CALLBACK;
  const client = new issuer.Client({ client_id: CLIENT, client_secret: 'synthetic-client-secret', redirect_uris: [callback] });
  const tokenRequests = [], stopped = new Error('Synthetic stop before any token request');
  client.grant = async parameters => { tokenRequests.push(parameters); throw stopped; };
  const parameters = { code: 'synthetic-code', state: 'synthetic-state' };
  const checks = { state: parameters.state, response_type: 'code', code_verifier: 'A'.repeat(43) };
  await assert.rejects(client.callback(callback, parameters, checks), { name: 'RPError', message: 'iss missing from the response' });
  await assert.rejects(client.callback(callback, { ...parameters, iss: 'https://evil.invalid' }, checks), error => error.name === 'RPError' && /^iss mismatch/.test(error.message));
  assert.equal(tokenRequests.length, 0);
  await assert.rejects(client.callback(callback, { ...parameters, iss: 'https://accounts.google.com' }, checks), error => error === stopped);
  assert.equal(tokenRequests.length, 1);
  assert.equal(tokenRequests[0].code, parameters.code);
  assert.equal(tokenRequests[0].code_verifier, checks.code_verifier);
});
