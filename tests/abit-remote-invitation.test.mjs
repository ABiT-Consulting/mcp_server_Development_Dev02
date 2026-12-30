import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { DatabaseSync } from 'node:sqlite';
import { createHmac, randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createOwnerInvitation } from '../src/abit-remote-invitation.mjs';

const PASSWORD = 'SyntheticPrivateNewPassword123!';
const GROUP = 'mesh/console/pilot-group';
const USER = 'user/console/imran';
const hidden = html => html.match(/name="csrf" value="([^"]+)"/)?.[1];
const reference = html => html.match(/data-setup-request-id="true">([a-f0-9-]+)</)?.[1];

async function fixture(t, overrides = {}) {
  const directory = mkdtempSync(join(tmpdir(), 'abit-owner-invitation-'));
  const db = new DatabaseSync(join(directory, 'auth.sqlite'));
  let now = 1900000000, origin, calls = [];
  const dependencies = {
    db, time: () => now, ttl: 900, secure: true,
    mac: value => createHmac('sha256', 'synthetic-test-key').update(value).digest('base64url'),
    page: (title, content) => '<!doctype html><title>' + title + '</title><main>' + content + '</main>',
    setCookie: (res, name, value, ttl) => res.append('Set-Cookie', name + '=' + value + '; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=' + ttl),
    getCookie: (req, name) => {
      const values = String(req.headers.cookie || '').split(';').map(x => x.trim()).filter(x => x.startsWith(name + '='));
      return values.length === 1 ? values[0].slice(name.length + 1) : null;
    },
    sameOrigin: req => req.headers.origin === origin && !['cross-site', 'none'].includes(req.headers['sec-fetch-site']),
    withinRate: () => true,
    provision: async value => { calls.push(value); return { userId: USER }; },
    ...overrides
  };
  const invitation = createOwnerInvitation(dependencies);
  const app = express();
  app.use('/setup', (_req, res, next) => {
    res.set({ 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'" });
    next();
  }, express.urlencoded({ extended: false, limit: '12kb', parameterLimit: 12 }));
  invitation.install(app);
  const server = await new Promise(resolve => { const instance = app.listen(0, '127.0.0.1', () => resolve(instance)); });
  origin = 'http://127.0.0.1:' + server.address().port;
  t.after(async () => {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    db.close();
    rmSync(directory, { recursive: true, force: true });
  });
  async function call(route, { jar = new Map(), fields, headers = {}, method = fields ? 'POST' : 'GET' } = {}) {
    const cookie = [...jar].map(([name, value]) => name + '=' + value).join('; ');
    const result = await fetch(origin + route, {
      method, redirect: 'manual',
      headers: { ...(cookie ? { Cookie: cookie } : {}), ...(fields ? { Origin: origin, 'Content-Type': 'application/x-www-form-urlencoded' } : {}), ...headers },
      ...(fields ? { body: new URLSearchParams(fields) } : {})
    });
    for (const raw of result.headers.getSetCookie()) {
      const [pair] = raw.split(';'), separator = pair.indexOf('='), key = pair.slice(0, separator), value = pair.slice(separator + 1);
      if (value && !/Max-Age=0(?:;|$)/.test(raw)) jar.set(key, value); else jar.delete(key);
    }
    return { status: result.status, text: await result.text(), location: result.headers.get('location'), headers: result.headers };
  }
  async function pending(jar = new Map()) {
    const response = await call('/setup', { jar });
    assert.equal(response.status, 200);
    const requestId = reference(response.text);
    assert.ok(requestId);
    return { jar, requestId, response };
  }
  const approval = {
    username: 'imran', groupId: GROUP, rights: 0xffffffff,
    adminSessionId: randomUUID(), adminUserId: 'user/console/bootstrap',
    displayName: 'Muhammad Imran', email: ''
  };
  function approve(requestId, extra = {}) { return invitation.approve({ requestId, ...approval, ...extra }); }
  async function ready() {
    const request = await pending();
    approve(request.requestId);
    const response = await call('/setup', { jar: request.jar });
    assert.equal(response.status, 200);
    const csrf = hidden(response.text);
    assert.ok(csrf);
    return { ...request, csrf, response };
  }
  return { db, directory, invitation, dependencies, calls, call, pending, ready, approve, advance: seconds => { now += seconds; } };
}

test('public setup references grant no authority and a browser retains its own pending request', async t => {
  const f = await fixture(t), a = await f.pending(), b = await f.pending();
  assert.notEqual(a.requestId, b.requestId);
  assert.equal(reference((await f.call('/setup', { jar: a.jar })).text), a.requestId);
  assert.equal(f.invitation.status(a.requestId).state, 'pending');
  assert.equal(f.calls.length, 0);
  assert.match(a.response.headers.get('set-cookie'), /__Host-abit_remote_setup=/);
  assert.match(a.response.headers.get('set-cookie'), /HttpOnly/);
  assert.match(a.response.headers.get('set-cookie'), /Secure/);
  assert.match(a.response.headers.get('cache-control'), /no-store/);
  assert.doesNotMatch(a.response.text, /name="password"/);
  const attempt = await f.call('/setup', { fields: { requestId: a.requestId, csrf: a.requestId, password: PASSWORD, passwordConfirm: PASSWORD }, headers: { Authorization: 'Bearer ' + a.requestId } });
  assert.equal(attempt.status, 403);
  assert.equal(f.calls.length, 0);
});

test('approval binds one exact browser and private fields never enter its form', async t => {
  const f = await fixture(t), a = await f.pending(), b = await f.pending();
  const approved = f.approve(a.requestId, { email: 'contact@example.invalid' });
  assert.deepEqual(Object.keys(approved).sort(), ['expiresAt', 'requestId', 'state', 'username']);
  const form = await f.call('/setup', { jar: a.jar });
  assert.match(form.text, /<strong>imran<\/strong>/);
  assert.ok(hidden(form.text));
  assert.doesNotMatch(form.text, /bootstrap|adminSessionId|mesh\/console|contact@example|emailVerified/);
  const other = await f.call('/setup?requestId=' + a.requestId, { jar: b.jar });
  assert.equal(reference(other.text), b.requestId);
  assert.doesNotMatch(other.text, /name="password"/);
  const stolenReference = await f.call('/setup', { jar: b.jar, fields: { requestId: a.requestId, csrf: hidden(form.text), password: PASSWORD, passwordConfirm: PASSWORD } });
  assert.equal(stolenReference.status, 403);
  assert.equal(f.calls.length, 0);
});

test('unknown, duplicate, cross-domain and conflicting approvals fail closed', async t => {
  const f = await fixture(t), a = await f.pending(), b = await f.pending();
  assert.throws(() => f.approve(randomUUID()), error => error.code === 'SETUP_UNAVAILABLE');
  assert.throws(() => f.approve(a.requestId, { adminUserId: 'user/other/admin' }), error => error.code === 'INVALID_SETUP_APPROVAL');
  f.approve(a.requestId);
  assert.throws(() => f.approve(a.requestId), error => error.code === 'SETUP_UNAVAILABLE');
  assert.throws(() => f.approve(b.requestId, { username: 'IMRAN' }), error => error.code === 'SETUP_TARGET_BUSY');
  assert.equal(f.invitation.status(b.requestId).state, 'pending');
});

test('setup enforces browser binding, same-origin CSRF and matching password fields', async t => {
  const f = await fixture(t), request = await f.ready();
  const fields = { csrf: request.csrf, password: PASSWORD, passwordConfirm: PASSWORD };
  assert.equal((await f.call('/setup', { jar: request.jar, fields, headers: { Origin: 'https://evil.invalid' } })).status, 403);
  assert.equal((await f.call('/setup', { jar: request.jar, fields, headers: { 'Sec-Fetch-Site': 'cross-site' } })).status, 403);
  assert.equal((await f.call('/setup', { jar: request.jar, fields: { ...fields, csrf: 'wrong' } })).status, 403);
  assert.equal((await f.call('/setup', { jar: request.jar, fields: { ...fields, passwordConfirm: 'not-the-password' } })).status, 400);
  assert.equal(f.calls.length, 0);
  assert.equal(f.invitation.status(request.requestId).state, 'approved');
});

test('weak password corrections preserve approval and never dispatch provisioning', async t => {
  const f = await fixture(t), request = await f.ready();
  const weak = await f.call('/setup', { jar: request.jar, fields: { csrf: request.csrf, password: 'weak', passwordConfirm: 'weak' } });
  assert.equal(weak.status, 400);
  assert.equal(f.calls.length, 0);
  assert.equal(f.invitation.status(request.requestId).state, 'approved');
  assert.doesNotMatch(weak.text, /value="weak"/);
});

test('successful claim uses only approved target privileges and never issues a login session', async t => {
  const f = await fixture(t), request = await f.ready(), replayJar = new Map(request.jar);
  const result = await f.call('/setup', { jar: request.jar, fields: {
    csrf: request.csrf, password: PASSWORD, passwordConfirm: PASSWORD,
    username: 'attacker', groupId: 'mesh/evil/other', rights: '0', emailVerified: 'true'
  } });
  assert.equal(result.status, 303);
  assert.equal(result.location, '/login?setup=account-created');
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].username, 'imran');
  assert.equal(f.calls[0].groupId, GROUP);
  assert.equal(f.calls[0].rights, 0xffffffff);
  assert.equal(f.calls[0].adminUserId, 'user/console/bootstrap');
  assert.equal(f.calls[0].password, PASSWORD);
  assert.equal(Object.hasOwn(f.calls[0], 'emailVerified'), false);
  assert.equal(request.jar.size, 0);
  assert.ok(result.headers.getSetCookie().every(value => !/session|login|enrollment/.test(value)));
  assert.equal(f.invitation.status(request.requestId).state, 'completed');
  const replay = await f.call('/setup', { jar: replayJar, fields: { csrf: request.csrf, password: PASSWORD, passwordConfirm: PASSWORD } });
  assert.equal(replay.status, 409);
  assert.equal(f.calls.length, 1);
  assert.throws(() => f.approve(request.requestId), error => error.code === 'SETUP_UNAVAILABLE');
  for (const file of readdirSync(f.directory)) {
    const bytes = readFileSync(join(f.directory, file)).toString('latin1');
    assert.equal(bytes.includes(PASSWORD), false, 'Chosen password reached persistent storage');
    assert.equal(bytes.includes(replayJar.get('__Host-abit_remote_setup')), false, 'Browser binding token reached persistent storage');
  }
});

test('expired pending and approved requests cannot be approved or claimed', async t => {
  const f = await fixture(t, { ttl: 2 }), pending = await f.pending();
  f.advance(3);
  assert.throws(() => f.approve(pending.requestId), error => error.code === 'SETUP_UNAVAILABLE');
  const request = await f.ready();
  f.advance(3);
  assert.equal((await f.call('/setup', { jar: request.jar, fields: { csrf: request.csrf, password: PASSWORD, passwordConfirm: PASSWORD } })).status, 410);
  assert.equal(f.invitation.status(request.requestId).state, 'failed');
  assert.equal(f.calls.length, 0);
});

test('claim CAS permits one provisioning dispatch and rejects concurrent replacement', async t => {
  let entered, release, dispatches = 0;
  const started = new Promise(resolve => { entered = resolve; });
  const f = await fixture(t, { provision: async () => { dispatches++; entered(); return await new Promise(resolve => { release = resolve; }); } });
  const request = await f.ready(), fields = { csrf: request.csrf, password: PASSWORD, passwordConfirm: PASSWORD };
  const first = f.call('/setup', { jar: request.jar, fields });
  await started;
  assert.equal(f.invitation.status(request.requestId).state, 'consuming');
  const duplicate = await f.call('/setup', { jar: request.jar, fields });
  assert.equal(duplicate.status, 409);
  const other = await f.pending();
  assert.throws(() => f.approve(other.requestId), error => error.code === 'SETUP_TARGET_BUSY');
  release({ userId: USER });
  assert.equal((await first).status, 303);
  assert.equal(dispatches, 1);
});

test('uncertain upstream mutation is consumed, redacted and never replayed', async t => {
  let dispatches = 0;
  const f = await fixture(t, { provision: async () => { dispatches++; throw Object.assign(new Error('Sensitive failure ' + PASSWORD), { code: 'OUTCOME_UNKNOWN' }); } });
  const request = await f.ready(), replay = new Map(request.jar), fields = { csrf: request.csrf, password: PASSWORD, passwordConfirm: PASSWORD };
  const result = await f.call('/setup', { jar: request.jar, fields });
  assert.equal(result.status, 502);
  assert.doesNotMatch(result.text, /Sensitive failure|SyntheticPrivateNewPassword/);
  assert.equal(request.jar.size, 0);
  assert.equal(f.invitation.status(request.requestId).state, 'failed');
  assert.equal((await f.call('/setup', { jar: replay, fields })).status, 409);
  assert.equal(dispatches, 1);
});

test('unexpected provisioned identity cannot complete the approved request', async t => {
  const f = await fixture(t, { provision: async () => ({ userId: 'user/other/imran', cookie: 'must-never-return' }) });
  const request = await f.ready();
  const result = await f.call('/setup', { jar: request.jar, fields: { csrf: request.csrf, password: PASSWORD, passwordConfirm: PASSWORD } });
  assert.equal(result.status, 502);
  assert.equal(f.invitation.status(request.requestId).state, 'failed');
  assert.doesNotMatch(result.text, /must-never-return/);
  assert.ok(result.headers.getSetCookie().every(value => !/session|login|enrollment/.test(value)));
});

test('restart fails an interrupted consuming request without provisioning again', async t => {
  const f = await fixture(t), request = await f.ready();
  f.db.prepare("UPDATE auth_setup_requests SET state='consuming' WHERE request_id=?").run(request.requestId);
  const reopened = createOwnerInvitation(f.dependencies);
  assert.equal(reopened.status(request.requestId).state, 'failed');
  assert.equal(f.db.prepare('SELECT failure_code FROM auth_setup_requests WHERE request_id=?').get(request.requestId).failure_code, 'INTERRUPTED');
  assert.equal((await f.call('/setup', { jar: request.jar, fields: { csrf: request.csrf, password: PASSWORD, passwordConfirm: PASSWORD } })).status, 409);
  assert.equal(f.calls.length, 0);
});

test('rate limit and a failed password policy check do not consume approval or expose secrets', async t => {
  const f = await fixture(t, { withinRate: (_req, group) => group !== 'setup-password' }), request = await f.ready();
  const denied = await f.call('/setup', { jar: request.jar, fields: { csrf: request.csrf, password: PASSWORD, passwordConfirm: PASSWORD } });
  assert.equal(denied.status, 429);
  assert.equal(f.invitation.status(request.requestId).state, 'approved');
  assert.equal(f.calls.length, 0);
  const g = await fixture(t, { validatePassword: value => { throw new Error(value); } }), another = await g.ready();
  const failed = await g.call('/setup', { jar: another.jar, fields: { csrf: another.csrf, password: PASSWORD, passwordConfirm: PASSWORD } });
  assert.equal(failed.status, 503);
  assert.doesNotMatch(failed.text, /SyntheticPrivateNewPassword/);
  assert.equal(g.invitation.status(another.requestId).state, 'approved');
  assert.equal(g.calls.length, 0);
});

test('the displayed and enforced password minimum is twelve characters', async t => {
  const f = await fixture(t), request = await f.ready();
  assert.match(request.response.text, /at least 12 characters/);
  assert.equal((request.response.text.match(/minlength="12"/g) || []).length, 2);
  const { buildReleasePlan } = await import('../scripts/abit-remote-configure.mjs');
  const { default: upstream } = await import('meshcentral/common.js');
  const policy = buildReleasePlan().meshConfig.domains.console.passwordRequirements;
  assert.deepEqual(policy, { min: 12, max: 128, upper: 1, lower: 1, numeric: 1, nonalpha: 1, force2factor: true });
  const tooShort = 'Aa1!' + 'a'.repeat(7);
  assert.equal(tooShort.length, 11);
  assert.equal(upstream.checkPasswordRequirements(tooShort, policy), false);
  const rejected = await f.call('/setup', { jar: request.jar, fields: { csrf: request.csrf, password: tooShort, passwordConfirm: tooShort } });
  assert.equal(rejected.status, 400);
  assert.equal(f.calls.length, 0);
  assert.equal(f.invitation.status(request.requestId).state, 'approved');
  const accepted = 'Aa1!' + 'a'.repeat(8);
  assert.equal(accepted.length, 12);
  assert.equal(upstream.checkPasswordRequirements(accepted, policy), true);
  assert.equal((await f.call('/setup', { jar: request.jar, fields: { csrf: request.csrf, password: accepted, passwordConfirm: accepted } })).status, 303);
  assert.equal(f.calls.length, 1);
});

test('anonymous pending capacity is bounded under parallel requests and expires completely', async t => {
  const f = await fixture(t, { maxPendingRequests: 2, ttl: 2 }), first = await f.pending();
  const responses = await Promise.all(Array.from({ length: 8 }, () => f.call('/setup')));
  assert.equal(responses.filter(x => x.status === 200).length, 1);
  assert.equal(responses.filter(x => x.status === 503).length, 7);
  assert.ok(responses.filter(x => x.status === 503).every(x => x.headers.getSetCookie().length === 0));
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM auth_setup_requests WHERE approved_at IS NULL').get().n, 2);
  assert.equal(reference((await f.call('/setup', { jar: first.jar })).text), first.requestId);
  f.advance(3);
  f.invitation.cleanup();
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM auth_setup_requests').get().n, 0);
  assert.equal(f.invitation.status(first.requestId), null);
  assert.throws(() => f.approve(first.requestId), error => error.code === 'SETUP_UNAVAILABLE');
  assert.ok((await f.pending()).requestId);
});

test('capacity cleanup retains approved and consumed audit outcomes', async t => {
  const f = await fixture(t, { maxPendingRequests: 1, ttl: 2 }), approved = await f.pending();
  f.approve(approved.requestId);
  const anonymous = await f.pending();
  assert.equal((await f.call('/setup')).status, 503);
  f.advance(3);
  f.invitation.cleanup();
  assert.equal(f.invitation.status(anonymous.requestId), null);
  assert.equal(f.invitation.status(approved.requestId).state, 'failed');
  assert.equal(f.db.prepare('SELECT failure_code FROM auth_setup_requests WHERE request_id=?').get(approved.requestId).failure_code, 'EXPIRED');
  const completed = await f.ready();
  assert.equal((await f.call('/setup', { jar: completed.jar, fields: { csrf: completed.csrf, password: PASSWORD, passwordConfirm: PASSWORD } })).status, 303);
  f.advance(86401);
  f.invitation.cleanup();
  assert.equal(f.invitation.status(completed.requestId).state, 'completed');
  assert.equal(f.invitation.status(approved.requestId).state, 'failed');
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM auth_setup_requests WHERE approved_at IS NOT NULL').get().n, 2);
});

test('passwords above the live upstream 128-character maximum are rejected before claim', async t => {
  const f = await fixture(t), request = await f.ready();
  assert.equal((request.response.text.match(/maxlength="128"/g) || []).length, 2);
  assert.match(request.response.text, /maximum 128/);
  const tooLong = 'Aa1!' + 'a'.repeat(125);
  const rejected = await f.call('/setup', { jar: request.jar, fields: { csrf: request.csrf, password: tooLong, passwordConfirm: tooLong } });
  assert.equal(rejected.status, 400);
  assert.equal(f.calls.length, 0);
  assert.equal(f.invitation.status(request.requestId).state, 'approved');
  const maximum = 'Aa1!' + 'a'.repeat(124);
  assert.equal((await f.call('/setup', { jar: request.jar, fields: { csrf: request.csrf, password: maximum, passwordConfirm: maximum } })).status, 303);
  assert.equal(f.calls.length, 1);
});

test('underscore alone fails the pinned Mesh symbol requirement before invitation consumption', async t => {
  const { default: upstream } = await import('meshcentral/common.js');
  const policy = { min: 12, max: 128, upper: 1, lower: 1, numeric: 1, nonalpha: 1 };
  const f = await fixture(t), request = await f.ready();
  const underscoreOnly = 'Aa1_' + 'a'.repeat(8);
  assert.equal(upstream.checkPasswordRequirements(underscoreOnly, policy), false);
  const rejected = await f.call('/setup', { jar: request.jar, fields: { csrf: request.csrf, password: underscoreOnly, passwordConfirm: underscoreOnly } });
  assert.equal(rejected.status, 400);
  assert.equal(f.calls.length, 0);
  assert.equal(f.invitation.status(request.requestId).state, 'approved');
  const accepted = 'Aa1!' + 'a'.repeat(8);
  assert.equal(upstream.checkPasswordRequirements(accepted, policy), true);
  assert.equal((await f.call('/setup', { jar: request.jar, fields: { csrf: request.csrf, password: accepted, passwordConfirm: accepted } })).status, 303);
  assert.equal(f.calls.length, 1);
});
