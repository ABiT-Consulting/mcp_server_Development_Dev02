import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright';
import { createRemoteAuth } from '../src/abit-remote-auth.mjs';
import { createRemotePlatform } from '../src/abit-remote-platform.mjs';

const PASSWORD = 'Aa1!' + 'b'.repeat(8); // Exact new-account minimum: 12 characters.
const TOTP = '123456';
const SETUP_SECRET = 'JBSWY3DPEHPK3PXP';
const browserAvailable = existsSync(chromium.executablePath());

// Run with the pinned Chromium runtime (PLAYWRIGHT_BROWSERS_PATH if not installed
// in the default cache). These are real HTML form navigations: no Origin override.
test('native browser auth forms preserve Origin while null and cross-origin submissions stay denied', {
  timeout: 60000,
  skip: browserAvailable ? false : 'Pinned Chromium is not installed; run with PLAYWRIGHT_BROWSERS_PATH.'
}, async t => {
  const folder = mkdtempSync(join(tmpdir(), 'abit-auth-browser-'));
  const server = createServer(), foreign = createServer();
  let platform, browser, syntheticForm = '';
  const observed = [], provisioned = [];
  const accounts = new Map([['fixture-admin', { password: PASSWORD, enrolled: true }]]);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  await new Promise(resolve => foreign.listen(0, '127.0.0.1', resolve));
  const origin = 'http://127.0.0.1:' + server.address().port;
  const foreignOrigin = 'http://127.0.0.1:' + foreign.address().port;
  const callback = origin + '/fixture/callback';
  t.after(async () => {
    await browser?.close();
    server.closeAllConnections(); foreign.closeAllConnections();
    await Promise.all([
      new Promise(resolve => server.close(resolve)),
      new Promise(resolve => foreign.close(resolve))
    ]);
    await platform?.close();
    rmSync(folder, { recursive: true, force: true });
  });
  const auth = createRemoteAuth({
    dbPath: join(folder, 'auth.sqlite'), keyFile: join(folder, 'auth.key'),
    publicUrl: origin, meshBaseUrl: 'http://127.0.0.1:39999/console/',
    loginMesh: async ({ username, password, token }) => {
      const account = accounts.get(username);
      if (!account || password !== account.password) throw Object.assign(new Error('Synthetic sign-in failed'), { code: 'AUTH_FAILED' });
      if (account.enrolled && token !== TOTP) throw Object.assign(new Error('Synthetic factor required'), { code: 'MFA_REQUIRED' });
      return {
        identity: { _id: 'user//' + username, name: username },
        cookie: 'synthetic-mesh-cookie-' + username,
        ...(!account.enrolled ? { enrollmentRequired: true } : {})
      };
    },
    enrollmentMesh: async ({ operation, userId, token }) => {
      const account = accounts.get(userId.split('/').at(-1));
      assert.ok(account);
      if (operation === 'begin') return { secret: SETUP_SECRET };
      if (token === TOTP) account.enrolled = true;
      return { success: token === TOTP };
    },
    invitationBackend: {
      async authorize(input) {
        assert.equal(input.userId, 'user//fixture-admin');
        assert.equal(input.rights, 131087);
      },
      async provision(input) {
        assert.equal(input.userId, 'user//fixture-admin');
        assert.equal(input.username, 'fixture-owner');
        assert.equal(input.groupId, 'mesh//pilot');
        assert.equal(input.rights, 131087);
        assert.equal(accounts.has(input.username), false);
        accounts.set(input.username, { password: input.password, enrolled: false });
        provisioned.push(input.username);
        return { userId: 'user//' + input.username };
      }
    }
  });
  platform = createRemotePlatform({
    publicUrl: origin, meshBaseUrl: 'http://127.0.0.1:39999/console/',
    runtimeDirectory: folder, auth
  });
  server.on('request', (req, res) => {
    const pathname = new URL(req.url, origin).pathname;
    if (req.method === 'POST') observed.push({
      path: pathname, origin: req.headers.origin ?? null,
      fetchSite: req.headers['sec-fetch-site'] ?? null
    });
    if (pathname === '/fixture/no-referrer') {
      // Reproduces the former response policy with an authentic browser-bound
      // setup form, without changing the request's Origin or exposing its body.
      res.writeHead(200, { 'Content-Type': 'text/html', 'Referrer-Policy': 'no-referrer' });
      return res.end(syntheticForm);
    }
    if (pathname === '/fixture/callback') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end('<!doctype html><title>Fixture callback</title>Complete');
    }
    platform.app(req, res);
  });
  foreign.on('request', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(syntheticForm);
  });
  browser = await chromium.launch({ headless: true });
  const adminContext = await browser.newContext({ serviceWorkers: 'block' });
  const ownerContext = await browser.newContext({ serviceWorkers: 'block' });
  const admin = await adminContext.newPage(), owner = await ownerContext.newPage();
  async function submit(page, pathname, button = 'button[type="submit"]') {
    const [response] = await Promise.all([
      page.waitForResponse(value => value.request().method() === 'POST' && new URL(value.url()).pathname === pathname),
      page.locator('form[action="' + pathname + '"] ' + button).click()
    ]);
    return response;
  }
  async function signIn(page, username, token) {
    const response = await page.goto(origin + '/login');
    assert.equal(response.headers()['referrer-policy'], 'same-origin');
    await page.locator('#username').fill(username);
    await page.locator('#password').fill(PASSWORD);
    if (token) await page.locator('#token').fill(token);
    const submitted = await submit(page, '/login');
    assert.equal(submitted.status(), 303);
    assert.equal(submitted.request().headers().origin, origin);
    return submitted;
  }

  await t.test('real same-origin login and approval use the canonical Origin', async () => {
    await signIn(admin, 'fixture-admin', TOTP);
    await owner.goto(origin + '/setup');
    const requestId = await owner.locator('[data-setup-request-id="true"]').innerText();
    const result = await admin.evaluate(async requestId => {
      const session = await (await fetch('/api/me')).json();
      const response = await fetch('/api/setup/approve', {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf },
        body: JSON.stringify({ requestId, username: 'fixture-owner', groupId: 'mesh//pilot' })
      });
      return { status: response.status, state: (await response.json()).state };
    }, requestId);
    assert.deepEqual(result, { status: 200, state: 'approved' });
    await owner.goto(origin + '/setup');
    const csrf = await owner.locator('input[name="csrf"]').inputValue();
    syntheticForm = '<!doctype html><form method="post" action="' + origin + '/setup">' +
      '<input name="csrf" type="hidden" value="' + csrf + '">' +
      '<input name="password" type="hidden" value="' + PASSWORD + '">' +
      '<input name="passwordConfirm" type="hidden" value="' + PASSWORD + '">' +
      '<button type="submit">Submit synthetic setup</button></form>';
  });

  await t.test('native no-referrer POST reproduces Origin:null and remains forbidden', async () => {
    await owner.goto(origin + '/fixture/no-referrer');
    const [response] = await Promise.all([
      owner.waitForResponse(value => value.request().method() === 'POST' && new URL(value.url()).pathname === '/setup'),
      owner.locator('button').click()
    ]);
    assert.equal(response.request().headers().origin, 'null');
    assert.equal(response.status(), 403);
    assert.deepEqual(await response.json(), { error: { code: 'ORIGIN_DENIED' } });
    assert.deepEqual(provisioned, []);
  });

  await t.test('native cross-origin POST remains forbidden without consuming setup', async () => {
    await owner.goto(foreignOrigin);
    const [response] = await Promise.all([
      owner.waitForResponse(value => value.request().method() === 'POST' && new URL(value.url()).pathname === '/setup'),
      owner.locator('button').click()
    ]);
    assert.equal(response.request().headers().origin, foreignOrigin);
    assert.equal(response.status(), 403);
    assert.deepEqual(await response.json(), { error: { code: 'ORIGIN_DENIED' } });
    assert.deepEqual(provisioned, []);
  });

  await t.test('real setup and mandatory MFA forms complete without granting an early session', async () => {
    const setupPage = await owner.goto(origin + '/setup');
    assert.equal(setupPage.headers()['referrer-policy'], 'same-origin');
    await owner.locator('input[name="password"]').fill(PASSWORD);
    await owner.locator('input[name="passwordConfirm"]').fill(PASSWORD);
    const created = await submit(owner, '/setup');
    assert.equal(created.status(), 303);
    assert.equal(created.request().headers().origin, origin);
    assert.deepEqual(provisioned, ['fixture-owner']);
    assert.equal((await ownerContext.request.get(origin + '/api/me')).status(), 401);

    const pending = await signIn(owner, 'fixture-owner');
    assert.equal(pending.headers().location, '/mfa/setup');
    assert.equal((await ownerContext.request.get(origin + '/api/me')).status(), 401);
    await owner.locator('#verification').fill(TOTP);
    const verified = await submit(owner, '/mfa/setup');
    assert.equal(verified.status(), 303);
    assert.equal(verified.request().headers().origin, origin);
    assert.equal((await ownerContext.request.get(origin + '/api/me')).status(), 401);
    await signIn(owner, 'fixture-owner', TOTP);
    assert.equal((await (await ownerContext.request.get(origin + '/api/me')).json()).userId, 'user//fixture-owner');
  });

  await t.test('real local consent form preserves Origin and the global referrer policy stays private', async () => {
    const registration = await ownerContext.request.post(origin + '/register', {
      data: { client_name: 'Browser form regression', redirect_uris: [callback], token_endpoint_auth_method: 'none' }
    });
    assert.equal(registration.status(), 201);
    const client = await registration.json();
    const verifier = randomBytes(32).toString('base64url');
    const fields = new URLSearchParams({
      client_id: client.client_id, redirect_uri: callback, response_type: 'code',
      code_challenge: createHash('sha256').update(verifier).digest('base64url'),
      code_challenge_method: 'S256', scope: 'mcp:tools', state: 'synthetic-browser-state',
      resource: origin + '/mcp'
    });
    await owner.goto(origin + '/authorize?' + fields);
    const consent = await submit(owner, '/consent', 'button[value="allow"]');
    assert.equal(consent.status(), 303);
    assert.equal(consent.request().headers().origin, origin);
    assert.ok(new URL(consent.headers().location).searchParams.has('code'));
    const health = await ownerContext.request.get(origin + '/health');
    assert.equal(health.headers()['referrer-policy'], 'no-referrer');
    assert.equal(observed.filter(item => item.origin === 'null').length, 1);
    assert.equal(observed.filter(item => item.origin === foreignOrigin).length, 1);
    assert.ok(observed.filter(item => item.origin === origin).length >= 7);
  });
});
