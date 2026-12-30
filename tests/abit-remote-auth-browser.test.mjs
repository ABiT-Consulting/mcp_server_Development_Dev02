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


test('native Chromium Google form crosses to the account chooser, returns without ABiT MFA, and switches accounts', {
  timeout: 60000,
  skip: browserAvailable ? false : 'Pinned Chromium is not installed; run with PLAYWRIGHT_BROWSERS_PATH.'
}, async t => {
  // The provider UI is an explicit isolated test fixture. No real Google login is claimed.
  const folder = mkdtempSync(join(tmpdir(), 'abit-google-browser-'));
  const server = createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = 'http://127.0.0.1:' + server.address().port;
  const clientId = '123456789-browserfixture.apps.googleusercontent.com';
  let selected = '101234567890123456789', platform, browser;
  const observed = [];
  const googleMesh = {
    async begin() {
      const state = randomBytes(32).toString('base64url');
      const params = new URLSearchParams({
        client_id: clientId, redirect_uri: origin + '/console/auth-oidc-callback',
        response_type: 'code', scope: 'openid profile email', state,
        nonce: randomBytes(32).toString('base64url'), code_challenge: randomBytes(32).toString('base64url'),
        code_challenge_method: 'S256', prompt: 'select_account'
      });
      return { url: 'https://accounts.google.com/o/oauth2/v2/auth?' + params, state, cookie: 'synthetic-private-mesh-browser-' + state };
    },
    async complete() {
      return { cookie: 'synthetic-private-mesh-user-' + selected, identity: { _id: 'user/console/~oidc:' + selected, name: 'Browser Google user', email: selected + '@gmail.com', emailVerified: true } };
    }
  };
  platform = createRemotePlatform({
    publicUrl: origin, meshBaseUrl: 'http://127.0.0.1:39999/console/', runtimeDirectory: folder,
    googleClientId: clientId, googleMesh,
    meshFactory: ctx => ({ connect: async () => ({ _id: ctx.userId }), listDevices: async () => [], close() {} })
  });
  server.on('request', (req, res) => {
    if (req.url.startsWith('/login/google')) observed.push({ method: req.method, origin: req.headers.origin || null });
    platform.app(req, res);
  });
  t.after(async () => {
    await browser?.close();
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    await platform?.close();
    rmSync(folder, { recursive: true, force: true });
  });
  browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ serviceWorkers: 'block' });
  const page = await context.newPage();
  // CDP intercepts the redirected navigation itself; Playwright route handlers only
  // see the first URL in this form POST redirect chain. No Google traffic leaves the fixture.
  const cdp = await context.newCDPSession(page);
  await cdp.send('Fetch.enable', {patterns:[{urlPattern:'https://accounts.google.com/*',requestStage:'Request'}]});
  cdp.on('Fetch.requestPaused', async event => {
    const request = new URL(event.request.url);
    assert.equal(request.origin, 'https://accounts.google.com');
    assert.equal(request.pathname, '/o/oauth2/v2/auth');
    assert.equal(request.searchParams.get('prompt'), 'select_account');
    const target = origin + '/console/auth-oidc-callback?' + new URLSearchParams({state:request.searchParams.get('state'),code:'synthetic-browser-code'});
    const html = '<!doctype html><title>Synthetic Google account chooser</title><a id="choose" href="' + target.replace(/&/g,'&amp;') + '">Use selected test account</a>';
    await cdp.send('Fetch.fulfillRequest', {requestId:event.requestId,responseCode:200,responseHeaders:[{name:'Content-Type',value:'text/html'}],body:Buffer.from(html).toString('base64')});
  });
  const diagnostics = [];
  page.on('console', message => { if(message.type()==='error') diagnostics.push(message.text()); });
  page.on('requestfailed', request => diagnostics.push({path:new URL(request.url()).origin+new URL(request.url()).pathname,error:request.failure()}));
  await page.goto(origin + '/login');
  await page.getByRole('button', { name: 'Continue with Google', exact: true }).click();
  await page.waitForURL(url => url.origin === 'https://accounts.google.com' && url.pathname === '/o/oauth2/v2/auth', {timeout:8000}).catch(error => { t.diagnostic(JSON.stringify({page:page.url().split('?')[0],observed,diagnostics})); throw error; });
  assert.equal(new URL(page.url()).origin, 'https://accounts.google.com');
  await page.locator('#choose').click();
  await page.waitForURL(origin + '/');
  await page.locator('#accountEmail').filter({ hasText: selected + '@gmail.com' }).waitFor();
  assert.doesNotMatch(await page.content(), /Set up your authenticator/);
  const first = await (await context.request.get(origin + '/api/me')).json();
  assert.equal(first.userId, 'user/console/~oidc:' + selected);
  const stale = await context.newPage();
  await stale.goto(origin + '/');
  await stale.locator('#accountEmail').filter({ hasText: selected + '@gmail.com' }).waitFor();

  selected = '109876543210987654321';
  await page.getByRole('button', { name: 'Switch / add account', exact: true }).click();
  await page.getByRole('button', { name: 'Continue with Google', exact: true }).click();
  await page.waitForURL(url => url.origin === 'https://accounts.google.com' && url.pathname === '/o/oauth2/v2/auth', {timeout:8000}).catch(error => { t.diagnostic(JSON.stringify({page:page.url().split('?')[0],observed,diagnostics})); throw error; });
  await page.locator('#choose').click();
  await page.waitForURL(origin + '/');
  await page.locator('#accountEmail').filter({ hasText: selected + '@gmail.com' }).waitFor();
  const second = await (await context.request.get(origin + '/api/me')).json();
  assert.equal(second.userId, 'user/console/~oidc:' + selected);
  assert.notEqual(second.sessionId, first.sessionId);
  const staleRead = await context.request.get(origin + '/api/devices', { headers: { 'X-Abit-Session': first.sessionId } });
  assert.equal(staleRead.status(), 401);
  await stale.locator('#refreshButton').click();
  await stale.locator('#accountName').filter({ hasText: 'Sign-in required' }).waitFor();
  const browserCookies = await context.cookies(origin);
  assert.ok(browserCookies.some(item => item.name === 'abit_remote_session' && item.httpOnly && item.sameSite === 'Lax'));
  assert.ok(!browserCookies.some(item => item.name === 'xid' || item.name === 'xid.sig' || item.value.includes('synthetic-private-mesh')));
  assert.deepEqual(observed, [{ method: 'POST', origin }, { method: 'POST', origin }]);
});


test('native Chromium AD form preserves Origin, skips app MFA and switches immutable work accounts', {
  timeout: 60000,
  skip: browserAvailable ? false : 'Pinned Chromium is not installed; run with PLAYWRIGHT_BROWSERS_PATH.'
}, async t => {
  // The credential and directory boundaries are explicit fixtures. This verifies
  // real browser form/cookie navigation without claiming a live AD password test.
  const folder=mkdtempSync(join(tmpdir(),'abit-ad-browser-')),server=createServer();
  let platform,browser;
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const origin='http://127.0.0.1:'+server.address().port;
  const domainSid='S-1-5-21-111-222-333';
  const ad={
    realm:'ABITCONS.COM',upnSuffix:'abitcons.com',dcHostname:'devserver16.abitcons.com',
    searchBase:'DC=abitcons,DC=com',domainSid,netbiosDomain:'ABITCONSULTING',
    requiredGroupSids:[domainSid+'-513']
  };
  const accounts=new Map([
    ['jam.kamran@abitcons.com',domainSid+'-1001'],
    ['jamal.nasir@abitcons.com',domainSid+'-1002']
  ]);
  const observed=[],authenticated=[];
  const auth=createRemoteAuth({
    dbPath:join(folder,'auth.sqlite'),keyFile:join(folder,'auth.key'),publicUrl:origin,
    meshBaseUrl:'http://127.0.0.1:39999/console/',ad,
    staffSignInEnabled:true,
    portalPassword:async(_req,res,user,password)=>{
      assert.equal(user,'staff@example.test');
      assert.equal(password,PASSWORD);
      return res.redirect(303,'/staff/workspace');
    },
    adStatusCheck:async({sid})=>({allowed:[...accounts.values()].includes(sid)}),
    loginMesh:async({username,password,token})=>{
      const upn=username.toLowerCase(),sid=accounts.get(upn);
      assert.equal(password,PASSWORD);assert.equal(token,undefined);assert.ok(sid);
      authenticated.push(upn);
      return {cookie:'synthetic-ad-native-cookie-'+sid,identity:{
        _id:'user/console/~ad:'+sid,name:upn.split('@')[0],email:upn
      }};
    }
  });
  platform=createRemotePlatform({
    publicUrl:origin,meshBaseUrl:'http://127.0.0.1:39999/console/',runtimeDirectory:folder,ad,auth,
    meshFactory:ctx=>({connect:async()=>({_id:ctx.userId}),listDevices:async()=>[],close(){}})
  });
  server.on('request',(req,res)=>{
    if(req.method==='POST'&&new URL(req.url,origin).pathname==='/login'){
      observed.push({method:req.method,origin:req.headers.origin??null});
    }
    platform.app(req,res);
  });
  t.after(async()=>{
    await browser?.close();server.closeAllConnections();
    await new Promise(resolve=>server.close(resolve));await platform?.close();
    rmSync(folder,{recursive:true,force:true});
  });
  browser=await chromium.launch({headless:true});
  const context=await browser.newContext({serviceWorkers:'block'}),page=await context.newPage();
  async function submit(username){
    assert.equal(await page.locator('#token').count(),0);
    assert.equal(await page.getByRole('button',{name:'Continue with Google',exact:true}).count(),0);
    await page.locator('#username').fill(username);await page.locator('#password').fill(PASSWORD);
    const [response]=await Promise.all([
      page.waitForResponse(value=>value.request().method()==='POST'&&new URL(value.url()).pathname==='/login'),
      page.locator('form[action="/login"] button[type="submit"]').click()
    ]);
    assert.equal(response.status(),303);assert.equal(response.request().headers().origin,origin);
    assert.equal(response.headers().location,'/');
    await page.waitForURL(origin+'/');
    await page.locator('#accountEmail').filter({hasText:username.toLowerCase()}).waitFor();
    assert.doesNotMatch(await page.content(),/Set up your authenticator/);
    return (await context.request.get(origin+'/api/me')).json();
  }
  const loginPage=await page.goto(origin+'/login');
  assert.equal(loginPage.headers()['referrer-policy'],'same-origin');
  const first=await submit('JAM.KAMRAN@ABITCONS.COM');
  assert.equal(first.userId,'user/console/~ad:'+domainSid+'-1001');
  await page.getByRole('button',{name:'Switch / add account',exact:true}).click();
  const second=await submit('jamal.nasir@abitcons.com');
  assert.equal(second.userId,'user/console/~ad:'+domainSid+'-1002');
  assert.notEqual(second.sessionId,first.sessionId);
  assert.equal((await context.request.get(origin+'/api/devices',{headers:{'X-Abit-Session':first.sessionId}})).status(),401);
  assert.deepEqual(authenticated,['jam.kamran@abitcons.com','jamal.nasir@abitcons.com']);
  assert.deepEqual(observed,[{method:'POST',origin},{method:'POST',origin}]);
  const cookies=await context.cookies(origin);
  assert.ok(cookies.some(item=>item.name==='abit_remote_session'&&item.httpOnly&&item.sameSite==='Lax'));
  assert.ok(!cookies.some(item=>item.name==='xid'||item.name==='xid.sig'||item.value.includes('synthetic-ad-native-cookie')));
  // A previous AD session must not trigger the 409 guard at the staff login boundary.
  await page.getByRole('button',{name:'Switch / add account',exact:true}).click();
  await page.waitForURL(origin+'/login');
  assert.equal((await context.request.get(origin+'/api/me')).status(),401);
  await page.fill('#username','staff@example.test');
  await page.fill('#password',PASSWORD);
  const [handoff]=await Promise.all([
    page.waitForResponse(r=>r.request().method()==='POST'&&r.url()===origin+'/login',{timeout:5000}),
    page.click('form[action="/login"] button[type="submit"]')
  ]);
  assert.equal(handoff.status(),303);
  assert.equal(handoff.headers().location,'/staff/workspace');
});

test('staff sign out and switch return directly to login and invalidate the previous session', {
  timeout:30000, skip:!browserAvailable
},async t=>{
  const folder=mkdtempSync(join(tmpdir(),'abit-staff-browser-'));
  const {execFileSync}=await import('node:child_process');
  const {readFileSync}=await import('node:fs');
  const https=await import('node:https');
  const key=join(folder,'test.key'),cert=join(folder,'test.crt');
  execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-keyout',key,'-out',cert],{stdio:'ignore'});
  const server=https.createServer({key:readFileSync(key),cert:readFileSync(cert)});
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const origin='https://127.0.0.1:'+server.address().port;
  const ad={realm:'ABITCONS.COM',upnSuffix:'abitcons.com',dcHostname:'devserver16.abitcons.com',
    searchBase:'DC=abitcons,DC=com',domainSid:'S-1-5-21-111-222-333',netbiosDomain:'ABITCONSULTING',
    requiredGroupSids:['S-1-5-21-111-222-333-513']};
  const platform=createRemotePlatform({publicUrl:origin,runtimeDirectory:folder,ad,
    enableAttendedSupport:true,attendedOperators:['user/console/test'],
    staffOAuth:{provider:{async revoke(){},async passwordLogin(user,password){
      assert.equal(password,PASSWORD);
      return {proof:{user,attended:true,expiresAt:Date.now()+60000},tokens:{sid:'fixture'}};
    }}}});
  server.on('request',platform.app);
  const browser=await chromium.launch({headless:true});
  t.after(async()=>{
    await browser.close();
    server.closeAllConnections();
    await new Promise(resolve=>server.close(resolve));
    await platform.close();
    rmSync(folder,{recursive:true,force:true});
  });
  const page=await browser.newPage({ignoreHTTPSErrors:true});
  page.setDefaultTimeout(4500);
  const logout=[];
  page.on('response',response=>{
    if(response.url()===origin+'/staff/logout')logout.push([response.request().method(),response.status(),response.headers().location]);
  });
  await page.goto(origin+'/login');
  for(const [user,action,attended] of [['first','Switch / add account'],['second','Sign out'],['third','Sign out',true]]){
    await page.fill('#username',user+'@example.test');
    await page.fill('#password',PASSWORD);
    await page.click('form[action="/login"] button[type="submit"]');
    await page.waitForURL(origin+'/staff/workspace');
    await page.getByText(user+'@example.test',{exact:true}).waitFor({state:'attached'});
    if(attended)await page.goto(origin+'/staff/attended');
    await page.getByRole('button',{name:action,exact:true}).click();
    await page.waitForURL(origin+'/login');
    assert.deepEqual(logout.splice(0),[['POST',303,'/login']]);
    assert.equal((await page.context().cookies(origin+'/staff/workspace')).some(c=>c.name==='__Secure-abit_staff_session'),false);
    await page.goto(origin+'/staff/workspace');
    assert.equal(page.url(),origin+'/login');
  }
  await page.goto(origin+'/staff/attended');
  await page.waitForURL(origin+'/login?returnTo=%2Fattended');
  await page.fill('#username','again@example.test');
  await page.fill('#password',PASSWORD);
  await page.click('form[action="/login"] button[type="submit"]');
  await page.waitForURL(origin+'/staff/attended');
  await page.waitForSelector('#request[data-ready="yes"]');
  await page.context().clearCookies();
  await page.fill('#id','123456789');
  await page.click('#send');
  await page.waitForURL(origin+'/login?returnTo=%2Fattended');
  assert.ok(await page.isVisible('#username'));
});
