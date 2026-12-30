import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile, access } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { chromium } from 'playwright';
import { renderDeviceConnect } from '../src/abit-remote-connect.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const me = { userId: 'user/test/operator', displayName: 'QA Operator', email: 'operator@example.invalid', csrf: 'fixture-csrf-not-a-real-token', version: '0.1.0-candidate', monthlyToolCallLimit: null };
const at = '2026-12-14T09:40:00.000Z';
const devices = [
  { deviceId: 'node/test/windows-qa', name: 'WINDOWS-QA-01', groupId: 'mesh/test/qa', os: 'Windows Server 2022', online: true, lastSeen: at, agent: { id: 4, version: 1 }, capabilities: { commands: true, files: true, nativeDesktop: 'Check session availability in remote console', browser: 'Requires ABiT browser helper on selected device' } },
  { deviceId: 'node/test/linux-qa', name: 'LINUX-QA-01', groupId: 'mesh/test/qa', os: 'Ubuntu 24.04 LTS', online: true, lastSeen: at, agent: { id: 6, version: 1 }, capabilities: { commands: true, files: true, nativeDesktop: 'Check session availability in remote console', browser: 'Requires ABiT browser helper on selected device' } },
  { deviceId: 'node/test/archive', name: 'ARCHIVE-QA', groupId: 'mesh/test/qa', os: 'Windows 11', online: false, lastSeen: '2026-12-13T10:15:00.000Z', agent: null, capabilities: { commands: false, files: false, nativeDesktop: 'Check session availability in remote console', browser: 'Requires ABiT browser helper on selected device' } }
];
const clone = value => JSON.parse(JSON.stringify(value));
const fixtureJob = (overrides = {}) => ({ jobId: 'job-fixture-1', deviceId: devices[0].deviceId, requestId: 'fixture-request-1', kind: 'command', label: 'Fixture connectivity check', state: 'running', createdAt: at, startedAt: at, finishedAt: null, updatedAt: at, expiresAt: '2026-12-14T09:41:00.000Z', terminal: false, reconciliationRequired: false, ...overrides });
let browser, server, base;
before(async () => {
  const [html, js, connectJs, logo] = await Promise.all([
    readFile(path.join(root, 'src/abit-remote-ui.html')),
    readFile(path.join(root, 'src/abit-remote-ui.js')),
    readFile(path.join(root, 'src/abit-remote-connect.js')),
    readFile(path.join(root, 'src/abit-remote-ar.png'))
  ]);
  server = createServer((req, res) => {
    if (req.url === '/connect') {
      res.setHeader('Content-Type','text/html; charset=utf-8');
      res.end(renderDeviceConnect({publicUrl:'https://mcp.example.test',principal:me,enabled:true,linuxEnabled:true,googleEnabled:true}));
    } else if (req.url === '/assets/ar-logo.png') {
      res.setHeader('Content-Type','image/png');res.end(logo);
    } else if (req.url === '/assets/connect.js') {
      res.setHeader('Content-Type','text/javascript; charset=utf-8');res.end(connectJs);
    } else if (req.url === '/' || req.url === '/assets/app.js') {
      res.setHeader('Content-Type', req.url === '/' ? 'text/html; charset=utf-8' : 'text/javascript; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.end(req.url === '/' ? html : js);
    } else {
      // This server never executes operations. Every API used below is intercepted by Playwright.
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Fixture route missing' }));
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  base = 'http://127.0.0.1:' + server.address().port;
  browser = await chromium.launch({ headless: true });
});
after(async () => {
  await browser?.close();
  if (server) { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
});
async function scenario(t, options = {}) {
  const context = await browser.newContext({ viewport: options.viewport || { width: 1440, height: 960 }, colorScheme: 'light' });
  t.after(() => context.close());
  const page = await context.newPage();
  const fixture = {
    devices: clone(options.devices ?? devices), jobs: clone(options.jobs ?? []), audit: clone(options.audit ?? []),
    me: {...clone(me),...options.me}, overrides: new Map(), requests: [], errors: []
  };
  page.on('pageerror', error => fixture.errors.push(error.message));
  await context.route('**/*', async route => {
    const request = route.request(), url = new URL(request.url());
    if (url.origin !== base) return route.abort();
    if (!url.pathname.startsWith('/api/')) return route.continue();
    const entry = { method: request.method(), path: url.pathname, headers: request.headers(), body: request.postData() ? request.postDataJSON() : null };
    fixture.requests.push(entry);
    const override = fixture.overrides.get(entry.method + ' ' + entry.path);
    let result;
    if (override) result = await override(entry, fixture);
    else if (entry.path === '/api/me') result = { body: fixture.me };
    else if (entry.path === '/api/devices') result = { body: fixture.devices };
    else if (entry.path === '/api/jobs') result = { body: fixture.jobs };
    else if (entry.path === '/api/audit') result = { body: fixture.audit };
    else if (entry.method === 'GET' && entry.path.startsWith('/api/jobs/')) {
      const id = decodeURIComponent(entry.path.slice('/api/jobs/'.length));
      const job = fixture.jobs.find(item => item.jobId === id);
      result = job ? { body: job } : { status: 404, body: { error: { message: 'Fixture job not found' } } };
    } else result = { status: 404, body: { error: 'Unexpected fixture API request' } };
    await route.fulfill({ status: result.status || 200, contentType: result.contentType || 'application/json', body: result.raw ?? JSON.stringify(result.body) });
  });
  if (options.clock) await page.clock.install({ time: new Date(at) });
  await page.goto(base);
  await page.waitForFunction(() => document.getElementById('accountName').textContent === 'QA Operator');
  await page.waitForFunction(() => document.getElementById('metricTotal').textContent !== '—');
  return { page, context, fixture };
}
async function waitText(page, id, value) {
  await page.waitForFunction(({ id, value }) => document.getElementById(id).textContent.includes(value), { id, value });
}
async function assertFits(page) {
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), true, 'Page must not overflow horizontally');
}
test('desktop inventory, truthful counts, filters and local theme render without external requests', async t => {
  const { page, fixture } = await scenario(t);
  assert.equal(await page.locator('#metricTotal').textContent(), '3');
  assert.equal(await page.locator('.brand-mark').evaluate(image => image.complete && image.naturalWidth > 0), true, 'The AR mark must load from the local asset route');
  assert.equal(await page.locator('#metricOnline').textContent(), '2');
  assert.equal(await page.locator('#metricOffline').textContent(), '1');
  assert.equal(await page.locator('#accountEmail').textContent(), me.email);
  assert.match(await page.locator('#limitLabel').textContent(), /No monthly call cap/);
  assert.equal(await page.locator('#deviceRows tr').count(), 3);
  assert.equal(await page.locator('#deviceRows tr').nth(2).locator('[data-action="command"]').isDisabled(), true);
  assert.equal(await page.locator('#addDeviceButton').getAttribute('href'), '/connect');
  assert.equal(fixture.requests.filter(item => ['/api/jobs', '/api/audit'].includes(item.path)).length, 0);
  await page.locator('#deviceFilter').selectOption('online');
  assert.equal(await page.locator('#deviceRows tr').count(), 2);
  await page.locator('#deviceFilter').selectOption('all');
  await page.locator('#cardLayout').click();
  await page.locator('#deviceCards').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#deviceCards article').count(), 3);
  assert.equal(await page.locator('#deviceCards').getByText('Browser', { exact: true }).count(), 0);
  await assertFits(page);
  const proof = path.join(root, '.runtime', 'abit-dashboard-proof.png');
  await access(path.dirname(proof));
  await page.screenshot({ path: proof, fullPage: true });
  t.diagnostic('Synthetic fixture screenshot: ' + proof);
  await page.locator('#themeButton').click();
  assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');
  assert.deepEqual(fixture.errors, []);
});
test('device label dialog edits only the exact selected device and searches its saved alias', async t => {
  const {page,fixture}=await scenario(t);
  const original=fixture.devices[0],alias='qa.example.test:3389',name='Warehouse QA';
  const references=['warehouse.example.test','192.0.2.10','receiving'];
  fixture.overrides.set('PUT /api/devices/label',entry=>{
    assert.equal(entry.headers['x-csrf-token'],me.csrf);
    assert.deepEqual(entry.body,{device_id:original.deviceId,display_name:name,endpoint_alias:alias,lookup_references:references});
    const device={...original,name,displayName:name,endpointAlias:alias,lookupReferences:references,agentName:original.name};
    fixture.devices[0]=device;
    return {body:device};
  });
  await page.getByRole('button',{name:'Edit label for WINDOWS-QA-01'}).click();
  await waitText(page,'deviceLabelTarget',original.deviceId);
  await page.getByLabel('Friendly name (optional)').fill(name);
  await page.getByLabel('Endpoint alias (optional)').fill(alias);
  await page.getByLabel('Extra lookup references (optional)').fill(references.join('\n'));
  await page.getByRole('button',{name:'Save label'}).click();
  await page.locator('#deviceRows').getByText(name,{exact:true}).waitFor();
  assert.equal(await page.getByRole('columnheader',{name:'Friendly Name'}).count(),1);
  assert.equal(await page.locator('#deviceRows tr').first().locator('[data-field="name"]').textContent(),original.name);
  assert.equal(await page.locator('#deviceRows tr').first().locator('[data-field="friendly-name"]').textContent(),name);
  await page.locator('#deviceSearch').fill(name);
  assert.equal(await page.locator('#deviceRows tr').count(),1);
  await page.locator('#deviceSearch').fill(original.name);
  assert.equal(await page.locator('#deviceRows tr').count(),1);
  await page.locator('#deviceSearch').fill(references[1]);
  assert.equal(await page.locator('#deviceRows tr').count(),1);
  assert.equal(await page.locator('#deviceRows tr [data-field="endpoint-alias"]').textContent(),alias+' (+3)');
  assert.equal(fixture.requests.filter(item=>item.method==='PUT').length,1);
  assert.deepEqual(fixture.errors,[]);
});
test('mobile empty states are honest and all navigation stays within the viewport', async t => {
  const { page, fixture } = await scenario(t, { viewport: { width: 375, height: 812 }, devices: [] });
  assert.equal(await page.locator('#metricTotal').textContent(), '0');
  await waitText(page, 'devicesEmpty', 'No devices yet');
  assert.equal(await page.locator('#emptyAddDevice').isVisible(), true);
  await assertFits(page);
  await page.locator('.nav [data-view="jobs"]').click();
  await waitText(page, 'jobsEmpty', 'No jobs yet');
  await page.locator('#jobsEmpty').waitFor({ state: 'visible' });
  await assertFits(page);
  await page.locator('.nav [data-view="audit"]').click();
  await page.locator('#auditEmpty').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#auditCount').textContent(), '0');
  await page.setViewportSize({ width: 320, height: 700 });
  await assertFits(page);
  assert.equal(await page.evaluate(() => {
    const brand = document.querySelector('.brand').getBoundingClientRect();
    const account = document.querySelector('.account').getBoundingClientRect();
    return brand.bottom <= account.top || brand.right <= account.left;
  }), true, 'Account identity must not overlap the brand on small screens');
  assert.deepEqual(fixture.errors, []);
});
test('external labels are text and JSON failures remain visible while preserving loaded inventory', async t => {
  const dangerous = '<img src=x onerror="window.fixtureUnsafe=true">';
  const { page, fixture } = await scenario(t, { devices: [{ ...devices[0], name: dangerous }] });
  assert.equal(await page.locator('#deviceRows [data-field="name"]').textContent(), dangerous);
  assert.equal(await page.locator('#deviceRows img').count(), 0);
  assert.equal(await page.evaluate(() => window.fixtureUnsafe), undefined);
  fixture.overrides.set('GET /api/devices', () => ({ status: 502, body: { error: { message: 'Inventory provider unavailable.' } } }));
  await page.locator('#refreshButton').click();
  await waitText(page, 'noticeText', 'Inventory provider unavailable.');
  assert.equal(await page.locator('#metricTotal').textContent(), '1');
  assert.match(await page.locator('#noticeText').textContent(), /last loaded information/);
  fixture.overrides.set('GET /api/devices', () => ({ contentType: 'application/json', raw: '{incomplete' }));
  await page.locator('#refreshButton').click();
  await waitText(page, 'noticeText', 'incomplete response');
  assert.deepEqual(fixture.errors, []);
});

test('command dialog retains keyboard focus and submits the selected device with CSRF and a request ID', async t => {
  const { page, fixture } = await scenario(t);
  fixture.overrides.set('POST /api/jobs', entry => {
    const job = fixtureJob({ deviceId: entry.body.device_id, requestId: entry.body.request_id, label: entry.body.label, state: 'completed', terminal: true, finishedAt: at, result: { status: 'completed', code: 'COMPLETED', exitCode: 0, output: '<fixture output>\nUI check only', outputTruncated: true, replayed: false } });
    fixture.jobs.push(job);
    return { status: 201, body: job };
  });
  const trigger = page.locator('#deviceRows tr').first().locator('[data-action="command"]');
  await trigger.click();
  await page.locator('#commandDialog').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#commandDeviceId').textContent(), devices[0].deviceId);
  assert.equal(await page.evaluate(() => document.activeElement.id), 'commandInput');
  for (let n = 0; n < 8; n++) {
    await page.keyboard.press('Tab');
    assert.equal(await page.evaluate(() => document.activeElement.closest('dialog')?.id), 'commandDialog');
  }
  await page.keyboard.press('Escape');
  await page.locator('#commandDialog').waitFor({ state: 'hidden' });
  assert.equal(await trigger.evaluate(node => document.activeElement === node), true);
  await trigger.click();
  await page.locator('#commandLabel').fill('Connectivity UI fixture');
  await page.locator('#commandInput').fill('echo UI fixture only');
  await page.locator('#runCommandButton').click();
  await page.locator('#jobDialog').waitFor({ state: 'visible' });
  await waitText(page, 'jobOutput', '<fixture output>');
  const post = fixture.requests.find(entry => entry.method === 'POST' && entry.path === '/api/jobs');
  assert.ok(post);
  assert.equal(post.body.device_id, devices[0].deviceId);
  assert.equal(post.body.command, 'echo UI fixture only');
  assert.equal(post.body.timeout_ms, 60000);
  assert.equal(post.body.shell, 'auto');
  assert.match(post.body.request_id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  assert.equal(post.headers['x-csrf-token'], me.csrf);
  assert.equal(post.headers.origin, base);
  assert.match(await page.locator('#jobExitCode').textContent(), /Exit code: 0 · COMPLETED/);
  assert.match(await page.locator('#jobOutput').textContent(), /recorded output was truncated/);
  assert.notEqual(await page.locator('#jobCreated').textContent(), 'Not reported');
  assert.equal(await page.locator('#cancelJobButton').isVisible(), false);
  assert.equal(await page.locator('#reconcileJobButton').isVisible(), false);
  assert.equal(fixture.requests.filter(entry => entry.method === 'POST' && entry.path === '/api/jobs').length, 1);
  assert.deepEqual(fixture.errors, []);
});
test('uncertain submission is never retried and reopening preserves its device until existing-job reconciliation', async t => {
  const { page, fixture } = await scenario(t);
  fixture.overrides.set('POST /api/jobs', () => ({ status: 503, body: { error: { message: 'Acceptance could not be confirmed.' } } }));
  await page.locator('#deviceRows tr').first().locator('[data-action="command"]').click();
  await page.locator('#commandInput').fill('echo ambiguous fixture');
  await page.locator('#runCommandButton').click();
  await waitText(page, 'commandError', 'may already exist');
  assert.equal(await page.locator('#runCommandButton').isDisabled(), true);
  assert.equal(await page.locator('#commandInput').isDisabled(), true);
  await page.locator('#commandDialog [data-close]').first().click();
  await page.locator('#deviceRows tr').nth(1).locator('[data-action="command"]').click();
  assert.equal(await page.locator('#commandDeviceId').textContent(), devices[0].deviceId);
  await page.locator('#checkJobsButton').click();
  await waitText(page, 'commandError', 'Acceptance remains unconfirmed');
  const post = fixture.requests.find(entry => entry.method === 'POST' && entry.path === '/api/jobs');
  fixture.jobs.push(fixtureJob({ requestId: post.body.request_id, state: 'outcome_unknown', reconciliationRequired: true }));
  await page.locator('#checkJobsButton').click();
  await page.locator('#jobDialog').waitFor({ state: 'visible' });
  await page.locator('#reconcileJobButton').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#cancelJobButton').isVisible(), false);
  fixture.overrides.set('POST /api/jobs/job-fixture-1/reconcile', () => {
    Object.assign(fixture.jobs[0], { state: 'completed', terminal: true, reconciliationRequired: false, finishedAt: at, result: { code: 'COMPLETED', exitCode: 0, output: 'Existing fixture result verified.', replayed: true } });
    return { body: fixture.jobs[0] };
  });
  await page.locator('#reconcileJobButton').click();
  await waitText(page, 'jobOutput', 'Existing fixture result verified.');
  assert.match(await page.locator('#jobSubtitle').textContent(), /Previously recorded/);
  assert.equal(await page.locator('#reconcileJobButton').isVisible(), false);
  assert.equal(fixture.requests.filter(entry => entry.method === 'POST' && entry.path === '/api/jobs').length, 1);
  const reconcile = fixture.requests.find(entry => entry.path.endsWith('/reconcile'));
  assert.equal(reconcile.headers['x-csrf-token'], me.csrf);
  assert.deepEqual(reconcile.body, {});
  assert.deepEqual(fixture.errors, []);
});
test('cancellation is explicit and a mobile job result remains usable', async t => {
  const { page, fixture } = await scenario(t, { viewport: { width: 375, height: 812 }, jobs: [fixtureJob()] });
  await page.locator('.nav [data-view="jobs"]').click();
  await page.locator('#jobRows [data-action="job"]').first().click();
  await page.locator('#cancelJobButton').waitFor({ state: 'visible' });
  fixture.overrides.set('POST /api/jobs/job-fixture-1/cancel', () => {
    fixture.jobs[0].state = 'cancel_requested';
    return { body: fixture.jobs[0] };
  });
  assert.equal(fixture.requests.some(entry => entry.method === 'POST'), false);
  await page.locator('#cancelJobButton').click();
  await waitText(page, 'jobStatus', 'Cancellation requested');
  assert.equal(await page.locator('#cancelJobButton').isVisible(), false);
  await assertFits(page);
  assert.equal(await page.locator('#jobDialog').evaluate(node => node.getBoundingClientRect().width <= window.innerWidth), true);
  assert.equal(fixture.requests.filter(entry => entry.path.endsWith('/cancel')).length, 1);
  assert.deepEqual(fixture.errors, []);
});
test('only the active view is polled and audit uses whitelisted display fields', async t => {
  const { page, fixture } = await scenario(t, { clock: true, audit: [{ seq: 9, at, event: 'job.completed', deviceId: devices[0].deviceId, jobId: 'job-fixture-1', detail: { label: 'Fixture verification', state: 'completed', meshCookie: 'DO-NOT-RENDER-THIS-FIXTURE' } }] });
  await page.locator('.nav [data-view="audit"]').click();
  await waitText(page, 'auditCount', '1');
  const deviceCount = fixture.requests.filter(entry => entry.path === '/api/devices').length;
  const auditCount = fixture.requests.filter(entry => entry.path === '/api/audit').length;
  await page.clock.runFor(15010);
  await page.waitForFunction(() => document.getElementById('refreshButton').disabled === false);
  assert.equal(fixture.requests.filter(entry => entry.path === '/api/devices').length, deviceCount);
  assert.equal(fixture.requests.filter(entry => entry.path === '/api/audit').length, auditCount + 1);
  assert.equal(fixture.requests.filter(entry => entry.path === '/api/jobs').length, 0);
  assert.match(await page.locator('#auditRows').textContent(), /Fixture verification/);
  assert.doesNotMatch(await page.locator('body').textContent(), /DO-NOT-RENDER-THIS-FIXTURE/);
  assert.deepEqual(fixture.errors, []);
});
test('session expiry shows sign-in and removes actionable stale inventory', async t => {
  const { page, fixture } = await scenario(t);
  fixture.overrides.set('GET /api/devices', () => ({ status: 401, body: { error: { message: 'Session expired' } } }));
  await page.locator('#refreshButton').click();
  await page.locator('#noticeLink').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#accountName').textContent(), 'Sign-in required');
  assert.equal(await page.locator('#deviceTablePanel').isVisible(), false);
  assert.equal(await page.locator('#deviceCards').isVisible(), false);
  assert.equal(await page.locator('#signoutButton').isDisabled(), true);
  assert.equal(await page.locator('#metricTotal').textContent(), '—');
  assert.equal(fixture.requests.some(entry => entry.method === 'POST'), false);
  assert.deepEqual(fixture.errors, []);
});

test('server onboarding command copies correctly and remains usable on a narrow screen',async t=>{
  const context=await browser.newContext({viewport:{width:390,height:844},permissions:['clipboard-read','clipboard-write']});
  t.after(()=>context.close());
  const page=await context.newPage(),errors=[],external=[];
  page.on('pageerror',error=>errors.push(error.message));
  await context.route('**/*',route=>{
    if(new URL(route.request().url()).origin!==base){external.push(route.request().url());return route.abort();}
    return route.continue();
  });
  await page.goto(base+'/connect');
  assert.equal(await page.locator('h1').textContent(),'Connect a server');
  assert.equal(await page.locator('.ar-brand-mark').evaluate(image => image.complete && image.naturalWidth > 0),true,'The connection page must load the AR mark');
  const command="irm -ErrorAction Stop 'https://mcp.example.test/install/windows.ps1' | iex";
  assert.equal(await page.locator('#installCommand').inputValue(),command);
  assert.equal(await page.locator('#installCommand').getAttribute('readonly'),'');
  assert.match(await page.locator('.account').textContent(),/operator@example.invalid/);
  await assertFits(page);
  await page.locator('#copyCommand').click();
  assert.equal(await page.evaluate(()=>navigator.clipboard.readText()),command);
  const linuxCommand=await page.locator('#linuxInstallCommand').inputValue();
  assert.match(linuxCommand,/https:\/\/mcp.example.test\/install\/linux.sh/);
  await page.locator('#linuxCopyCommand').click();
  assert.equal(await page.evaluate(()=>navigator.clipboard.readText()),linuxCommand);
  await page.setViewportSize({width:1440,height:960});
  await assertFits(page);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
});

test('shared devices show status without command, edit or console controls in either layout',async t=>{
  const shared={deviceId:'node/test/shared',name:'Company server',online:true,inventoryOnly:true,capabilities:{commands:false,files:false}};
  const {page,fixture}=await scenario(t,{devices:[shared,devices[0]]});
  for(const selector of ['#deviceRows tr','#deviceCards .device-card']){
    if(selector.includes('Cards'))await page.locator('#cardLayout').click();
    const card=page.locator(selector).filter({hasText:'Company server'});
    assert.equal(await card.isVisible(),true);
    assert.match(await card.innerText(),/View only/);
    assert.equal(await card.locator('button:visible,a:visible').count(),0);
    assert.equal(await page.locator(selector).filter({hasText:devices[0].name}).locator('[data-action="command"]').isVisible(),true);
  }
  assert.deepEqual(fixture.errors,[]);
});

test('only central dashboard exposes removal and requires exact device confirmation',async t=>{
 const {page,fixture}=await scenario(t,{me:{canRemove:true}});
 fixture.overrides.set('POST /api/devices/remove',entry=>({body:{deviceId:entry.body.device_id,removed:true}}));
 await page.locator('#deviceRows [data-action="remove"]').first().click();
 await page.locator('#removeConfirmation').fill('wrong');
 assert.equal(await page.locator('#removeSubmit').isDisabled(),true);
 await page.locator('#removeConfirmation').fill('REMOVE '+devices[0].deviceId.slice(-8));
 await page.locator('#removeSubmit').click();
 await page.locator('#removeDialog').waitFor({state:'hidden'});
 const [entry]=fixture.requests.filter(r=>r.path==='/api/devices/remove');
 assert.equal(entry.headers['x-csrf-token'],me.csrf);
 assert.equal(entry.body.device_id,devices[0].deviceId);
 const plain=await scenario(t);
 assert.equal(await plain.page.locator('[data-action="remove"]').count(),0);
});

test('staff dashboard uses the shared controls with session-scoped requests', async t => {
  const { staffWorkspace } = await import('../src/abit-remote-platform.mjs');
  const page = await browser.newPage({viewport:{width:1366,height:720}});
  t.after(() => page.close());
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  const jobs = ['active','pending','expired'].map((state,i) =>
    ({control:i===0,events:[{state,at:Date.now()}]}));
  await page.route('**/assets/staff-ui.js', route =>
    route.fulfill({path:path.join(root,'src/abit-staff-ui.js'),contentType:'text/javascript'}));
  await page.route('**/staff/workspace*', route => route.fulfill({
    contentType:'text/html',headers:{'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'"},
    body:staffWorkspace('operator@example.test',true,new URL(route.request().url()).searchParams.get('view'),jobs,'a'.repeat(43))
  }));
  page.setDefaultTimeout(4000);
  await page.goto(base+'/staff/workspace');
  assert.equal(await page.locator('html').getAttribute('data-theme'),'dark');
  await page.click('#themeButton');
  await page.reload();
  assert.equal(await page.locator('html').getAttribute('data-theme'),'light');
  assert.equal(await page.locator('#deviceRows tr:visible').count(),2);
  await page.selectOption('#deviceFilter','pending');
  await page.click('#cardLayout');
  assert.equal(await page.locator('.device-card:visible').count(),1);
  await page.fill('#deviceSearch','missing');
  assert.ok(await page.isVisible('#noMatches'));
  assert.equal(await page.locator('#addDeviceButton').getAttribute('href'),'/connect');
  assert.ok(await page.isVisible('a[href="/staff/attended"]'));
  await page.click('#addDeviceButton');
  await page.waitForURL(base+'/connect');
  assert.ok(await page.isVisible('#copyCommand'));
  assert.match(await page.locator('main').innerText(),/Mesh Agent service starts automatically/);
  assert.doesNotMatch(await page.locator('main').innerText(),/ChatGPT/);
  await page.goto(base+'/staff/workspace');
  await page.setViewportSize({width:390,height:844});
  for (const view of ['devices','jobs','audit']) {
    await page.click('button[value="'+view+'"]');
    await page.waitForURL('**/workspace?view='+view);
    assert.ok(await page.isVisible('#addDeviceButton'));
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  }
  assert.deepEqual(errors,[]);
});

test('staff company inventory shows online and offline PCs, safe labels and no private controls',async t=>{
  const {staffWorkspace}=await import('../src/abit-remote-platform.mjs');
  const page=await browser.newPage();
  t.after(()=>page.close());
  const devices=[{name:'PC Alpha',online:true},{name:'PC <Beta>',online:false}];
  await page.route('**/assets/staff-ui.js',r=>r.fulfill({path:path.join(root,'src/abit-staff-ui.js'),contentType:'text/javascript'}));
  await page.route('**/staff/workspace',r=>r.fulfill({contentType:'text/html',body:staffWorkspace('operator@example.test',true,'devices',[],'a'.repeat(43),devices)}));
  await page.goto(base+'/staff/workspace');
  page.setDefaultTimeout(3500);
  assert.equal(await page.locator('#deviceRows tr:visible').count(),2);
  assert.deepEqual(await page.locator('.metric-value').allTextContents(),['2','1','1']);
  await page.selectOption('#deviceFilter','offline');
  await page.click('#cardLayout');
  assert.equal(await page.locator('.device-card:visible').count(),1);
  assert.equal(await page.locator('.device-card:visible h3').textContent(),'PC <Beta>');
  await page.fill('#deviceSearch','Alpha');
  assert.ok(await page.isVisible('#noMatches'));
  assert.doesNotMatch(await page.locator('body').innerText(),/Run command|Open remote console|Remove device/);
  await page.setViewportSize({width:390,height:844});
  await assertFits(page);
});
