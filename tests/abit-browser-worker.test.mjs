import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import { pathToFileURL } from 'node:url';

const { BrowserWorker, startBrowserBroker, runBrowserWorkerCli } = await import(process.env.ABIT_BROWSER_MODULE_PATH ? pathToFileURL(process.env.ABIT_BROWSER_MODULE_PATH).href : new URL('../src/abit-browser-worker.mjs', import.meta.url).href);
const scope = { clientId: 'local-fixture', environmentId: 'development', accountId: 'fixture-owner' };
const runtimeRoot = path.resolve(process.env.ABIT_TEST_RUNTIME_ROOT || path.join(process.cwd(), '.runtime', 'temp'));
const cleanups = new Map();
const cleanup = (root, fn) => cleanups.get(root).push(fn);
const html = `<!doctype html><html><head><meta charset="utf-8"><title>ABiT Local Browser Proof</title><style>body{font:18px system-ui;margin:32px;background:#f5f7fb;color:#15304a}main{padding:24px;background:white;border:1px solid #ccd4de;max-width:780px}label{display:block;margin:16px 0 6px}input,select,button{font:inherit;padding:8px}button{background:#175cd3;color:white;border:0;border-radius:4px;margin:20px 0}output{display:block;padding:16px;background:#e8f4eb}.tall{height:1100px}</style></head><body><main><h1>ABiT Browser Worker</h1><p>Local fixture only — no client or SAP records.</p><label for="customer">Customer name</label><input id="customer" name="customer"><label for="password">Password</label><input id="password" name="password" type="password"><label for="warehouse">Warehouse</label><select id="warehouse"><option value="">Choose</option><option value="D01">Development warehouse</option><option value="D02">Second warehouse</option></select><button id="save">Save fixture</button><output id="result">No fixture action yet</output><div class="tall"></div><button id="bottom">Bottom control</button></main><script>document.querySelector('#save').addEventListener('click',()=>{document.querySelector('#result').textContent='Saved '+document.querySelector('#customer').value+' at '+document.querySelector('#warehouse').value;console.error('Fixture browser error for evidence');console.warn('password='+document.querySelector('#password').value);fetch('/missing?access_token=fixture-url-secret').catch(()=>{});});</script></body></html>`;

async function fixture(t) {
  await fs.mkdir(runtimeRoot, { recursive: true });
  const root = await fs.mkdtemp(path.join(runtimeRoot, 'abit-browser-'));
  cleanups.set(root, []);
  t.after(async () => { for (const fn of cleanups.get(root).reverse()) await fn(); cleanups.delete(root); await fs.rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 250 }); });
  return root;
}
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

test('scope, protocols and native-tab attachment fail closed before launching a browser', async (t) => {
  const worker = new BrowserWorker({ rootDirectory: await fixture(t) });
  await assert.rejects(worker.dispatch({ action: 'open', url: 'http://127.0.0.1/' }), { code: 'SCOPE_REQUIRED' });
  await assert.rejects(worker.dispatch({ action: 'open', scope, url: 'file:///C:/Windows/win.ini' }), { code: 'INVALID_URL' });
  await assert.rejects(worker.dispatch({ action: 'open', scope, url: 'javascript:alert(1)' }), { code: 'INVALID_URL' });
  await assert.rejects(worker.dispatch({ action: 'attach', scope }), { code: 'ATTACH_UNSUPPORTED' });
  await assert.rejects(worker.dispatch({ action: 'click', scope, sessionId: 'missing', x: 20, y: 20 }), { code: 'COORDINATES_UNSUPPORTED' });
});

test('real local Chromium workflow, scoped sessions, evidence and serialized actions', { timeout: 120000 }, async (t) => {
  const root = await fixture(t);
  const web = http.createServer((request, response) => {
    if (request.url.startsWith('/missing')) { response.writeHead(404, { 'content-type': 'text/plain' }); response.end('fixture missing route'); return; }
    response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); response.end(html);
  });
  await new Promise((resolve) => web.listen(0, '127.0.0.1', resolve));
  cleanup(root, async () => { await new Promise((resolve) => { web.close(resolve); web.closeAllConnections(); }); });
  const url = `http://127.0.0.1:${web.address().port}/`;
  const worker = new BrowserWorker({ rootDirectory: root });
  cleanup(root, async () => { await worker.closeAll(); });
  const session = await worker.dispatch({ action: 'open', scope, name: 'local-proof', url });
  assert.match(session.sessionId, /^[0-9a-f-]{36}$/);
  const call = (action, properties = {}) => worker.dispatch({ action, scope, sessionId: session.sessionId, ...properties });
  const snapshot = await call('snapshot');
  assert.equal(snapshot.title, 'ABiT Local Browser Proof');
  const named = (name) => { const found = snapshot.elements.find((element) => element.name === name); assert.ok(found, `Expected visible element ${name}`); return found.ref; };
  const customer = named('Customer name');
  const password = named('Password');
  const warehouse = named('Warehouse');
  const save = named('Save fixture');
  await Promise.all([call('fill', { ref: customer, value: 'First value' }), call('fill', { ref: customer, value: 'ABiT verified' })]);
  await call('fill', { ref: password, value: 'Fixture-Only-Secret-928' });
  await call('select', { ref: warehouse, value: 'D01' });
  await assert.rejects(call('select', { ref: warehouse, value: 'UNOBSERVED' }), { code: 'SELECT_VALUE_UNOBSERVED' });
  await call('click', { ref: save });
  await call('wait_for', { text: 'Saved ABiT verified at D01', exact: true });
  const after = await call('snapshot');
  assert.match(after.text, /Saved ABiT verified at D01/);
  assert.ok(!JSON.stringify(after).includes('Fixture-Only-Secret-928'));
  const screenshot = await call('screenshot');
  const bytes = Buffer.from(screenshot.screenshot.data, 'base64');
  assert.equal(screenshot.screenshot.mimeType, 'image/jpeg');
  assert.equal(bytes[0], 0xff); assert.equal(bytes[1], 0xd8);
  assert.ok(bytes.length > 5000 && bytes.length <= 524288);
  let diagnostics;
  for (let attempt = 0; attempt < 20; attempt++) { diagnostics = await call('diagnostics'); if (diagnostics.logs.some((entry) => entry.type === 'http_error')) break; await delay(50); }
  assert.ok(diagnostics.logs.some((entry) => entry.type === 'console' && entry.text.includes('Fixture browser error')));
  assert.ok(diagnostics.logs.some((entry) => entry.type === 'http_error' && entry.status === 404));
  assert.ok(!JSON.stringify(diagnostics).includes('Fixture-Only-Secret-928'));
  assert.ok(!JSON.stringify(diagnostics).includes('fixture-url-secret'));
  await assert.rejects(worker.dispatch({ action: 'snapshot', sessionId: session.sessionId, scope: { ...scope, accountId: 'different-account' } }), { code: 'SCOPE_MISMATCH' });
  await assert.rejects(worker.dispatch({ action: 'open', scope, name: 'local-proof', url }), { code: 'SESSION_IN_USE' });
  const otherScope = { ...scope, accountId: 'separate-account' };
  const other = await worker.dispatch({ action: 'open', scope: otherScope, name: 'local-proof', url });
  assert.notEqual(other.sessionId, session.sessionId);
  assert.equal((await worker.dispatch({ action: 'list', scope })).sessions.length, 1);
  assert.equal((await worker.dispatch({ action: 'list', scope: otherScope })).sessions.length, 1);
  await call('scroll', { snapshotId: after.snapshotId, dy: 650 });
  await call('navigate', { url });
  await assert.rejects(call('click', { ref: save }), { code: 'REF_REQUIRED' });
  if (process.env.ABIT_BROWSER_KEEP_ARTIFACTS === '1') {
    await fs.writeFile(path.join(runtimeRoot, 'abit-browser-proof.jpg'), bytes);
    await fs.writeFile(path.join(runtimeRoot, 'abit-browser-proof.json'), JSON.stringify({ localFixture: true, status: 'passed', actualText: after.text.slice(0, 1000), screenshotBytes: bytes.length, scopeIsolationVerified: true, serializedActionsVerified: true, redactionVerified: true, diagnostics: diagnostics.logs }, null, 2));
  }
  await worker.dispatch({ action: 'close', scope: otherScope, sessionId: other.sessionId });
  await call('close');
  assert.equal(worker.sessions.size, 0);
});

test('loopback broker rejects unauthenticated and browser-origin requests', { timeout: 30000 }, async (t) => {
  const root = await fixture(t);
  const tokenFile = path.join(root, 'broker.key');
  const broker = await startBrowserBroker({ rootDirectory: root, tokenFile });
  cleanup(root, async () => { await broker.close(); });
  assert.equal(broker.server.address().address, '127.0.0.1');
  const key = (await fs.readFile(tokenFile, 'utf8')).trim();
  const unauthorized = await fetch(broker.endpoint + '/health');
  assert.equal(unauthorized.status, 401);
  const origin = await fetch(broker.endpoint + '/health', { headers: { authorization: `Bearer ${key}`, origin: 'https://untrusted.example' } });
  assert.equal(origin.status, 403);
  const health = await fetch(broker.endpoint + '/health', { headers: { authorization: `Bearer ${key}` } });
  assert.equal(health.status, 200);
  assert.equal((await health.json()).ok, true);
  const missingScope = await fetch(broker.endpoint + '/action', { method: 'POST', headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' }, body: JSON.stringify({ action: 'list' }) });
  assert.equal((await missingScope.json()).error.code, 'SCOPE_REQUIRED');
});

test('CLI starts persistent broker, invokes once and gracefully stops without leaked broker', { timeout: 45000 }, async (t) => {
  const agentRoot = await fixture(t);
  const root = path.join(agentRoot, 'browser');
  const tokenFile = path.join(agentRoot, 'browser.key');
  const options = ['--root', root, '--token-file', tokenFile];
  const started = await runBrowserWorkerCli(['start', ...options]);
  cleanup(agentRoot, async () => { try { await runBrowserWorkerCli(['stop', ...options]); } catch {} });
  assert.equal(started.ok, true);
  assert.equal(started.started, true);
  const again = await runBrowserWorkerCli(['start', ...options]);
  assert.equal(again.started, false);
  assert.equal(again.pid, started.pid);
  const payload = Buffer.from(JSON.stringify({ action: 'list', scope })).toString('base64');
  const listed = await runBrowserWorkerCli(['invoke', ...options, '--request-base64', payload]);
  assert.deepEqual(listed.sessions, []);
  assert.equal((await runBrowserWorkerCli(['stop', ...options])).stopping, true);
  const deadline = Date.now() + 10000;
  let alive = true;
  while (Date.now() < deadline) { try { process.kill(started.pid, 0); } catch (error) { if (error.code === 'ESRCH') { alive = false; break; } } await delay(100); }
  assert.equal(alive, false, 'Owned broker must exit after graceful stop');
});

test('broker rejects a symlink token parent before creating a key', async (t) => {
  const root = await fixture(t);
  const actual = path.join(root, 'actual');
  const linked = path.join(root, 'linked');
  await fs.mkdir(actual);
  await fs.symlink(actual, linked, process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(startBrowserBroker({ rootDirectory: path.join(root, 'browser'), tokenFile: path.join(linked, 'browser.key') }), { code: 'RUNTIME_PERMISSIONS' });
  await assert.rejects(fs.access(path.join(actual, 'browser.key')));
});
