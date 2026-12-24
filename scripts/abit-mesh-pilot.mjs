/**
 * Opt-in, isolated Windows integration pilot for MeshCentral 1.3.2.
 * Synthetic accounts, data, logs, native agent and file fixtures live only under
 * .runtime/abit-remote-pilot. Never installs a service or changes existing users.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { createWriteStream } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import net from 'node:net';
import https from 'node:https';
import { spawn } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import WebSocket from 'ws';
import { MeshClient, loginMesh } from '../src/abit-mesh-client.mjs';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const runtime = path.join(root, '.runtime', 'abit-remote-pilot');
const packageRoot = path.join(root, 'node_modules', 'meshcentral');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const sha384 = bytes => createHash('sha384').update(bytes).digest('hex');

async function exists(filename) { try { await fs.access(filename); return true; } catch { return false; } }
async function freePort() {
  const server = net.createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  return port;
}
async function getRelease(url, size) {
  let target = new URL(url);
  for (let i = 0; i < 6; i++) {
    if (target.protocol !== 'https:' || !['github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com'].includes(target.hostname)) {
      throw new Error('Agent release redirected outside approved official download hosts.');
    }
    const response = await fetch(target, { redirect: 'manual', signal: AbortSignal.timeout(60000) });
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      await response.body?.cancel();
      target = new URL(response.headers.get('location'), target);
      continue;
    }
    if (!response.ok) throw new Error('Official native-agent download failed with HTTP ' + response.status + '.');
    const reader = response.body.getReader(), chunks = [];
    let received = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      received += value.length;
      if (received > size) { await reader.cancel(); throw new Error('Native-agent download exceeded pinned size.'); }
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks);
  }
  throw new Error('Too many native-agent download redirects.');
}
function request(url, { ca, cookie, method = 'GET', form, maxBytes = 12 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    const body = form ? new URLSearchParams(form).toString() : null;
    const headers = { Origin: url.origin };
    if (cookie) headers.Cookie = cookie;
    if (body) { headers['Content-Type'] = 'application/x-www-form-urlencoded'; headers['Content-Length'] = Buffer.byteLength(body); }
    const req = https.request(url, { method, headers, ca, rejectUnauthorized: true, agent: false }, res => {
      const chunks = []; let size = 0;
      res.on('data', chunk => {
        size += chunk.length;
        if (size > maxBytes) { req.destroy(); reject(new Error('Pilot HTTP response too large.')); return; }
        chunks.push(chunk);
      });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      res.on('error', () => reject(new Error('Pilot HTTP response could not be read.')));
    });
    const timer = setTimeout(() => { req.destroy(); reject(new Error('Pilot HTTP request timed out.')); }, 10000);
    req.on('close', () => clearTimeout(timer));
    req.on('error', error => {
      const safe = ['ECONNREFUSED', 'ECONNRESET', 'CERT_HAS_EXPIRED', 'ERR_TLS_CERT_ALTNAME_INVALID', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE'];
      reject(new Error('Pilot HTTPS failed: ' + (safe.includes(error.code) ? error.code : 'TLS_OR_NETWORK_ERROR')));
    });
    if (body) req.write(body);
    req.end();
  });
}

class SetupControl {
  #ws; #pending = new Map();
  async open(baseUrl, cookie, ca) {
    const url = new URL('control.ashx', baseUrl); url.protocol = 'wss:';
    this.#ws = new WebSocket(url, { headers: { Cookie: cookie, Origin: new URL(baseUrl).origin }, ca, rejectUnauthorized: true, followRedirects: false });
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Pilot setup control timed out.')), 15000);
      this.#ws.on('error', () => { clearTimeout(timer); reject(new Error('Pilot setup control failed.')); });
      this.#ws.on('message', raw => {
        let data; try { data = JSON.parse(raw.toString()); } catch { return; }
        if (data.action === 'userinfo') { clearTimeout(timer); resolve(); }
        const entry = this.#pending.get(data.responseid ?? data.tag);
        if (entry) { this.#pending.delete(data.responseid ?? data.tag); clearTimeout(entry.timer); entry.resolve(data); }
      });
      this.#ws.on('close', () => {
        clearTimeout(timer); reject(new Error('Pilot setup control closed.'));
        for (const entry of this.#pending.values()) { clearTimeout(entry.timer); entry.reject(new Error('Pilot setup control closed.')); }
        this.#pending.clear();
      });
    });
  }
  command(data) {
    const id = randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.#pending.delete(id); reject(new Error('Pilot setup operation timed out: ' + data.action)); }, 15000);
      this.#pending.set(id, { timer, resolve, reject });
      this.#ws.send(JSON.stringify({ ...data, responseid: id, tag: id }));
    });
  }
  close() { this.#ws?.terminate(); }
}

export async function runMeshPilot({ progress = () => {}, onReady, watchdogMs = 300000 } = {}) {
  if (onReady !== undefined && typeof onReady !== 'function') throw new TypeError('onReady must be a function.');
  if (!Number.isInteger(watchdogMs) || watchdogMs < 1000 || watchdogMs > 1800000) throw new RangeError('watchdogMs must be between 1000 and 1800000.');
  if (process.platform !== 'win32' || process.arch !== 'x64') throw new Error('This pilot currently requires Windows x64.');
  const started = Date.now(), report = { version: 1, meshcentral: '1.3.2', checks: [], status: 'running' };
  const children = [], logs = [], clients = [], controls = [];
  let lockOwned = false, cleaned = false;
  const lockPath = path.join(runtime, 'pilot.lock');
  const logStep = (name, details = {}) => {
    const value = { name, elapsedMs: Date.now() - started, ...details };
    report.checks.push(value); progress(value);
  };
  async function cleanup() {
    if (cleaned) return;
    cleaned = true;
    for (const client of clients) client.close();
    for (const control of controls) control.close();
    for (const child of [...children].reverse()) {
      if (child.exitCode !== null || child.signalCode !== null) continue;
      await new Promise(resolve => {
        const killer = spawn('taskkill.exe', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
        killer.on('exit', resolve); killer.on('error', resolve);
      });
      await Promise.race([once(child, 'exit').catch(() => {}), delay(3000)]);
    }
    for (const stream of logs) await new Promise(resolve => stream.end(resolve));
    report.cleanup = {
      processesStopped: children.every(child => child.exitCode !== null || child.signalCode !== null),
      serviceInstalled: false
    };
    if (lockOwned) await fs.rm(lockPath, { force: true });
  }
  const onSignal = () => { cleanup().finally(() => process.exit(130)); };
  process.once('SIGINT', onSignal); process.once('SIGTERM', onSignal);
  const watchdog = setTimeout(() => { cleanup().finally(() => process.exit(124)); }, watchdogMs);
  try {
    const installed = JSON.parse(await fs.readFile(path.join(packageRoot, 'package.json'), 'utf8'));
    assert.equal(installed.version, '1.3.2');
    await fs.mkdir(runtime, { recursive: true });
    assert.equal((await fs.lstat(runtime)).isSymbolicLink(), false);
    try {
      const handle = await fs.open(lockPath, 'wx');
      await handle.writeFile(String(process.pid)); await handle.close(); lockOwned = true;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const oldPid = Number(await fs.readFile(lockPath, 'utf8'));
      let active = false;
      try { process.kill(oldPid, 0); active = true; } catch {}
      if (active) throw new Error('Another pilot process is active; its files were not changed.');
      await fs.rm(lockPath, { force: true });
      const handle = await fs.open(lockPath, 'wx');
      await handle.writeFile(String(process.pid)); await handle.close(); lockOwned = true;
    }
    const dataPath = path.join(runtime, 'data'), agentPath = path.join(runtime, 'agent'), fixturePath = path.join(runtime, 'fixtures');
    for (const directory of [dataPath, agentPath, fixturePath]) {
      if (await exists(directory)) {
        assert.equal((await fs.lstat(directory)).isSymbolicLink(), false);
        await fs.rm(directory, { recursive: true, force: true });
      }
      await fs.mkdir(directory, { recursive: true });
    }
    const manifest = JSON.parse(await fs.readFile(path.join(packageRoot, 'agents', 'agent-defaults.json'), 'utf8'));
    const release = manifest.releases.find(r => r.repository === 'Ylianst/MeshAgent' && r.files.some(f => f.filename === 'MeshService64.exe'));
    assert(release);
    const pin = release.files.find(f => f.filename === 'MeshService64.exe');
    const cached = path.join(runtime, 'verified-agent.exe');
    let native = await exists(cached) ? await fs.readFile(cached) : null;
    if (!native || native.length !== pin.size || sha384(native) !== pin.sha384) {
      native = await getRelease('https://github.com/' + release.repository + '/releases/download/' + release.tag + '/' + pin.asset, pin.size);
      assert.equal(native.length, pin.size); assert.equal(sha384(native), pin.sha384);
      await fs.writeFile(cached, native);
    }
    logStep('official-agent-verified', { bytes: native.length, release: release.tag, sha384: pin.sha384 });
    const cachePath = path.join(dataPath, 'agentbuilds', release.tag);
    await fs.mkdir(cachePath, { recursive: true });
    await fs.writeFile(path.join(cachePath, pin.filename), native);
    const port = await freePort();
    report.port = port; report.host = '127.0.0.1'; report.domain = 'console';
    const config = {
      settings: {
        cert: 'abit-pilot.invalid', port, portBind: '127.0.0.1', exactPorts: true,
        redirPort: 0, mpsPort: 0, WANonly: true, selfUpdate: false,
        agentDownloads: { enabled: false, fetchReleases: false, checkIntervalHours: 0 },
        noAgentUpdate: 1, amtScanner: false, meshScanner: false, webRTC: false,
        autoBackup: false, filesPath: path.join(runtime, 'server-files'),
        sessionKey: randomBytes(48).toString('hex'), lockAgentDownload: true,
        agentAliasDNS: '127.0.0.1', userAllowedIP: '127.0.0.1,::1',
        agentAllowedIP: '127.0.0.1,::1', cookieIpCheck: true
      },
      domains: {
        '': { newAccounts: false, title: 'Isolated pilot' },
        console: { title: 'ABiT isolated pilot', allowedOrigin: ['127.0.0.1', 'abit-pilot.invalid'], newAccounts: true, newAccountsCaptcha: false,
          agentNoProxy: true, agentConfig: ['nocertstore=1', 'disableUpdate=1', 'ignoreProxyFile=1', 'agentName=ABiT ephemeral pilot'],
          passwordRequirements: { min: 12, max: 128, upper: 1, lower: 1, numeric: 1, nonalpha: 1 } }
      }
    };
    await fs.writeFile(path.join(dataPath, 'config.json'), JSON.stringify(config, null, 2), { mode: 0o600 });
    function child(executable, args, cwd, label) {
      const log = createWriteStream(path.join(runtime, label + '.log'), { flags: 'w', mode: 0o600 });
      logs.push(log);
      const handle = spawn(executable, args, { cwd, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
      handle.stdout.pipe(log, { end: false }); handle.stderr.pipe(log, { end: false });
      handle.on('error', () => {});
      children.push(handle);
      return handle;
    }
    const server = child(process.execPath, [
      '--disable-proto=delete', path.join(packageRoot, 'meshcentral.js'),
      '--datapath', dataPath, '--launch', String(process.pid)
    ], runtime, 'server');
    const baseUrl = 'https://127.0.0.1:' + port + '/console/';
    const caPath = path.join(dataPath, 'root-cert-public.crt');
    let ca, ready = false;
    for (let i = 0; i < 100; i++) {
      if (server.exitCode !== null) throw new Error('Isolated MeshCentral exited during startup; see private server log.');
      if (await exists(caPath)) {
        ca = await fs.readFile(caPath);
        try { const response = await request(new URL(baseUrl), { ca }); ready = response.status === 200; } catch {}
        if (ready) break;
      }
      await delay(300);
    }
    if (!ready) throw new Error('Isolated MeshCentral did not become ready; see private server log.');
    logStep('meshcentral-ready-tls-verified', { port, domain: 'console', serverPid: server.pid });

    // Account secrets are generated in memory and submitted only in local TLS request bodies.
    const ownerName = 'pilotowner', operatorName = 'pilotoperator', deniedName = 'pilotdenied';
    const ownerPass = 'Aa1!' + randomBytes(24).toString('base64url');
    const operatorPass = 'Cc3!' + randomBytes(24).toString('base64url');
    const deniedPass = 'Bb2!' + randomBytes(24).toString('base64url');
    async function signup(username, password) {
      const response = await request(new URL('createaccount', baseUrl), {
        ca, method: 'POST', form: { username, password1: password, password2: password, email: username + '@example.invalid' }
      });
      assert([200, 302, 303].includes(response.status), 'Synthetic account creation was rejected.');
      // MeshCentral redirects before asynchronous password hashing has finished.
      // Wait only for this synthetic account; never expose its record or credentials.
      let hashed = false;
      for (let i = 0; i < 100; i++) {
        const database = await fs.readFile(path.join(dataPath, 'meshcentral.db'), 'utf8');
        hashed = database.split('\n').some(line => {
          try { const row = JSON.parse(line); return row._id === 'user/console/' + username && typeof row.hash === 'string'; } catch { return false; }
        });
        if (hashed) break;
        await delay(50);
      }
      assert(hashed, 'Synthetic account password hashing did not finish.');
      return loginMesh({ baseUrl, username, password, tlsCa: ca, timeoutMs: 15000 });
    }
    const owner = await signup(ownerName, ownerPass);
    const operator = await signup(operatorName, operatorPass);
    const denied = await signup(deniedName, deniedPass);
    assert.equal(owner.identity._id, 'user/console/' + ownerName);
    assert.equal(operator.identity._id, 'user/console/' + operatorName);
    assert.equal(denied.identity._id, 'user/console/' + deniedName);
    assert.equal(owner.identity.siteadmin, 4294967295);
    assert.notEqual(operator.identity.siteadmin, 4294967295);
    assert.notEqual(denied.identity.siteadmin, 4294967295);
    logStep('three-real-user-logins-verified');
    const admin = new SetupControl(); controls.push(admin);
    await admin.open(baseUrl, owner.cookie, ca);
    const group = await admin.command({ action: 'createmesh', meshname: 'ABiT ephemeral pilot', meshtype: 2, desc: 'Temporary isolated native-agent validation.' });
    assert.equal(String(group.result).toLowerCase(), 'ok');
    assert.match(group.meshid, /^mesh\/console\//);
    const grant = await admin.command({ action: 'addmeshuser', meshid: group.meshid, userid: operator.identity._id, meshadmin: 131080 });
    assert.equal(grant.success, 1);
    assert.equal(grant.failed, 0);
    const operatorClient = new MeshClient({ baseUrl, cookie: operator.cookie, tlsCa: ca, timeoutMs: 20000 });
    const deniedClient = new MeshClient({ baseUrl, cookie: denied.cookie, tlsCa: ca, timeoutMs: 10000 });
    clients.push(operatorClient, deniedClient);
    const operatorGroups = await operatorClient.listGroups();
    assert.equal(operatorGroups.length, 1);
    assert(operatorGroups.some(value => value._id === group.meshid));
    assert.equal((await deniedClient.listGroups()).length, 0);
    logStep('group-permissions-verified');

    const mshResponse = await request(new URL('meshsettings?id=' + encodeURIComponent(group.meshid.split('/')[2]), baseUrl), { ca, cookie: owner.cookie });
    assert.equal(mshResponse.status, 200);
    const msh = mshResponse.body.toString('utf8');
    assert(msh.includes('MeshServer=wss://127.0.0.1:' + port + '/console/agent.ashx'));
    const exeResponse = await request(new URL('meshagents?id=4', baseUrl), { ca, cookie: owner.cookie });
    assert.equal(exeResponse.status, 200);
    assert(exeResponse.body.length > 1000000);
    const exe = path.join(agentPath, 'abit-pilot-agent.exe');
    await fs.writeFile(exe, exeResponse.body);
    await fs.writeFile(path.join(agentPath, 'abit-pilot-agent.msh'), msh, { mode: 0o600 });
    const nativeAgent = child(exe, ['run'], agentPath, 'agent');
    let registered;
    for (let i = 0; i < 160; i++) {
      if (nativeAgent.exitCode !== null) throw new Error('Foreground native agent exited; see private agent log.');
      const devices = await operatorClient.listDevices();
      registered = devices.find(value => value.meshid === group.meshid && (value.conn & 1));
      if (registered) break;
      await delay(300);
    }
    if (!registered) throw new Error('Foreground native agent did not register before the deadline.');
    logStep('native-agent-online', { agentPid: nativeAgent.pid, agentType: registered.agent?.id });
    assert.equal((await deniedClient.listDevices()).length, 0);
    await assert.rejects(deniedClient.runCommand({ deviceId: registered._id, command: 'echo SHOULD_NOT_EXECUTE', shell: 'cmd' }), error => ['ACCESS_DENIED', 'REMOTE_REJECTED'].includes(error.code));
    logStep('unauthorized-device-hidden-and-command-denied');
    const marker = 'ABIT_NATIVE_PILOT_' + randomBytes(4).toString('hex');
    const output = await operatorClient.runCommand({ deviceId: registered._id, command: 'echo ' + marker, shell: 'cmd' });
    assert.equal(output.completion, 'received');
    assert(output.output.includes(marker));
    logStep('native-command-completion-received', { outputBytes: Buffer.byteLength(output.output) });
    await fs.writeFile(path.join(fixturePath, 'read-source.txt'), 'ABiT native relay read proof\n', 'utf8');
    const listing = await operatorClient.listFiles({ deviceId: registered._id, path: fixturePath });
    assert(listing.dir.some(value => value.n === 'read-source.txt'));
    const read = await operatorClient.readFile({ deviceId: registered._id, path: path.join(fixturePath, 'read-source.txt') });
    assert.equal(read.toString(), 'ABiT native relay read proof\n');
    logStep('native-file-list-and-read-verified');
    const payload = Buffer.concat([Buffer.from('{'), Buffer.alloc(65563, 47), Buffer.from([0, 1, 2])]);
    const written = await operatorClient.writeFile({ deviceId: registered._id, path: { directory: fixturePath, name: 'write-target.bin' }, data: payload });
    assert.equal(written.bytesWritten, payload.length);
    assert.deepEqual(await fs.readFile(path.join(fixturePath, 'write-target.bin')), payload);
    const reread = await operatorClient.readFile({ deviceId: registered._id, path: path.join(fixturePath, 'write-target.bin') });
    assert.deepEqual(reread, payload);
    await operatorClient.writeFile({ deviceId: registered._id, path: { directory: fixturePath, name: 'zero.bin' }, data: Buffer.alloc(0) });
    assert.equal((await fs.stat(path.join(fixturePath, 'zero.bin'))).size, 0);
    assert.equal((await operatorClient.readFile({ deviceId: registered._id, path: path.join(fixturePath, 'zero.bin') })).length, 0);
    logStep('native-upload-readback-and-zero-byte-verified', { bytes: payload.length });
    const deniedFiles = new MeshClient({ baseUrl, cookie: denied.cookie, tlsCa: ca, timeoutMs: 5000 });
    clients.push(deniedFiles);
    await assert.rejects(deniedFiles.listFiles({ deviceId: registered._id, path: fixturePath }), error => ['ACCESS_DENIED', 'REMOTE_REJECTED', 'DEVICE_UNAVAILABLE'].includes(error.code));
    logStep('unauthorized-file-access-denied');
    if (onReady) {
      // The callback receives private ephemeral credentials only in memory. Its
      // return value is intentionally omitted from progress and report output.
      await onReady({
        baseUrl, tlsCa: ca,
        owner: { username: ownerName, password: ownerPass, userId: owner.identity._id, cookie: owner.cookie },
        operator: { username: operatorName, password: operatorPass, userId: operator.identity._id, cookie: operator.cookie },
        denied: { username: deniedName, password: deniedPass, userId: denied.identity._id, cookie: denied.cookie },
        deviceId: registered._id, fixtureDirectory: fixturePath, runtimeDirectory: runtime
      });
      logStep('caller-integration-completed');
    }
    report.status = 'passed';
  } catch (error) {
    report.status = 'failed';
    report.error = { code: error.code ?? error.name, message: error.message.slice(0,400) };
    throw Object.assign(new Error('MeshCentral integration pilot failed: ' + report.error.message), { code: report.error.code });
  } finally {
    clearTimeout(watchdog);
    await cleanup();
    report.durationMs = Date.now() - started;
    await fs.mkdir(runtime, { recursive: true });
    await fs.writeFile(path.join(runtime, 'report.json'), JSON.stringify(report, null, 2));
    process.removeListener('SIGINT', onSignal); process.removeListener('SIGTERM', onSignal);
  }
  return report;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runMeshPilot({ progress: value => console.log(JSON.stringify(value)) })
    .then(report => console.log(JSON.stringify(report)))
    .catch(error => { console.error(JSON.stringify({ status: 'failed', code: error.code, message: error.message })); process.exitCode = 1; });
}
