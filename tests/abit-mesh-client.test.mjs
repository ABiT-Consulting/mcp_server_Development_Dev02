import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs/promises';
import os from 'node:os';
import { WebSocketServer } from 'ws';
import { MeshClient, MeshClientError, loginMesh, renewMeshSession } from '../src/abit-mesh-client.mjs';
import { renderDeviceNodeCommand, buildCommandEnvelope } from '../src/abit-command-envelope.mjs';

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const nodeId = user => 'node//' + user + '-device';

async function fakeMesh(t, options = {}) {
  const counts = { commands: 0, logins: 0, controls: 0, received: [], maxActive: 0, active: 0 };
  const sockets = new Set(), tunnels = new Map(), files = new Map([['/sample.txt', Buffer.from('remote file')]]), pending = new Map();
  function send(ws, message) { if (ws.readyState === 1) ws.send(JSON.stringify(message)); }
  function pair(id) {
    const relay = tunnels.get(id), request = pending.get(id);
    if (!relay || !request || relay.paired) return;
    relay.paired = true;
    send(request.ws, { action: 'msg', responseid: request.message.responseid, result: 'OK' });
    relay.ws.send('c');
  }
  const server = http.createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    if(req.url==='/mesh/'){
      counts.renewals=(counts.renewals||0)+1;
      if(options.denyRenewal){res.writeHead(401).end();return;}
      assert.equal(req.method,'GET');assert.equal(body,'');
      assert.match(req.headers.cookie||'',/xid=alice/);
      res.setHeader('Set-Cookie',['xid='+ (options.renewAsBob?'bob':'alice')+'; HttpOnly','xid.sig=signed; HttpOnly']);
      res.end('<html>verified session</html>');return;
    }
    if (req.url === '/mesh/landing') { res.end('<html>signed in</html>'); return; }
    if (req.url !== '/mesh/login') { res.writeHead(404).end(); return; }
    counts.logins++;
    const form = new URLSearchParams(body), user = form.get('username');
    if (user === 'mfa' && form.get('token') !== '123456') {
      res.setHeader('Set-Cookie', ['xid=challenge; HttpOnly', 'xid.sig=signed; HttpOnly']);
      res.end("<script>var loginMode = '4';</script>"); return;
    }
    const accepted = form.get('password') === 'correct-password' && ['alice', 'bob', 'mfa', 'redirect', 'external', 'badcookie'].includes(user);
    if (!accepted) { res.end("<script>var loginMode = '1';</script>"); return; }
    res.setHeader('Set-Cookie', ['xid=' + (user === 'badcookie' ? 'forged' : user) + '; HttpOnly', 'xid.sig=signed; HttpOnly']);
    if (user === 'external') { res.writeHead(302, { Location: 'http://example.invalid/steal' }).end(); return; }
    if (user === 'redirect') { res.writeHead(302, { Location: '/mesh/landing' }).end(); return; }
    res.end('<html>signed in</html>');
  });
  const wss = new WebSocketServer({ noServer: true });
  server.on('upgrade', (req, socket, head) => {
    wss.handleUpgrade(req, socket, head, ws => {
      sockets.add(ws);
      ws.on('close', () => sockets.delete(ws));
      const url = new URL(req.url, 'http://127.0.0.1');
      if (url.pathname === '/mesh/meshrelay.ashx') {
        const id = url.searchParams.get('id');
        const relay = { ws, id, chunks: [] };
        tunnels.set(id, relay);
        pair(id);
        ws.on('message', (raw, isBinary) => {
          if (raw.toString() === '5' && !relay.protocol) { relay.protocol = true; return; }
          if (isBinary) {
            let chunk = Buffer.from(raw);
            if (chunk[0] === 0) chunk = chunk.subarray(1);
            relay.chunks.push(chunk);
            if (options.disconnectUpload) { ws.close(); return; }
            send(ws, { action: 'uploadack', reqid: relay.reqid });
            return;
          }
          const message = JSON.parse(raw.toString());
          if (message.action === 'ls') {
            send(ws, { path: message.path, dir: [{ n: 'sample.txt', t: 3, s: 11 }], reqid: message.reqid });
          } else if (message.action === 'download' && message.sub === 'start') {
            relay.download = { path: message.path, id: message.id };
            send(ws, { action: 'download', sub: files.has(message.path) ? 'start' : 'cancel', id: message.id });
          } else if (message.action === 'download' && message.sub === 'startack') {
            const bytes = files.get(relay.download.path);
            const header = Buffer.from([1, 0, 0, 1]);
            ws.send(Buffer.concat([header, bytes]));
          } else if (message.action === 'upload') {
            relay.reqid = message.reqid;
            relay.path = message.path + '/' + message.name;
            relay.chunks = [];
            send(ws, { action: 'uploadstart', reqid: message.reqid });
          } else if (message.action === 'uploaddone') {
            files.set(relay.path, Buffer.concat(relay.chunks));
            send(ws, { action: 'uploaddone', reqid: message.reqid });
          }
        });
        return;
      }
      counts.controls++;
      const user = /(?:^|;\s*)xid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
      if (!['alice', 'bob', 'mfa', 'redirect', 'external'].includes(user)) {
        send(ws, { action: 'close', cause: 'noauth', msg: 'noauth' }); ws.close(); return;
      }
      send(ws, { action: 'serverinfo', serverinfo: {} });
      send(ws, { action: 'userinfo', userinfo: { _id: 'user//' + user, name: 'Verified ' + user } });
      ws.on('message', raw => {
        const message = JSON.parse(raw.toString());
        if (message.action === 'adduser' && options.onAccount) { options.onAccount({ws,message,send,counts,user}); return; }
        if (message.action.startsWith('otpauth-') && options.onSecurity) { options.onSecurity({ws,message,send,counts,user}); return; }
        if (message.action === 'nodes' && options.onNodes) { options.onNodes({ws,message,send,counts,user}); return; }
        if (message.action === 'nodes') {
          send(ws, { action: 'nodes', responseid: randomUUID(), nodes: { 'mesh//other': [{ _id: nodeId('other') }] } });
          send(ws, { action: 'nodes', responseid: message.responseid, nodes: {
            ['mesh//' + user]: [{ _id: nodeId(user), name: user + ' computer', osdesc: 'Test OS', conn: 1, agent: { id: 1 } }]
          } });
        } else if (message.action === 'meshes') {
          send(ws, { action: 'meshes', tag: message.tag, meshes: [{ _id: 'mesh//' + user, name: user + ' group', mtype: 2 }] });
        } else if (message.action === 'authcookie') {
          send(ws, { action: 'authcookie', cookie: 'relay-auth', rcookie: 'agent-relay-auth' });
        } else if (message.action === 'msg' && message.type === 'tunnel') {
          const id = new URL(message.value.replace(/^\*/, 'http://mesh.invalid')).searchParams.get('id');
          if (options.denyFiles) { send(ws, { action: 'msg', responseid: message.responseid, result: 'Access denied' }); return; }
          pending.set(id, { ws, message });
          pair(id);
        } else if (message.action === 'runcommands') {
          counts.commands++; counts.received.push(message); counts.active++;
          counts.maxActive = Math.max(counts.maxActive, counts.active);
          if (options.onCommand) { options.onCommand({ ws, message, send, counts, user }); return; }
          send(ws, { action: 'runcommands', responseid: message.responseid, result: 'OK' });
          send(ws, { action: 'msg', type: 'runcommands', responseid: 'unrelated', result: 'wrong output' });
          setTimeout(() => {
            counts.active--;
            send(ws, { action: 'msg', type: 'runcommands', responseid: message.responseid, result: message.cmds });
          }, 20);
        }
      });
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const baseUrl = 'http://127.0.0.1:' + server.address().port + '/mesh/';
  t.after(async () => {
    for (const socket of sockets) socket.terminate();
    await new Promise(resolve => wss.close(resolve));
    await new Promise(resolve => server.close(resolve));
  });
  const client = (user = 'alice', extra = {}) => {
    const instance = new MeshClient({ baseUrl, cookie: 'xid=' + user + '; xid.sig=signed', timeoutMs: 1500, ...extra });
    t.after(() => instance.close());
    return instance;
  };
  return { baseUrl, client, counts, files };
}

test('only HTTPS or explicit loopback HTTP bases are accepted', () => {
  for (const baseUrl of ['http://example.com/', 'file:///server', 'https://user:pass@example.com/', 'https://example.com/?auth=x']) {
    assert.throws(() => new MeshClient({ baseUrl, cookie: 'xid=a' }), error => error.code === 'INVALID_ARGUMENT');
  }
  assert.throws(() => new MeshClient({ baseUrl: 'https://example.com/', cookie: 'xid=a\r\nInjected: x' }), error => error.code === 'AUTH_FAILED');
});
test('connect verifies identity and device lists use actual per-user session', async t => {
  const mesh = await fakeMesh(t);
  const alice = mesh.client(), bob = mesh.client('bob');
  const [a, b] = await Promise.all([alice.connect(), bob.connect()]);
  assert.equal(a._id, 'user//alice'); assert.equal(b._id, 'user//bob');
  a._id = 'user//forged';
  assert.equal(alice.identity._id, 'user//alice');
  const [ad, bd, groups] = await Promise.all([alice.listDevices(), bob.listDevices(), alice.listGroups()]);
  assert.equal(ad[0]._id, nodeId('alice')); assert.equal(ad[0].meshid, 'mesh//alice');
  assert.equal(bd[0]._id, nodeId('bob')); assert.equal(groups[0]._id, 'mesh//alice');
});
test('login requires WS identity, not 200 or issued cookies', async t => {
  const { baseUrl } = await fakeMesh(t);
  const result = await loginMesh({ baseUrl, username: 'alice', password: 'correct-password' });
  assert.equal(result.identity._id, 'user//alice');
  assert.match(result.cookie, /xid\.sig=signed/);
  for (const [username, password] of [['alice', 'wrong'], ['badcookie', 'correct-password']]) {
    await assert.rejects(loginMesh({ baseUrl, username, password }), error => error.code === 'AUTH_FAILED' && !error.message.includes(password));
  }
});
test('MFA challenges are explicit and token completion is verified', async t => {
  const { baseUrl } = await fakeMesh(t);
  await assert.rejects(loginMesh({ baseUrl, username: 'mfa', password: 'correct-password' }), error => error.code === 'MFA_REQUIRED');
  await assert.rejects(loginMesh({ baseUrl, username: 'mfa', password: 'correct-password', token: '000000' }), error => error.code === 'MFA_INVALID');
  const result = await loginMesh({ baseUrl, username: 'mfa', password: 'correct-password', token: '123456' });
  assert.equal(result.identity._id, 'user//mfa');
});
test('login follows same-origin redirects and rejects external destinations', async t => {
  const { baseUrl } = await fakeMesh(t);
  assert.equal((await loginMesh({ baseUrl, username: 'redirect', password: 'correct-password' })).identity._id, 'user//redirect');
  await assert.rejects(loginMesh({ baseUrl, username: 'external', password: 'correct-password' }), error => error.code === 'AUTH_FAILED' && !error.message.includes('correct-password'));
});
test('commands correlate completion, ignore dispatch ACK and serialize each device across clients', async t => {
  const mesh = await fakeMesh(t);
  const a = mesh.client(), b = mesh.client();
  const result = await Promise.all([
    a.runCommand({ deviceId: nodeId('alice'), command: 'first' }),
    b.runCommand({ deviceId: nodeId('alice'), command: 'second', shell: 'powershell' })
  ]);
  assert.deepEqual(result, [{ output: 'first', completion: 'received' }, { output: 'second\r\n\r\n', completion: 'received' }]);
  assert.equal(mesh.counts.maxActive, 1);
  assert.notEqual(mesh.counts.received[0].responseid, mesh.counts.received[1].responseid);
  assert.equal(mesh.counts.received[1].type, 2);
});
test('denied commands reject with a redacted error and never retry', async t => {
  const mesh = await fakeMesh(t, { onCommand({ ws, message, send }) {
    send(ws, { action: 'runcommands', responseid: message.responseid, result: 'Access denied: ' + message.cmds });
  } });
  const client = mesh.client();
  await assert.rejects(client.runCommand({ deviceId: nodeId('alice'), command: 'private-command' }), error => {
    assert(error instanceof MeshClientError);
    assert.equal(error.code, 'ACCESS_DENIED');
    assert(!error.message.includes('private-command'));
    return true;
  });
  assert.equal(mesh.counts.commands, 1);
});
test('timeout is unknown outcome and closes queued commands without resending', async t => {
  const mesh = await fakeMesh(t, { onCommand() {} });
  const client = mesh.client();
  const first = client.runCommand({ deviceId: nodeId('alice'), command: 'slow', timeoutMs: 40 });
  const queued = client.runCommand({ deviceId: nodeId('alice'), command: 'queued', timeoutMs: 40 });
  const results = await Promise.allSettled([first, queued]);
  assert.equal(results[0].reason.code, 'OUTCOME_UNKNOWN');
  assert.equal(results[0].reason.outcome, 'unknown');
  assert.equal(results[1].reason.code, 'DISCONNECTED');
  await pause(50);
  assert.equal(mesh.counts.commands, 1);
});
test('disconnect after dispatch is unknown outcome without an automatic reconnect', async t => {
  const mesh = await fakeMesh(t, { onCommand({ ws }) { ws.close(); } });
  await assert.rejects(mesh.client().runCommand({ deviceId: nodeId('alice'), command: 'change' }), error => error.code === 'OUTCOME_UNKNOWN');
  assert.equal(mesh.counts.commands, 1); assert.equal(mesh.counts.controls, 1);
});
test('completed output is byte-bounded with no unbounded error text', async t => {
  const mesh = await fakeMesh(t, { onCommand({ ws, message, send }) {
    send(ws, { action: 'msg', type: 'runcommands', responseid: message.responseid, result: 'private'.repeat(30) });
  } });
  await assert.rejects(mesh.client('alice', { maxOutputBytes: 32 }).runCommand({ deviceId: nodeId('alice'), command: 'large' }), error => error.code === 'OUTPUT_LIMIT' && error.outcome === 'received' && !error.message.includes('private'));
});
test('p5 file listing, download and acknowledged upload preserve byte content', async t => {
  const mesh = await fakeMesh(t), client = mesh.client();
  assert.equal((await client.listFiles({ deviceId: nodeId('alice'), path: '/' })).dir[0].n, 'sample.txt');
  assert.equal((await client.readFile({ deviceId: nodeId('alice'), path: '/sample.txt' })).toString(), 'remote file');
  const payload = Buffer.concat([Buffer.from('{'), Buffer.alloc(65563, 7), Buffer.from([0, 1, 2])]);
  const written = await client.writeFile({ deviceId: nodeId('alice'), path: { directory: '/tmp', name: 'target.bin' }, data: payload });
  assert.equal(written.bytesWritten, payload.length);
  assert.deepEqual(mesh.files.get('/tmp/target.bin'), payload);
  await client.writeFile({ deviceId: nodeId('alice'), path: { directory: '/tmp', name: 'empty' }, data: Buffer.alloc(0) });
  assert.equal(mesh.files.get('/tmp/empty').length, 0);
});
test('file read limits and permission denials do not become successful empty results', async t => {
  const mesh = await fakeMesh(t), client = mesh.client();
  await assert.rejects(client.readFile({ deviceId: nodeId('alice'), path: '/sample.txt', maxBytes: 3 }), error => error.code === 'OUTPUT_LIMIT');
  await assert.rejects(client.readFile({ deviceId: nodeId('alice'), path: '/missing' }), error => error.code === 'REMOTE_REJECTED');
  await assert.rejects(client.writeFile({ deviceId: nodeId('alice'), path: '/ambiguous', data: 'x' }), error => error.code === 'INVALID_ARGUMENT');
  const denied = await fakeMesh(t, { denyFiles: true });
  await assert.rejects(denied.client().listFiles({ deviceId: nodeId('alice'), path: '/' }), error => error.code === 'ACCESS_DENIED');
});
test('a disconnected upload is unknown outcome and is never resent', async t => {
  const mesh = await fakeMesh(t, { disconnectUpload: true });
  await assert.rejects(mesh.client().writeFile({ deviceId: nodeId('alice'), path: { directory: '/tmp', name: 'partial' }, data: 'abc' }), error => error.code === 'OUTCOME_UNKNOWN');
});

test('password-verified userinfo cannot complete login while normal reads require MFA setup', async t => {
  let enrolled = false, reads = 0, begins = 0, verifies = 0;
  const secret = 'JBSWY3DPEHPK3PXP';
  const mesh = await fakeMesh(t, {
    onNodes({ ws, message, send }) {
      reads++;
      send(ws, enrolled ? { action: 'nodes', responseid: message.responseid, nodes: {} } :
        { action: 'nodes', responseid: message.responseid, result: 'Two-factor authentication required' });
    },
    onSecurity({ ws, message, send }) {
      if (message.action === 'otpauth-request') { begins++; send(ws, { action: message.action, secret, url: 'otpauth://unused' }); }
      if (message.action === 'otpauth-setup') {
        verifies++; enrolled = message.secret === secret && message.token === '123456';
        send(ws, { action: message.action, success: enrolled });
      }
    }
  });
  const login = await loginMesh({ baseUrl: mesh.baseUrl, username: 'alice', password: 'correct-password' });
  assert.equal(login.enrollmentRequired, true);
  assert.equal(login.identity._id, 'user//alice');
  assert.equal(reads, 1);
  const client = mesh.client();
  assert.deepEqual(await client.beginTotpEnrollment(), { secret });
  assert.equal(await client.finishTotpEnrollment({ secret, token: '000000' }), false);
  assert.equal(await client.finishTotpEnrollment({ secret, token: '123456' }), true);
  assert.deepEqual(await client.listDevices(), []);
  assert.equal(begins, 1); assert.equal(verifies, 2);
  assert.equal((await loginMesh({ baseUrl: mesh.baseUrl, username: 'alice', password: 'correct-password' })).enrollmentRequired, undefined);
});

test('ordinary read denial after userinfo is never treated as MFA enrollment or a successful login', async t => {
  const mesh = await fakeMesh(t, { onNodes({ ws, message, send }) {
    send(ws, { action: 'nodes', responseid: message.responseid, result: 'Access denied' });
  } });
  await assert.rejects(loginMesh({ baseUrl: mesh.baseUrl, username: 'alice', password: 'correct-password' }), error => error.code === 'ACCESS_DENIED');
});

test('uncorrelated enrollment replies are validated and concurrent setup requests fail closed', async t => {
  let requests = 0, release;
  const mesh = await fakeMesh(t, { onSecurity({ ws, message, send }) {
    requests++;
    release = value => send(ws, { action: message.action, ...value });
  } });
  const client = mesh.client();
  const first = client.beginTotpEnrollment();
  while (!release) await pause(1);
  await assert.rejects(client.beginTotpEnrollment(), error => error.code === 'ACCOUNT_SECURITY_BUSY');
  release({ err: 4, secret: 'JBSWY3DPEHPK3PXP' });
  await assert.rejects(first, error => error.code === 'MFA_ENROLLMENT_UNAVAILABLE');
  assert.equal(requests, 1);
  await assert.rejects(client.finishTotpEnrollment({ secret: 'invalid', token: '123456' }), error => error.code === 'INVALID_ARGUMENT');
  assert.equal(requests, 1);
});

test('MFA setup disconnect after dispatch is an unknown outcome and is never replayed', async t => {
  let attempts = 0;
  const mesh = await fakeMesh(t, { onSecurity({ ws, message }) {
    if (message.action === 'otpauth-setup') { attempts++; ws.close(); }
  } });
  const client = mesh.client();
  await assert.rejects(client.finishTotpEnrollment({ secret: 'JBSWY3DPEHPK3PXP', token: '123456' }), error => error.code === 'OUTCOME_UNKNOWN');
  assert.equal(attempts, 1); assert.equal(mesh.counts.controls, 1);
});

test('invited account creation accepts twelve characters and rejects eleven before dispatch', async t => {
  const created = [];
  const mesh = await fakeMesh(t, { onAccount({ ws, message, send }) {
    created.push({ length: message.pass.length, siteadmin: message.siteadmin });
    send(ws, { action: 'adduser', responseid: message.responseid, result: 'ok' });
  } });
  const client = mesh.client(), details = { username: 'fixture-owner' };
  await assert.rejects(client.createAccount({ ...details, password: 'Aa1!' + 'x'.repeat(7) }), error => error.code === 'INVALID_ARGUMENT');
  assert.equal(created.length, 0);
  assert.equal(mesh.counts.controls, 0);
  for (const length of [12, 128]) {
    assert.deepEqual(await client.createAccount({ ...details, password: 'Aa1!' + 'x'.repeat(length - 4) }), { created: true });
  }
  assert.deepEqual(created, [{ length: 12, siteadmin: 0 }, { length: 128, siteadmin: 0 }]);
  await assert.rejects(client.createAccount({ ...details, password: 'Aa1!' + 'x'.repeat(125) }), error => error.code === 'INVALID_ARGUMENT');
  assert.equal(created.length, 2);
});

test('PowerShell framing and explicit Bash wrapping preserve shell semantics', async t => {
  const mesh = await fakeMesh(t), client = mesh.client();
  const command = "& {\nWrite-Output 'synthetic framing probe'\n}";
  for (const shell of ['powershell', 'auto', 'cmd', 'sh', 'bash']) {
    await client.runCommand({ deviceId: nodeId('alice'), command, shell });
    const sent = mesh.counts.received.at(-1);
    assert.equal(sent.cmds, shell === 'powershell' ? command + '\r\n\r\n' : shell === 'bash' ? '/bin/bash -c ' + "'" + command.replaceAll("'", "'\\''") + "'" : command);
    assert.deepEqual(sent.nodeids, [nodeId('alice')]);
    assert.equal(sent.reply, true);
    assert.equal(sent.runAsUser, 0);
  }
});

test('PowerShell framing stays inside the byte limit and invalid commands never dispatch', async t => {
  const mesh = await fakeMesh(t), client = mesh.client();
  for (const command of ['', null, 'embedded\0NUL', 'x'.repeat(65532), 'é'.repeat(32766)]) {
    await assert.rejects(client.runCommand({ deviceId: nodeId('alice'), command, shell: 'powershell' }), { code: 'INVALID_ARGUMENT' });
  }
  assert.equal(mesh.counts.controls, 0);
  assert.equal(mesh.counts.commands, 0);
  for (const command of ['x'.repeat(65531), 'é'.repeat(32765) + 'x']) {
    await client.runCommand({ deviceId: nodeId('alice'), command, shell: 'powershell' });
    assert.equal(Buffer.byteLength(mesh.counts.received.at(-1).cmds), 65535);
  }
  await client.runCommand({ deviceId: nodeId('alice'), command: 'x'.repeat(65535), shell: 'cmd' });
  assert.equal(Buffer.byteLength(mesh.counts.received.at(-1).cmds), 65535);
  const count = mesh.counts.commands;
  await assert.rejects(client.runCommand({ deviceId: nodeId('alice'), command: 'x'.repeat(65536), shell: 'cmd' }), { code: 'INVALID_ARGUMENT' });
  assert.equal(mesh.counts.commands, count);
});

test('native PowerShell executes the device envelope with MeshAgent suffix and open stdin', {
  skip: process.platform !== 'win32',
  timeout: 25000
}, async t => {
  let child, closed, exitCode, signal, nativeError, stderr = '', explicitlyEnded;
  t.after(async () => {
    if (child && child.exitCode === null && child.signalCode === null) child.kill();
    await closed;
  });
  const mesh = await fakeMesh(t, { onCommand({ ws, message, send, counts }) {
    send(ws, { action: 'runcommands', responseid: message.responseid, result: 'OK' });
    child = spawn(path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
      ['-NoProfile', '-NoLogo', '-Command', '-'], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    let output = '';
    child.stdout.on('data', bytes => { output += bytes.toString(); });
    child.stderr.on('data', bytes => { stderr += bytes.toString(); });
    child.once('error', error => { nativeError = error.code; });
    child.stdin.on('error', error => { nativeError = error.code; });
    closed = new Promise(resolve => child.once('close', (code, receivedSignal) => {
      exitCode = code; signal = receivedSignal; explicitlyEnded = child.stdin.writableEnded;
      counts.active--;
      send(ws, { action: 'msg', type: 'runcommands', responseid: message.responseid, result: output });
      resolve();
    }));
    // Exact native meshcore.js transport: keep stdin open and append its exit.
    // Closing stdin here would hide the missing blank-line framing regression.
    child.stdin.write(message.cmds + '\r\nexit\r\n');
  } });
  const marker = 'ABIT_OPEN_STDIN_ENVELOPE_OK';
  const command = renderDeviceNodeCommand({
    platform: 'win32', args: ['--input-type=commonjs', '-e', "process.stdout.write('" + marker + "\\n')"],
    missingOutput: 'SYNTHETIC_NODE_REQUIRED', invalidOutput: 'SYNTHETIC_NODE_INVALID', unsupportedOutput: 'SYNTHETIC_NODE_UNSUPPORTED'
  });
  assert.ok(command.startsWith('& {\n') && command.endsWith('\n}'));
  const result = await mesh.client().runCommand({ deviceId: nodeId('alice'), command, shell: 'powershell', timeoutMs: 15000 });
  await closed;
  assert.equal(nativeError, undefined);
  assert.equal(exitCode, 0);
  assert.equal(signal, null);
  assert.equal(explicitlyEnded, false);
  assert.equal(stderr, '');
  assert.equal(result.output.trim(), marker);
  assert.equal(mesh.counts.commands, 1);
});

test('Linux Bash request survives the actual MeshAgent POSIX sh stdin framing', {skip:process.platform!=='linux'}, async t=>{
  const mesh=await fakeMesh(t),client=mesh.client();
  const cmd=`value="hello 'quoted'"; [[ "$value" == "hello 'quoted'" ]] && printf '%s\n' "$value"; printf '%s\n' '$HOME \`literal\`'`;
  await client.runCommand({deviceId:nodeId('alice'),command:cmd,shell:'bash'});
  const wire=mesh.counts.received.at(-1).cmds;
  const proc=spawn('/bin/sh',[],{stdio:['pipe','pipe','pipe']});
  let out='',err='';proc.stdout.on('data',d=>out+=d);proc.stderr.on('data',d=>err+=d);
  proc.stdin.end(wire+'\nexit\n');const [code]=await once(proc,'close');
  assert.equal(code,0);assert.equal(err,'');assert.equal(out,"hello 'quoted'\n$HOME \`literal\`\n");
});
test('Bash quote expansion is bounded before dispatch',async t=>{
 const mesh=await fakeMesh(t),client=mesh.client();
 await assert.rejects(client.runCommand({deviceId:nodeId('alice'),command:"'".repeat(20000),shell:'bash'}),{code:'INVALID_ARGUMENT'});
 assert.equal(mesh.counts.controls,0);
});

test('real MeshAgent shell framing executes staged Linux envelope and durable receipt', {skip:process.platform!=='linux',timeout:25000}, async t=>{
 const root=await fs.mkdtemp(path.join(os.tmpdir(),'abit-mesh-bash-'));
 t.after(()=>fs.rm(root,{recursive:true,force:true}));
 const mesh=await fakeMesh(t),client=mesh.client(),job=buildCommandEnvelope({jobId:'linux-shell-transport-fixture',command:"printf '%s\n' 'linux-command-verified'",platform:'linux',shell:'bash',journalDirectory:root,staged:true,detached:true,timeoutMs:5000});
 const execute=async script=>{
  await client.runCommand({deviceId:nodeId('alice'),command:script,shell:'bash'});
  const proc=spawn('/bin/sh',[],{stdio:['pipe','pipe','pipe']});let output='';
  proc.stdout.on('data',d=>output+=d);proc.stderr.on('data',d=>output+=d);
  proc.stdin.end(mesh.counts.received.at(-1).cmds+'\nexit\n');await once(proc,'close');return output;
 };
 const prep=job.parsePrepare(await execute(job.prepareCommand));assert.equal(prep.status,'prepared');
 for(const f of job.stagedFiles)await fs.writeFile(prep.files.find(x=>x.kind===f.kind).path,f.content,{mode:0o600});
 assert.equal(job.parsePrepare(await execute(job.prepareCommand)).status,'prepared');
 const launch=job.parse(await execute(job.command));assert.ok(['running','completed'].includes(launch.status));
 let receipt=launch;
 for(let i=0;i<30&&receipt.status==='running';i++){await pause(100);receipt=job.parse(await execute(job.statusCommand));}
 assert.equal(receipt.status,'completed');assert.equal(receipt.exitCode,0);assert.match(receipt.output,/linux-command-verified/);
});

test('remember renewal uses verified existing provider cookie, never a password, and rejects changed identity or revocation',async t=>{
 for(const mode of ['valid','changed','denied']){
  const mesh=await fakeMesh(t,{renewAsBob:mode==='changed',denyRenewal:mode==='denied'});
  const params={baseUrl:mesh.baseUrl,cookie:'xid=alice; xid.sig=signed',userId:'user//alice'};
  if(mode==='valid')assert.equal((await renewMeshSession(params)).identity._id,'user//alice');
  else await assert.rejects(renewMeshSession(params),e=>e.code==='AUTH_FAILED');
  assert.equal(mesh.counts.logins,0);assert.equal(mesh.counts.renewals,1);
 }
});
