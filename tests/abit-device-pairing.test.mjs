import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import express from 'express';
import { createDevicePairing } from '../src/abit-device-pairing.mjs';
import admission from '../src/abit-device-admission.cjs';

const owner = 'user/console/~oidc:101010', stranger = 'user/console/~oidc:202020';
const pin = { version: '24.24.0', url: 'https://nodejs.org/dist/v24.24.0/node-v24.24.0-win-x64.zip', sha256: '97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc' };
function fixture(t, options = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'abit-pairing-test-'));
  const dbPath = path.join(root, 'auth.sqlite'), db = new DatabaseSync(dbPath);
  if (process.platform !== 'win32') { fs.chmodSync(root, 0o700); fs.chmodSync(dbPath, 0o600); }
  let now = 1700000000, groupCount = 0, onlineCount = 0;
  const key = randomBytes(32), agent = Buffer.alloc(1024, 4); agent.writeUInt16LE(0x5a4d, 0);
  const agentPath = path.join(root, 'agent.exe'); fs.writeFileSync(agentPath, agent);
  const linuxAgent = Buffer.alloc(1024, 4); linuxAgent.set([0x7f,0x45,0x4c,0x46,2,1]); linuxAgent.writeUInt16LE(62,18);
  const linuxPath = path.join(root,'agent-linux'); fs.writeFileSync(linuxPath,linuxAgent);
  const publicUrl = options.publicUrl || 'https://mcp.example.test';
  const context = { userId: owner, sessionId: 'session-one', meshCookie: 'xid=synthetic', expiresAt: now + 3600, displayName: 'Owner', email: 'verified@example.test' };
  const other = { ...context, userId: stranger, sessionId: 'session-two', email: 'other@example.test' };
  let current = context;
  const encrypt = (value, aad) => { const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', key, iv); cipher.setAAD(Buffer.from(aad)); const bytes = Buffer.concat([cipher.update(value), cipher.final()]); return Buffer.concat([iv, cipher.getAuthTag(), bytes]).toString('base64'); };
  const decrypt = (value, aad) => { const bytes = Buffer.from(value, 'base64'), decipher = createDecipheriv('aes-256-gcm', key, bytes.subarray(0, 12)); decipher.setAAD(Buffer.from(aad)); decipher.setAuthTag(bytes.subarray(12, 28)); return Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString(); };
  const backend = {
    async provision(input) {
      groupCount++;
      const groupId = 'mesh/console/' + Buffer.alloc(48, groupCount).toString('base64');
      input.onGroupCreated(groupId);
      await options.provisionPause?.();
      if (options.failProvision) throw Object.assign(new Error('private upstream cookie must not escape'), { outcome: 'outcome_unknown' });
      const bytes = Buffer.from('private native enrollment settings #' + groupCount);
      return { groupId, ownerUserId: input.userId, settingsBase64: bytes.toString('base64'), settingsSha384: createHash('sha384').update(bytes).digest('hex') };
    },
    async checkOnline(input) { onlineCount++; return { online: options.online !== false, nodeId: input.nodeId }; }
  };
  const instance = createDevicePairing({
    db, dbPath, publicUrl, encrypt, decrypt, time: () => now, meshBaseUrl: 'http://127.0.0.1:3896/console/',
    authenticateDashboard: () => current, dashboardCsrf: () => 'synthetic-csrf',
    requireDashboardCsrf(req) { if (req.get('origin') !== publicUrl || (req.get('x-csrf-token') || req.body?.csrf) !== 'synthetic-csrf') throw Object.assign(new Error('invalid CSRF'), { status: 403 }); },
    resolveDashboardSession: (sid, userId) => current?.sessionId === sid && current?.userId === userId ? current : null,
    artifacts: { nativeAgent: { path: agentPath, sha384: createHash('sha384').update(agent).digest('hex'), size: agent.length }, bootstrap: { url: publicUrl + '/install/windows-bootstrap.ps1', sha256: 'a'.repeat(64) }, nodeRuntime: pin, ...(options.linux ? {linuxAgent:{path:linuxPath,sha384:createHash('sha384').update(linuxAgent).digest('hex'),size:linuxAgent.length}} : {}) },
    backend, maxPending: options.maxPending || 100
  });
  const guards = [];
  t.after(() => { for (const guard of guards) guard.close(); instance.close(); db.close(); key.fill(0); fs.rmSync(root, { recursive: true, force: true }); });
  return {
    ...instance, db, dbPath, context, other, agentPath, linuxPath, setCurrent: value => { current = value; },
    advance: amount => { now += amount; }, now: () => now,
    groupCount: () => groupCount, onlineCount: () => onlineCount,
    guard() { const value = admission.createDeviceAdmissionGuard({ databasePath: dbPath, now: () => now }); guards.push(value); return value; }
  };
}
const start = f => f.start({ hostname: 'TEST-SERVER', platform: 'win32', architecture: 'x64' });
async function approved(f) { const challenge = start(f); await f.approve(f.context, { userCode: challenge.userCode }); return challenge; }
async function bound(f, hex = 'ab'.repeat(48)) {
  const challenge = await approved(f), packet = f.redeem(challenge), binding = f.bind({ ...challenge, nodeIdHex: hex });
  return { challenge, packet, binding };
}

test('challenge stores only hashes; no account or group exists before explicit approval', t => {
  const f = fixture(t), challenge = start(f), row = f.db.prepare('SELECT * FROM abit_device_pairings').get();
  assert.equal(f.groupCount(), 0);
  assert.equal(row.owner_user_id, null);
  assert.equal(row.state, 'pending');
  assert.equal(JSON.stringify(row).includes(challenge.deviceToken), false);
  assert.equal(JSON.stringify(row).includes(challenge.userCode), false);
  assert.match(challenge.userCode, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  assert.equal(challenge.intervalSeconds, 5);
  assert.match(challenge.verificationUriComplete, /\/pair\/approve\?code=/);
});
test('one approved principal owns only its private group; one-use encrypted package', async t => {
  const f = fixture(t), challenge = await approved(f), row = f.db.prepare('SELECT * FROM abit_device_pairings').get();
  assert.equal(row.owner_user_id, owner);
  assert.equal(row.owner_session_id, f.context.sessionId);
  assert.ok(row.package_enc);
  assert.equal(row.package_enc.includes('private native'), false);
  const packet = f.redeem(challenge);
  assert.equal(packet.ownerUserId, owner);
  assert.equal(packet.groupId, row.group_id);
  assert.equal(packet.nodeRuntime.version, '24.24.0');
  assert.equal(f.db.prepare('SELECT package_enc,state FROM abit_device_pairings').get().package_enc, null);
  assert.throws(() => f.redeem(challenge), { code: 'PAIRING_PACKAGE_UNAVAILABLE' });
  assert.equal(f.groupCount(), 1);
});
test('concurrent approval makes exactly one native mutation and cannot retarget ownership', async t => {
  let release; const pause = new Promise(resolve => { release = resolve; });
  const f = fixture(t, { provisionPause: () => pause }), challenge = start(f);
  const running = f.approve(f.context, { userCode: challenge.userCode });
  await assert.rejects(f.approve(f.other, { userCode: challenge.userCode }), { code: 'PAIRING_ALREADY_DECIDED' });
  release(); await running;
  assert.equal(f.groupCount(), 1);
  assert.equal(f.db.prepare('SELECT owner_user_id FROM abit_device_pairings').get().owner_user_id, owner);
});
test('uncertain provisioning is consumed and any known group remains revoked', async t => {
  const f = fixture(t, { failProvision: true }), challenge = start(f);
  await assert.rejects(f.approve(f.context, { userCode: challenge.userCode }), { code: 'PAIRING_PROVISION_UNCONFIRMED' });
  await assert.rejects(f.approve(f.context, { userCode: challenge.userCode }), { code: 'PAIRING_ALREADY_DECIDED' });
  assert.equal(f.groupCount(), 1);
  assert.equal(f.db.prepare('SELECT state FROM abit_device_admissions').get().state, 'revoked');
  assert.equal(f.db.prepare('SELECT package_enc FROM abit_device_pairings').get().package_enc, null);
});
test('device token is separate from public code; cross-pairing replay fails', async t => {
  const f = fixture(t), first = await approved(f), second = start(f);
  assert.throws(() => f.redeem({ ...first, deviceToken: second.deviceToken }), { code: 'PAIRING_DEVICE_UNAUTHORIZED' });
  assert.throws(() => f.redeem({ ...first, deviceToken: first.userCode }), { code: 'PAIRING_DEVICE_UNAUTHORIZED' });
  assert.throws(() => f.bind({ ...first, nodeIdHex: 'ab'.repeat(48) }), { code: 'PAIRING_BIND_UNAVAILABLE' });
});
test('strict certificate prebinding rejects unknown native identity and permits same-ID retry only', async t => {
  const f = fixture(t), { challenge, packet, binding } = await bound(f), guard = f.guard();
  assert.equal(guard.check({ groupId: packet.groupId, nodeId: 'node/console/' + 'Z'.repeat(64), managedHint: true }).allowed, false);
  assert.equal(guard.check({ groupId: packet.groupId, nodeId: binding.nodeId, managedHint: true }).allowed, true);
  assert.deepEqual(f.bind({ ...challenge, nodeIdHex: 'AB'.repeat(48) }), binding);
  assert.throws(() => f.bind({ ...challenge, nodeIdHex: 'cd'.repeat(48) }), { code: 'PAIRING_NODE_ALREADY_BOUND' });
  assert.equal(f.db.prepare('SELECT state FROM abit_device_admissions').get().state, 'accepted');
});
test('connected receipt requires native admission plus exact online proof', async t => {
  const f = fixture(t), { challenge, packet, binding } = await bound(f);
  const before = await f.poll(challenge); assert.equal(before.state, 'bound'); assert.equal(before.online, false); assert.equal(f.onlineCount(), 0);
  f.guard().check({ groupId: packet.groupId, nodeId: binding.nodeId, managedHint: true });
  f.advance(5);
  const after = await f.poll(challenge);
  assert.equal(after.state, 'connected'); assert.equal(after.online, true);
  assert.equal(after.nodeId, binding.nodeId); assert.equal(after.groupId, packet.groupId); assert.equal(after.ownerUserId, owner);
  await assert.rejects(f.poll(challenge), { code: 'PAIRING_POLL_TOO_FAST' });
});
test('expired code cannot deliver/bind; accepted native identity survives installer token expiry', async t => {
  const f = fixture(t), { challenge, packet, binding } = await bound(f), guard = f.guard();
  assert.equal(guard.check({ groupId: packet.groupId, nodeId: binding.nodeId, managedHint: true }).allowed, true);
  f.advance(901);
  await assert.rejects(f.poll(challenge), { code: 'PAIRING_DEVICE_EXPIRED' });
  assert.equal(guard.check({ groupId: packet.groupId, nodeId: binding.nodeId, managedHint: true }).allowed, true);
  f.cleanup(); assert.equal(f.db.prepare('SELECT count(*) n FROM abit_device_admissions').get().n, 1);
});
test('first native admission after lease expiry is denied and cannot be renewed by bind', async t => {
  const f = fixture(t), { challenge, packet, binding } = await bound(f), guard = f.guard();
  f.advance(901);
  assert.equal(guard.check({ groupId: packet.groupId, nodeId: binding.nodeId, managedHint: true }).allowed, false);
  assert.throws(() => f.bind({ ...challenge, nodeIdHex: 'ab'.repeat(48) }), { code: 'PAIRING_DEVICE_EXPIRED' });
});
test('owner-scoped revocation is durable against native tombstone restore or group movement', async t => {
  const f = fixture(t), { packet, binding } = await bound(f), guard = f.guard();
  assert.equal(guard.check({ groupId: packet.groupId, nodeId: binding.nodeId }).allowed, true);
  assert.throws(() => f.revoke(f.other, packet.pairingId), { code: 'PAIRING_NOT_FOUND' });
  assert.equal(f.listForUser(f.other).length, 0);
  f.revoke(f.context, packet.pairingId);
  assert.equal(guard.check({ groupId: packet.groupId, nodeId: binding.nodeId, managedHint: false }).allowed, false);
  assert.equal(guard.check({ groupId: 'mesh/console/' + 'Z'.repeat(64), nodeId: binding.nodeId, managedHint: false }).allowed, false);
  f.advance(86400); f.cleanup();
  assert.equal(f.db.prepare('SELECT state FROM abit_device_admissions').get().state, 'revoked');
});
test('logout/account replacement before package redemption fails closed without reassigning owner', async t => {
  const f = fixture(t), challenge = await approved(f);
  f.setCurrent(f.other);
  assert.throws(() => f.redeem(challenge), { code: 'PAIRING_APPROVAL_SESSION_EXPIRED' });
  assert.equal(f.db.prepare('SELECT owner_user_id,state FROM abit_device_pairings').get().state, 'approved');
});
test('anonymous capacity expires only never-approved rows', async t => {
  const f = fixture(t, { maxPending: 2 });
  start(f); start(f);
  assert.throws(() => start(f), { code: 'PAIRING_CAPACITY_REACHED' });
  f.advance(901); start(f);
  assert.equal(f.db.prepare('SELECT count(*) n FROM abit_device_pairings').get().n, 1);
});
test('fixed artifact is hash checked, token protected and revoked immediately', async t => {
  const f = fixture(t), challenge = await approved(f);
  assert.equal((await f.agentBytes(challenge)).length, 1024);
  fs.writeFileSync(f.agentPath, Buffer.alloc(1024, 0));
  await assert.rejects(f.agentBytes(challenge), { code: 'PAIRING_ARTIFACT_INVALID' });
  f.revoke(f.context, challenge.pairingId);
  await assert.rejects(f.agentBytes(challenge), { code: 'PAIRING_ARTIFACT_UNAVAILABLE' });
});
test('browser approval retains same-origin native form policy, CSRF and account pin', async t => {
  const app = express(), server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => { server.closeAllConnections(); server.close(resolve); }));
  const base = 'http://127.0.0.1:' + server.address().port, f = fixture(t, { publicUrl: base }), challenge = start(f);
  app.use(f.router);
  const get = await fetch(base + '/pair/approve?code=' + challenge.userCode);
  assert.equal(get.headers.get('referrer-policy'), 'same-origin');
  const body = await get.text();
  assert.match(body, /verified@example.test/);
  assert.match(body, /name="sessionId"/);
  const submit = (origin, sid = f.context.sessionId) => fetch(base + '/pair/approve', { method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ csrf: 'synthetic-csrf', sessionId: sid, userCode: challenge.userCode, decision: 'approve' }) });
  assert.equal((await submit('null')).status, 403);
  assert.equal((await submit('https://foreign.example')).status, 403);
  f.setCurrent(f.other);
  assert.equal((await submit(base)).status, 409);
  assert.equal(f.groupCount(), 0);
  f.setCurrent(f.context);
  assert.equal((await submit(base)).status, 200);
  assert.equal(f.groupCount(), 1);
});

test('Linux pairing is disabled without a verified Linux artifact and unsupported architectures fail closed', t=>{
  const f=fixture(t);
  assert.throws(()=>f.start({hostname:'LINUX-QA',platform:'linux',architecture:'x64'}),{code:'PAIRING_DEVICE_INVALID'});
  const g=fixture(t,{linux:true});
  assert.throws(()=>g.start({hostname:'LINUX-QA',platform:'linux',architecture:'arm64'}),{code:'PAIRING_DEVICE_INVALID'});
});
test('Linux pairing delivers only its ELF binary, preserves authorization and binds exact native identity',async t=>{
  const f=fixture(t,{linux:true});
  const challenge=f.start({hostname:'LINUX-QA',platform:'linux',architecture:'x64'});
  await assert.rejects(f.agentBytes(challenge),{code:'PAIRING_ARTIFACT_UNAVAILABLE'});
  await f.approve(f.context,{userCode:challenge.userCode});
  const packet=f.redeem(challenge);
  assert.equal(packet.platform,'linux');
  assert.equal(packet.nodeRuntime,undefined);
  assert.equal(packet.bootstrap,undefined);
  assert.equal(packet.nativeAgent.sha384,createHash('sha384').update(fs.readFileSync(f.linuxPath)).digest('hex'));
  assert.deepEqual(await f.agentBytes(challenge),fs.readFileSync(f.linuxPath));
  const hex='ce'.repeat(48), binding=f.bind({...challenge,nodeIdHex:hex}), guard=f.guard();
  assert.equal(guard.check({groupId:packet.groupId,nodeId:binding.nodeId,managedHint:true}).allowed,true);
  assert.equal((await f.poll(challenge)).state,'connected');
  const win=await approved(f), winPackage=f.redeem(win);
  assert.equal(winPackage.platform,'win32'); assert.ok(winPackage.nodeRuntime);
  assert.deepEqual(await f.agentBytes(win),fs.readFileSync(f.agentPath));
});
test('Linux pairing denies modified native artifact',async t=>{
  const f=fixture(t,{linux:true}), challenge=f.start({hostname:'LINUX-QA',platform:'linux',architecture:'x64'});
  await f.approve(f.context,{userCode:challenge.userCode});
  f.redeem(challenge);
  const altered=fs.readFileSync(f.linuxPath); altered[100]^=1; fs.writeFileSync(f.linuxPath,altered);
  await assert.rejects(f.agentBytes(challenge),{code:'PAIRING_ARTIFACT_INVALID'});
});
