import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { DatabaseSync } from 'node:sqlite';
import { Script, createContext } from 'node:vm';
import admission from '../src/abit-device-admission.cjs';
import { MESH_DEVICE_ADMISSION_PATCH, reviewedAdmissionGuardSource, patchMeshDeviceAdmissionSource, applyDeviceAdmissionPatch, verifyDeviceAdmissionPatch } from '../scripts/abit-mesh-device-admission-patch.mjs';

const require = createRequire(import.meta.url), originalPath = path.join(path.dirname(require.resolve('meshcentral/package.json')), 'meshagent.js');
const installed = fs.readFileSync(originalPath), hash = data => createHash('sha256').update(data).digest('hex');
const installedHash = hash(installed);
// Reconstruct only isolated fixture bytes when the reviewed patch is already installed.
const patchModule = fs.readFileSync(new URL('../scripts/abit-mesh-device-admission-patch.mjs', import.meta.url), 'utf8');
const snippets = new Script(patchModule.slice(patchModule.indexOf('const HEADER ='), patchModule.indexOf('function replaceOnce(')) +
  ';({HEADER,RECOVERY_BEFORE,RECOVERY_AFTER,NODE_BEFORE,NODE_AFTER,CLEANUP_BEFORE,CLEANUP_AFTER})').runInNewContext();
function originalFixtureSource(input) {
  const bytes = Buffer.from(input), digest = hash(bytes);
  assert.ok([MESH_DEVICE_ADMISSION_PATCH.originalSha256, MESH_DEVICE_ADMISSION_PATCH.patchedSha256].includes(digest), 'unknown native admission fixture source');
  if (digest === MESH_DEVICE_ADMISSION_PATCH.originalSha256) return bytes;
  const source = bytes.toString('utf8'), nl = source.includes('\r\n') ? '\r\n' : '\n', lines = value => value.replace(/\r?\n/g, nl);
  const restored = Buffer.from(source
    .replace('"use strict";' + lines(snippets.HEADER), '"use strict";')
    .replace(lines(snippets.RECOVERY_AFTER), lines(snippets.RECOVERY_BEFORE))
    .replace(lines(snippets.NODE_AFTER), snippets.NODE_BEFORE)
    .replace(lines(snippets.CLEANUP_AFTER), snippets.CLEANUP_BEFORE));
  assert.equal(hash(restored), MESH_DEVICE_ADMISSION_PATCH.originalSha256);
  return restored;
}
const original = originalFixtureSource(installed);
const groupId = 'mesh/console/' + 'A'.repeat(64), nodeId = 'node/console/' + 'B'.repeat(64), otherGroup = 'mesh/console/' + 'C'.repeat(64);
const patched = patchMeshDeviceAdmissionSource(original).toString();
function fixture(t, { schema = true } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'abit-admission-test-')), databasePath = path.join(root, 'auth.sqlite');
  const db = new DatabaseSync(databasePath);
  if (process.platform !== 'win32') { fs.chmodSync(root, 0o700); fs.chmodSync(databasePath, 0o600); }
  if (schema) admission.prepareDeviceAdmissionRegistry(db);
  const guards = [];
  t.after(() => { for (const guard of guards) guard.close(); db.close(); fs.rmSync(root, { recursive: true, force: true }); });
  return { root, db, databasePath, guard() { const value = admission.createDeviceAdmissionGuard({ databasePath, now: () => 1000 }); guards.push(value); return value; },
    bind(state = 'bound', expiry = 2000) { db.prepare('INSERT INTO abit_device_admissions(group_id,pairing_id,owner_user_id,node_id,state,first_admit_until,accepted_at) VALUES (?,?,?,?,?,?,?)').run(groupId, 'fixture-pairing', 'user/console/~oidc:1', nodeId, state, expiry, state === 'accepted' ? 500 : null); } };
}
test('native guard leaves unmanaged existing pilot groups unchanged and denies unknown marked groups', t => {
  const f = fixture(t), guard = f.guard();
  assert.equal(guard.check({ groupId, nodeId }).allowed, true);
  assert.equal(guard.check({ groupId, nodeId, managedHint: true }).allowed, false);
  assert.equal(guard.check({ groupId, nodeId: 'node/another/' + 'B'.repeat(64) }).allowed, false);
});
test('only a prebound certificate admits once; all future reconnects persist past first lease', t => {
  const f = fixture(t); f.bind(); const first = f.guard(), second = f.guard();
  assert.equal(first.check({ groupId, nodeId, mayAdmit: false }).allowed, false);
  assert.equal(first.check({ groupId, nodeId }).reason, 'first_admission');
  assert.equal(second.check({ groupId, nodeId }).allowed, true);
  f.db.prepare('UPDATE abit_device_admissions SET first_admit_until=1').run();
  assert.equal(first.check({ groupId, nodeId }).allowed, true);
  assert.equal(first.check({ groupId: otherGroup, nodeId }).allowed, false);
});
test('revoked and expired unadmitted certificates are rejected even with no marker', t => {
  const f = fixture(t); f.bind('bound', 900); const guard = f.guard();
  assert.equal(guard.check({ groupId, nodeId }).allowed, false);
  f.db.prepare("UPDATE abit_device_admissions SET state='revoked',first_admit_until=99999").run();
  assert.equal(guard.check({ groupId, nodeId, managedHint: false }).allowed, false);
});
test('missing schema is not silently recreated and failed guard construction closes its handle', t => {
  const f = fixture(t, { schema: false });
  assert.throws(() => f.guard());
  assert.throws(() => admission.assertDeviceAdmissionRegistry(f.databasePath));
  assert.equal(f.db.prepare("SELECT count(*) n FROM sqlite_master WHERE name='abit_device_admissions'").get().n, 0);
  admission.prepareDeviceAdmissionRegistry(f.db);
  assert.deepEqual(admission.assertDeviceAdmissionRegistry(f.databasePath), { ready: true, schema: 1 });
  assert.equal(f.guard().check({ groupId, nodeId }).allowed, true);
});
test('removing/replacing the registry path permanently fences an already cached guard', t => {
  const f = fixture(t); f.bind('accepted'); const guard = f.guard();
  assert.equal(guard.check({ groupId, nodeId }).allowed, true);
  const moved = path.join(f.root, 'original.sqlite');
  if (process.platform === 'win32') {
    assert.throws(() => fs.renameSync(f.databasePath, moved), { code: 'EBUSY' });
    const actual = fs.lstatSync;
    const mocked = t.mock.method(fs, 'lstatSync', (filename, options) => { const value = actual(filename, options); return filename === f.databasePath ? new Proxy(value, { get(target, key) { return key === 'ino' ? target.ino + 1n : Reflect.get(target, key); } }) : value; });
    assert.equal(guard.check({ groupId, nodeId }).allowed, false);
    mocked.mock.restore();
    assert.equal(guard.check({ groupId, nodeId }).allowed, false);
    return;
  }
  fs.renameSync(f.databasePath, moved);
  const replacement = new DatabaseSync(f.databasePath);
  admission.prepareDeviceAdmissionRegistry(replacement); replacement.close();
  if (process.platform !== 'win32') fs.chmodSync(f.databasePath, 0o600);
  assert.equal(guard.check({ groupId, nodeId }).allowed, false);
  fs.unlinkSync(f.databasePath); fs.renameSync(moved, f.databasePath);
  assert.equal(guard.check({ groupId, nodeId }).allowed, false);
});
test('path disappearance fails closed, including unmanaged agents while registry availability is unknown', t => {
  const f = fixture(t); const guard = f.guard();
  const moved = path.join(f.root, 'removed.sqlite');
  if (process.platform === 'win32') {
    assert.throws(() => fs.renameSync(f.databasePath, moved), { code: 'EBUSY' });
    const actual = fs.lstatSync;
    const mocked = t.mock.method(fs, 'lstatSync', (filename, options) => { if (filename === f.databasePath) throw Object.assign(new Error('missing fixture'), { code: 'ENOENT' }); return actual(filename, options); });
    assert.equal(guard.check({ groupId, nodeId }).allowed, false);
    mocked.mock.restore();
    assert.equal(guard.check({ groupId, nodeId }).allowed, false);
    return;
  }
  fs.renameSync(f.databasePath, moved);
  assert.equal(guard.check({ groupId, nodeId }).allowed, false);
  fs.renameSync(moved, f.databasePath);
  assert.equal(guard.check({ groupId, nodeId }).allowed, false);
});
test('reviewed patch is byte deterministic, idempotent and rejects unknown source', () => {
  assert.equal(hash(original), MESH_DEVICE_ADMISSION_PATCH.originalSha256);
  assert.deepEqual(originalFixtureSource(original), original);
  assert.deepEqual(originalFixtureSource(Buffer.from(patched)), original);
  assert.throws(() => originalFixtureSource(Buffer.concat([Buffer.from(patched), Buffer.from('\n')])));
  assert.equal(hash(Buffer.from(patched)), MESH_DEVICE_ADMISSION_PATCH.patchedSha256);
  assert.deepEqual(patchMeshDeviceAdmissionSource(Buffer.from(patched)), Buffer.from(patched));
  assert.throws(() => patchMeshDeviceAdmissionSource(Buffer.concat([original, Buffer.from('\n')])), { code: 'MESH_ADMISSION_PATCH_HASH' });
  new Script(patched);
});
test('explicit patch application writes only an isolated fixture and verifies its adjacent guard', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'abit-admission-patch-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'meshcentral', version: '1.3.2' }));
  fs.writeFileSync(path.join(root, 'meshagent.js'), original);
  await assert.rejects(verifyDeviceAdmissionPatch({ meshRoot: root }), { code: 'MESH_ADMISSION_PATCH_REQUIRED' });
  assert.equal((await applyDeviceAdmissionPatch({ meshRoot: root })).changed, true);
  assert.equal((await applyDeviceAdmissionPatch({ meshRoot: root })).changed, false);
  assert.equal((await verifyDeviceAdmissionPatch({ meshRoot: root })).guardSha256, MESH_DEVICE_ADMISSION_PATCH.guardSha256);
  fs.appendFileSync(path.join(root, 'abit-device-admission.cjs'), '\n');
  await assert.rejects(verifyDeviceAdmissionPatch({ meshRoot: root }), { code: 'MESH_ADMISSION_GUARD_HASH' });
  assert.equal(hash(fs.readFileSync(originalPath)), installedHash);
});

const header = patched.slice(patched.indexOf('// ABiT pairing admission'), patched.indexOf('// Return true if the source IP'));
const nodeBlock = patched.slice(patched.indexOf('            const nodeExists ='), patched.indexOf('            if (isAgentConnectionAllowedByEnrollmentPolicy'));
const recoveryBlock = patched.slice(patched.indexOf('        if (obj.agentInfo.capabilities & 0x40) {'), patched.indexOf('          // Recovery agents must belong'));
const cleanupBlock = patched.slice(patched.indexOf('        // Perform timer cleanup'), patched.indexOf('        // Perform aggressive cleanup'));
function runtime(guard, options = {}) {
  const checks = [], intervals = [], deadlines = [], clears = [], closed = [];
  const obj = { dbMeshKey: otherGroup, dbNodeKey: nodeId, authenticated: 1, agentInfo: { capabilities: 0 }, close(code) { closed.push(code); this.authenticated = -1; } };
  const context = createContext({
    require(name) { assert.equal(name, './abit-device-admission.cjs'); return { createDeviceAdmissionGuard() { return { check(input) { checks.push(input); return guard.check(input); } }; } }; },
    obj, nodes: [{ _id: nodeId, meshid: groupId }], err: null,
    args: {}, parent: { parent: { config: { settings: { abitdeviceadmissiondatabase: '/private/auth.sqlite' } } }, meshes: { [groupId]: { desc: 'ABIT-PAIRING/v1:fixture' } } },
    db: { Get(id, callback) { assert.equal(id, nodeId); if (!options.hangLookup) callback(null, [{ _id: nodeId, meshid: options.currentGroup || groupId }]); } },
    setInterval(callback, ms) { const item = { callback, ms, unref() {} }; intervals.push(item); return item; },
    clearInterval(value) { clears.push(value); },
    setTimeout(callback, ms) { const item = { callback, ms }; deadlines.push(item); return item; },
    clearTimeout(value) { clears.push(value); }
  });
  new Script(header).runInContext(context);
  return { context, obj, checks, intervals, deadlines, clears, closed,
    execute(block) { new Script('(function(){\n' + block + '\n})();').runInContext(context); } };
}
test('actual patched admission block uses server-side group and tears down an active revoked connection', t => {
  const f = fixture(t); f.bind(); const guard = f.guard(), r = runtime(guard);
  r.execute(nodeBlock);
  assert.equal(r.checks[0].groupId, groupId); assert.equal(r.checks[0].nodeId, nodeId);
  assert.equal(r.intervals[0].ms, 5000); assert.equal(r.closed.length, 0);
  f.db.prepare("UPDATE abit_device_admissions SET state='revoked'").run();
  r.intervals[0].callback();
  assert.deepEqual(r.closed, [1]); assert.equal(r.deadlines[0].ms, 3000);
  r.execute(cleanupBlock);
  assert.ok(r.clears.includes(r.intervals[0]));
});
test('actual patched block rejects registry failure and malformed existing nodes before native setup', () => {
  const r = runtime({ check: () => ({ allowed: false, managed: true }) });
  r.execute(nodeBlock); assert.deepEqual(r.closed, [1]); assert.equal(r.intervals.length, 0);
  const bad = runtime({ check: () => ({ allowed: true, managed: false }) });
  bad.context.nodes = [{ _id: nodeId }]; bad.execute(nodeBlock);
  assert.deepEqual(bad.closed, [1]); assert.equal(bad.checks.length, 0);
});
test('actual recovery branch cannot skip pairing admission even with an accepted matching key', () => {
  const r = runtime({ check: () => ({ allowed: true, managed: true }) });
  r.obj.agentInfo.capabilities = 0x40; r.execute(recoveryBlock + '\n}');
  assert.deepEqual(r.closed, [1]); assert.equal(r.checks[0].mayAdmit, false);
});
test('native DB lookup hang has bounded disconnect and both timer handles are cleaned', () => {
  const r = runtime({ check: () => ({ allowed: true, managed: true }) }, { hangLookup: true });
  r.execute(nodeBlock); r.intervals[0].callback();
  assert.equal(r.deadlines[0].ms, 3000); r.deadlines[0].callback(); assert.deepEqual(r.closed, [1]);
  r.execute(cleanupBlock); assert.ok(r.clears.includes(r.intervals[0])); assert.ok(r.clears.includes(r.deadlines[0]));
});

test('unproven public-ID claim cannot deny an existing legacy device in another group', t => {
  const f = fixture(t); f.bind(); const guard = f.guard();
  assert.equal(guard.check({ groupId: otherGroup, nodeId, managedHint: false }).allowed, true);
  f.db.prepare("UPDATE abit_device_admissions SET state='revoked'").run();
  assert.equal(guard.check({ groupId: otherGroup, nodeId, managedHint: false }).allowed, true);
  assert.equal(guard.check({ groupId, nodeId, managedHint: false }).allowed, false);
  f.db.prepare("UPDATE abit_device_admissions SET state='accepted',accepted_at=500").run();
  assert.equal(guard.check({ groupId: otherGroup, nodeId, managedHint: false }).allowed, false);
});

test('guard source tolerates checkout line endings but rejects any code change', () => {
  const guard = fs.readFileSync(new URL('../src/abit-device-admission.cjs', import.meta.url));
  const lf = Buffer.from(guard.toString().replace(/\r\n/g, '\n'));
  assert.deepEqual(reviewedAdmissionGuardSource(lf), lf);
  assert.deepEqual(reviewedAdmissionGuardSource(lf.toString().replace(/\n/g, '\r\n')), lf);
  assert.throws(() => reviewedAdmissionGuardSource(Buffer.concat([lf, Buffer.from('// changed')])), { code: 'MESH_ADMISSION_GUARD_HASH' });
});

test('removed legacy node cannot rejoin through a different group',t=>{
 const f=fixture(t), g=f.guard();
 assert.equal(g.check({nodeId,groupId}).allowed,true);
 f.db.prepare('INSERT INTO ar_removed_nodes VALUES (?,?,?,?)').run(nodeId,'admin','test',1);
 assert.equal(g.check({nodeId,groupId}).reason,'admin_removed');
 assert.equal(g.check({nodeId,groupId:'mesh/console/'+'T'.repeat(64)}).allowed,false);
 assert.equal(g.check({nodeId:'node/console/'+'F'.repeat(64),groupId}).allowed,true);
});
