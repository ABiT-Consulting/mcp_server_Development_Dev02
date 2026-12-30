import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createMeshDeviceProvisioningBackend, validatePairingSettings, PAIRING_GROUP_MARKER } from '../src/abit-mesh-device-provisioning.mjs';

const userId = 'user/console/~oidc:123456', groupId = 'mesh/console/' + 'A'.repeat(64);
const pairingId = '11111111-2222-4333-8444-555555555555', nodeId = 'node/console/' + 'B'.repeat(64);
const settings = changes => Buffer.from('\r\n' + Object.entries({ MeshName: 'ABiT - DEVICE', MeshType: '2', MeshID: '0x' + '00'.repeat(48), ServerID: 'ab'.repeat(48), MeshServer: 'wss://mcp.abit.ai:443/console/agent.ashx', ...changes }).map(([key, value]) => key + '=' + value).join('\r\n') + '\r\n');
function fixture(changes = {}) {
  const actions = [], group = { _id: groupId, mtype: 2, desc: PAIRING_GROUP_MARKER + pairingId, creatorid: userId, links: { [userId]: { rights: 4294967295 } }, ...changes.group };
  const client = {
    async connect() { actions.push('connect'); return { _id: userId, siteadmin: 0, ...changes.identity }; },
    async listDevices() { actions.push('devices'); if (changes.mfaPending) throw Error('MFA_REQUIRED'); return changes.devices || []; },
    async createDeviceGroup(input) { actions.push('create'); assert.match(input.description, /^ABIT-PAIRING\/v1:/); if (changes.unknown) throw Object.assign(new Error('outcome unknown'), { outcome: 'outcome_unknown' }); return { groupId }; },
    async listGroups() { actions.push('groups'); return [group]; },
    close() { actions.push('close'); }
  };
  const backend = createMeshDeviceProvisioningBackend({
    baseUrl: 'http://127.0.0.1:3896/console/', publicUrl: 'https://mcp.abit.ai',
    meshFactory: cookie => { assert.equal(cookie, 'xid=fixture'); return client; },
    downloadSettings: async (url, options) => {
      actions.push('settings'); assert.equal(url.origin, 'http://127.0.0.1:3896'); assert.equal(url.pathname, '/console/meshsettings'); assert.equal(url.searchParams.get('id'), groupId.split('/')[2]);
      assert.equal(options.cookie, 'xid=fixture'); return changes.settings || settings();
    }
  });
  const input = { pairingId, hostname: 'DEVICE', userId, meshCookie: 'xid=fixture', onGroupCreated(id) { assert.equal(id, groupId); actions.push('register'); } };
  return { backend, input, actions, group };
}
test('native Google subject creates only its own group and registers it before package retrieval', async () => {
  const f = fixture(), result = await f.backend.provision(f.input);
  assert.equal(result.ownerUserId, userId); assert.equal(result.groupId, groupId);
  assert.equal(result.settingsSha384, createHash('sha384').update(settings()).digest('hex'));
  assert.deepEqual(f.actions, ['connect', 'devices', 'create', 'register', 'groups', 'settings', 'close']);
});
test('foreign principal, pending MFA and restricted account cannot create a group', async t => {
  for (const changes of [{ identity: { _id: 'user/console/~oidc:other' } }, { mfaPending: true }, { identity: { siteadmin: 64 } }]) await t.test(JSON.stringify(changes), async () => {
    const f = fixture(changes); await assert.rejects(f.backend.provision(f.input)); assert.equal(f.actions.includes('create'), false); assert.equal(f.actions.at(-1), 'close');
  });
});
test('owner/creator/domain/type/marker/exclusive link readback must match', async t => {
  const variants = [
    { creatorid: 'user/console/another' }, { mtype: 1 }, { desc: PAIRING_GROUP_MARKER + 'different' },
    { _id: 'mesh/other/' + 'A'.repeat(64) },
    { links: { [userId]: { rights: 8 } } },
    { links: { [userId]: { rights: 4294967295 }, 'user/console/other': { rights: 4294967295 } } }
  ];
  for (const group of variants) await t.test(JSON.stringify(group), async () => {
    const f = fixture({ group }); await assert.rejects(f.backend.provision(f.input), { code: 'PAIRING_GROUP_UNCONFIRMED' });
    assert.equal(f.actions.includes('register'), true); assert.equal(f.actions.includes('settings'), false);
  });
});
test('uncertain group creation is never replayed or followed by settings download', async () => {
  const f = fixture({ unknown: true });
  await assert.rejects(f.backend.provision(f.input), error => error.outcome === 'outcome_unknown');
  assert.equal(f.actions.filter(x => x === 'create').length, 1);
  assert.equal(f.actions.includes('settings'), false);
});
test('durable admission registration is required before secret settings download', async () => {
  const f = fixture(); delete f.input.onGroupCreated;
  await assert.rejects(f.backend.provision(f.input), { code: 'PAIRING_REGISTRY_REQUIRED' }); assert.equal(f.actions.includes('settings'), false);
});
test('native settings bind exact mesh/server URL and reject injected controls or override keys', async t => {
  const invalid = [
    settings({ MeshID: '0x' + 'ff'.repeat(48) }), settings({ MeshType: '1' }), settings({ ServerID: 'short' }),
    settings({ MeshServer: 'wss://foreign.example/console/agent.ashx' }), settings({ MeshServer: 'wss://mcp.abit.ai/console/agent.ashx?secret=1' }),
    settings({ MeshServer: 'wss://mcp.abit.ai/other/agent.ashx' }), settings({ MeshName: 'foo\nfileName=other' }),
    settings({ meshServiceName: 'AnotherService' }), settings({ translation: '{not JSON}' }), settings({ webSocketMaskOverride: 'run' }),
    Buffer.concat([settings(), Buffer.from('MeshName=Duplicate\r\n')]), Buffer.alloc(131073, 65)
  ];
  for (let i = 0; i < invalid.length; i++) await t.test(String(i), () => assert.throws(() => validatePairingSettings(invalid[i], { groupId, publicUrl: 'https://mcp.abit.ai' }), { code: 'PAIRING_SETTINGS_INVALID' }));
});
test('stock translations and websocket mask are retained byte-for-byte within the reviewed bound', () => {
  const bytes = settings({ translation: JSON.stringify({ en: { label: 'X'.repeat(40000) } }), webSocketMaskOverride: '1' });
  const value = validatePairingSettings(bytes, { groupId, publicUrl: 'https://mcp.abit.ai' });
  assert.deepEqual(Buffer.from(value.settingsBase64, 'base64'), bytes);
  assert.equal(value.settingsSha384, createHash('sha384').update(bytes).digest('hex'));
});
test('online confirmation checks exact expected node and exclusive group', async () => {
  const f = fixture({ devices: [{ _id: nodeId, meshid: groupId, conn: 1, name: 'DEVICE' }] });
  const proof = await f.backend.checkOnline({ ...f.input, groupId, nodeId });
  assert.deepEqual(proof, { online: true, nodeId, name: 'DEVICE' });
  const bad = fixture({ devices: [{ _id: 'node/console/' + 'C'.repeat(64), meshid: groupId, conn: 1 }] });
  await assert.rejects(bad.backend.checkOnline({ ...bad.input, groupId, nodeId }), { code: 'PAIRING_NODE_MISMATCH' });
});

test('device group wire request remains scoped and uncertain mutation is never replayed', async t => {
  const http = await import('node:http'), { WebSocketServer } = await import('ws'), { MeshClient } = await import('../src/abit-mesh-client.mjs');
  for (const behavior of ['success', 'disconnect']) await t.test(behavior, async inner => {
    const server = http.createServer(), wss = new WebSocketServer({ noServer: true }), sockets = new Set(), sent = [];
    server.on('upgrade', (req, socket, head) => wss.handleUpgrade(req, socket, head, ws => {
      sockets.add(ws); ws.on('close', () => sockets.delete(ws));
      ws.send(JSON.stringify({ action: 'userinfo', userinfo: { _id: userId, siteadmin: 0 } }));
      ws.on('message', raw => {
        const message = JSON.parse(raw); sent.push(message);
        if (message.action === 'createmesh') {
          assert.equal(message.meshtype, 2); assert.equal(message.desc, PAIRING_GROUP_MARKER + pairingId);
          assert.equal(Object.hasOwn(message, 'siteadmin'), false); assert.equal(Object.hasOwn(message, 'userid'), false);
          if (behavior === 'disconnect') ws.close();
          else ws.send(JSON.stringify({ action: 'createmesh', responseid: message.responseid, result: 'ok', meshid: groupId }));
        } else if (message.action === 'meshes') ws.send(JSON.stringify({ action: 'meshes', tag: message.tag, meshes: [{ _id: groupId, mtype: 2, creatorid: userId, creatorname: 'Google owner' }] }));
      });
    }));
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const client = new MeshClient({ baseUrl: 'http://127.0.0.1:' + server.address().port + '/console/', cookie: 'xid=synthetic', timeoutMs: 1000 });
    inner.after(async () => { client.close(); for (const socket of sockets) socket.terminate(); await new Promise(resolve => wss.close(resolve)); await new Promise(resolve => server.close(resolve)); });
    const operation = client.createDeviceGroup({ name: 'ABiT - fixture', description: PAIRING_GROUP_MARKER + pairingId });
    if (behavior === 'disconnect') await assert.rejects(operation, error => error.code === 'OUTCOME_UNKNOWN' && error.outcome === 'unknown');
    else {
      assert.deepEqual(await operation, { groupId });
      const groups = await client.listGroups(); assert.equal(groups[0].creatorid, userId);
    }
    assert.equal(sent.filter(message => message.action === 'createmesh').length, 1);
    await assert.rejects(client.createDeviceGroup({ name: 'bad\nname', description: PAIRING_GROUP_MARKER + pairingId }), { code: 'INVALID_ARGUMENT' });
  });
});
