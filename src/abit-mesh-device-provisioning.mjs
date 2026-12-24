import { createHash } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { MeshClient } from './abit-mesh-client.mjs';

export const PAIRING_GROUP_MARKER = 'ABIT-PAIRING/v1:';
const groupPattern = /^mesh\/[^/]*\/[A-Za-z0-9@$]{64}$/;
const userPattern = /^user\/[^/]*\/[^/]{1,256}$/;
const idPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const fault = (code, message) => Object.assign(new Error(message), { code });

function requestSettings(url, { cookie, tlsCa, timeoutMs = 15000 }) {
  return new Promise((resolve, reject) => {
    let bytes = 0, finished = false;
    const settle = (error, value) => { if (finished) return; finished = true; error ? reject(error) : resolve(value); };
    const request = (url.protocol === 'https:' ? https : http).get(url, {
      headers: { Cookie: cookie, Accept: 'application/octet-stream' }, ca: tlsCa, rejectUnauthorized: true
    }, response => {
      const chunks = [];
      if (response.statusCode !== 200) { response.resume(); settle(fault('PAIRING_SETTINGS_UNAVAILABLE', 'The native enrollment settings were not available.')); return; }
      response.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > 131072) { request.destroy(); settle(fault('PAIRING_SETTINGS_INVALID', 'The native enrollment settings exceeded their limit.')); }
        else chunks.push(chunk);
      });
      response.on('end', () => settle(null, Buffer.concat(chunks)));
      response.on('error', () => settle(fault('PAIRING_SETTINGS_UNAVAILABLE', 'The native enrollment settings could not be read.')));
    });
    const timer = setTimeout(() => { request.destroy(); settle(fault('PAIRING_SETTINGS_UNAVAILABLE', 'The native enrollment settings request expired.')); }, timeoutMs);
    request.on('close', () => clearTimeout(timer));
    request.on('error', () => settle(fault('PAIRING_SETTINGS_UNAVAILABLE', 'The native enrollment settings could not be read.')));
  });
}

export function validatePairingSettings(bytes, { groupId, publicUrl }) {
  if (!Buffer.isBuffer(bytes)) bytes = Buffer.from(bytes);
  if (bytes.length < 100 || bytes.length > 131072 || bytes.includes(0)) throw fault('PAIRING_SETTINGS_INVALID', 'Invalid native enrollment settings.');
  const values = new Map();
  for (const line of bytes.toString('utf8').split(/\r?\n/)) {
    if (!line) continue;
    const index = line.indexOf('='), key = line.slice(0, index), value = line.slice(index + 1);
    if (index < 1 || values.has(key) || !['MeshName', 'MeshType', 'MeshID', 'ServerID', 'MeshServer', 'ignoreProxyFile', 'webSocketMaskOverride', 'translation'].includes(key) || /[\x00-\x1f\x7f]/.test(value)) throw fault('PAIRING_SETTINGS_INVALID', 'Unexpected native enrollment settings.');
    values.set(key, value);
  }
  if (!groupPattern.test(groupId) || values.get('MeshType') !== '2' || !/^0x[0-9a-f]{96}$/i.test(values.get('MeshID') || '') || !/^[0-9a-f]{96}$/i.test(values.get('ServerID') || '') ||
      !values.get('MeshName') || values.get('MeshName').length > 128 || (values.has('ignoreProxyFile') && values.get('ignoreProxyFile') !== '1')) throw fault('PAIRING_SETTINGS_INVALID', 'Unexpected native enrollment settings.');
  if (values.has('webSocketMaskOverride') && !['0', '1'].includes(values.get('webSocketMaskOverride'))) throw fault('PAIRING_SETTINGS_INVALID', 'Unexpected native websocket setting.');
  if (values.has('translation')) { let translated; try { translated = JSON.parse(values.get('translation')); } catch { throw fault('PAIRING_SETTINGS_INVALID', 'Invalid native translations.'); } if (!translated || typeof translated !== 'object' || Array.isArray(translated)) throw fault('PAIRING_SETTINGS_INVALID', 'Invalid native translations.'); }
  const expectedHex = Buffer.from(groupId.split('/')[2].replace(/@/g, '+').replace(/\$/g, '/'), 'base64').toString('hex');
  if (values.get('MeshID').slice(2).toLowerCase() !== expectedHex) throw fault('PAIRING_SETTINGS_INVALID', 'Enrollment settings do not match the approved group.');
  const publicOrigin = new URL(publicUrl), target = new URL(values.get('MeshServer'));
  if (target.protocol !== 'wss:' || target.hostname !== publicOrigin.hostname || (target.port || '443') !== (publicOrigin.port || '443') ||
      target.pathname !== '/console/agent.ashx' || target.username || target.password || target.search || target.hash) throw fault('PAIRING_SETTINGS_INVALID', 'Enrollment settings do not match the configured native endpoint.');
  return { settingsBase64: bytes.toString('base64'), settingsSha384: createHash('sha384').update(bytes).digest('hex') };
}

export function createMeshDeviceProvisioningBackend({ baseUrl, publicUrl, tlsCa, meshFactory, downloadSettings = requestSettings }) {
  const base = new URL(baseUrl);
  if (base.username || base.password || base.hash || base.search || (base.protocol !== 'https:' && !(base.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname))) || base.pathname !== '/console/') throw new Error('Pairing requires the configured native console endpoint.');
  const factory = meshFactory || (cookie => new MeshClient({ baseUrl, cookie, tlsCa, timeoutMs: 15000 }));
  async function identity(client, input) {
    if (!userPattern.test(input.userId || '') || typeof input.meshCookie !== 'string' || !input.meshCookie || /[\r\n\0]/.test(input.meshCookie)) throw fault('PAIRING_IDENTITY_INVALID', 'A verified signed-in account is required.');
    const user = await client.connect();
    if (user._id !== input.userId || ((user.siteadmin || 0) !== 4294967295 && ((user.siteadmin || 0) & 64) !== 0)) throw fault('PAIRING_IDENTITY_INVALID', 'The signed-in account cannot create device groups.');
    // A normal read proves this is a full native session, not pending local MFA.
    await client.listDevices();
    return user;
  }
  function verifyGroup(group, input) {
    if (!group || group._id !== input.groupId || !groupPattern.test(group._id) || group.mtype !== 2 ||
        group._id.split('/')[1] !== input.userId.split('/')[1] || group.desc !== PAIRING_GROUP_MARKER + input.pairingId ||
        group.creatorid !== input.userId || Object.keys(group.links || {}).length !== 1 || group.links?.[input.userId]?.rights !== 4294967295) throw fault('PAIRING_GROUP_UNCONFIRMED', 'The private device group ownership could not be confirmed.');
  }
  return {
    async provision(input) {
      if (!idPattern.test(input.pairingId || '') || typeof input.hostname !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(input.hostname)) throw fault('PAIRING_TARGET_INVALID', 'Invalid device pairing target.');
      const client = factory(input.meshCookie);
      try {
        await identity(client, input);
        const created = await client.createDeviceGroup({ name: ('ABiT - ' + input.hostname).slice(0, 128), description: PAIRING_GROUP_MARKER + input.pairingId });
        if (!groupPattern.test(created.groupId || '')) throw fault('PAIRING_GROUP_UNCONFIRMED', 'The native service did not confirm the new group.');
        const target = { ...input, groupId: created.groupId };
        if (typeof input.onGroupCreated !== 'function') throw fault('PAIRING_REGISTRY_REQUIRED', 'A durable native admission registry is required.');
        input.onGroupCreated(created.groupId);
        verifyGroup((await client.listGroups()).find(group => group._id === target.groupId), target);
        const settingsUrl = new URL('meshsettings', base);
        settingsUrl.searchParams.set('id', target.groupId.split('/')[2]);
        const bytes = await downloadSettings(settingsUrl, { cookie: input.meshCookie, tlsCa });
        return { groupId: target.groupId, ownerUserId: input.userId, ...validatePairingSettings(bytes, { groupId: target.groupId, publicUrl }) };
      } finally { client.close(); }
    },
    async checkOnline(input) {
      const client = factory(input.meshCookie);
      try {
        await identity(client, input);
        verifyGroup((await client.listGroups()).find(group => group._id === input.groupId), input);
        const nodes = (await client.listDevices()).filter(node => node.meshid === input.groupId);
        if (nodes.some(node => node._id !== input.nodeId)) throw fault('PAIRING_NODE_MISMATCH', 'The private device group contains an unexpected identity.');
        const node = nodes.find(value => value._id === input.nodeId);
        return { online: Boolean(node && (node.conn & 1) === 1), nodeId: input.nodeId, name: node?.name || null };
      } finally { client.close(); }
    }
  };
}
