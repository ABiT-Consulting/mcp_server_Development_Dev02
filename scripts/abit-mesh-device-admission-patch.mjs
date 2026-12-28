import { createHash, randomBytes } from 'node:crypto';
import { lstat, open, readFile, rename, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Script } from 'node:vm';

const require = createRequire(import.meta.url);
const guardSource = fileURLToPath(new URL('../src/abit-device-admission.cjs', import.meta.url));
export const MESH_DEVICE_ADMISSION_PATCH = Object.freeze({
  patchId: 'abit-meshcentral-1.3.2-device-admission-1', meshVersion: '1.3.2',
  originalSha256: '5671c74da342f9f09bce24240d3a9320b7cab3f0a9f94d9f52bb40f8db25aba4',
  patchedSha256: '797a7d2bcd09ef17d6ea1e57a36eece866b9e1509f6f8539fb77b9223ea62c7c',
  previousGuardSha256: '6659431e16d4a5ad6e9e98e8bbe29215acc7694ce9eacf57623af6745b0d1229',
  guardSha256: 'd8df58bd559b5714cebba6a5f9f2564d6771c7c974b75d36b5c0b086ef7ad266'
});
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const fault = code => Object.assign(new Error(code), { code });
const HEADER = `
// ABiT pairing admission is checked only after native certificate proof.
// A durable registry prevents leaked settings, deleted Mesh tombstones and
// a revoked identity moved to a different group from re-enrolling.
const abitDeviceAdmissionGuards = new Map();
function checkAbitDeviceAdmission(settings, groupId, nodeId, managedHint, mayAdmit) {
    const filename = settings && settings.abitdeviceadmissiondatabase;
    if (filename == null) return { allowed: !managedHint, managed: !!managedHint };
    if (typeof filename !== 'string' || !filename) return { allowed: false, managed: true };
    try {
        let guard = abitDeviceAdmissionGuards.get(filename);
        if (!guard) {
            guard = require('./abit-device-admission.cjs').createDeviceAdmissionGuard({ databasePath: filename });
            abitDeviceAdmissionGuards.set(filename, guard);
        }
        return guard.check({ groupId: groupId, nodeId: nodeId, managedHint: managedHint, mayAdmit: mayAdmit });
    } catch (ex) { return { allowed: false, managed: true }; }
}
function isAbitPairingGroup(mesh) {
    return mesh && typeof mesh.desc === 'string' && mesh.desc.startsWith('ABIT-PAIRING/v1:');
}
`;
const RECOVERY_BEFORE = "        if (obj.agentInfo.capabilities & 0x40) {\n            if (args.disablerecoveryagent === true) { obj.close(1); return; }";
const RECOVERY_AFTER = "        if (obj.agentInfo.capabilities & 0x40) {\n" +
  "            const abitRecoveryAdmission = checkAbitDeviceAdmission(parent.parent.config.settings, obj.dbMeshKey, obj.dbNodeKey, isAbitPairingGroup(parent.meshes[obj.dbMeshKey]), false);\n" +
  "            if (!abitRecoveryAdmission.allowed || abitRecoveryAdmission.managed) { obj.close(1); return; }\n" +
  "            if (args.disablerecoveryagent === true) { obj.close(1); return; }";
const NODE_BEFORE = '            const nodeExists = ((nodes != null) && (nodes.length > 0));';
const NODE_AFTER = NODE_BEFORE + `
            if (err || (nodeExists && (nodes.length !== 1 || typeof nodes[0].meshid !== 'string'))) { obj.close(1); return; }
            const abitAuthoritativeGroup = nodeExists ? nodes[0].meshid : obj.dbMeshKey;
            const abitAdmission = checkAbitDeviceAdmission(parent.parent.config.settings, abitAuthoritativeGroup, obj.dbNodeKey, isAbitPairingGroup(parent.meshes[abitAuthoritativeGroup]), true);
            if (!abitAdmission.allowed) { obj.close(1); return; }
            if (abitAdmission.managed && !obj.abitAdmissionTimer) {
                let checking = false;
                obj.abitAdmissionTimer = setInterval(function () {
                    if (checking || obj.authenticated < 0) return;
                    checking = true;
                    obj.abitAdmissionLookupTimer = setTimeout(function () { if (obj.authenticated >= 0) obj.close(1); }, 3000);
                    db.Get(obj.dbNodeKey, function (error, current) {
                        checking = false;
                        clearTimeout(obj.abitAdmissionLookupTimer); delete obj.abitAdmissionLookupTimer;
                        if (obj.authenticated < 0) return;
                        if (error || !current || current.length !== 1 || typeof current[0].meshid !== 'string') { obj.close(1); return; }
                        const currentGroup = current[0].meshid;
                        const result = checkAbitDeviceAdmission(parent.parent.config.settings, currentGroup, obj.dbNodeKey, isAbitPairingGroup(parent.meshes[currentGroup]), false);
                        if (!result.allowed) obj.close(1);
                    });
                }, 5000);
                if (obj.abitAdmissionTimer.unref) obj.abitAdmissionTimer.unref();
            }
`;
const CLEANUP_BEFORE = '        // Perform timer cleanup';
const CLEANUP_AFTER = CLEANUP_BEFORE + '\n        if (obj.abitAdmissionTimer) { clearInterval(obj.abitAdmissionTimer); delete obj.abitAdmissionTimer; }\n        if (obj.abitAdmissionLookupTimer) { clearTimeout(obj.abitAdmissionLookupTimer); delete obj.abitAdmissionLookupTimer; }';
function replaceOnce(source, before, after) {
  if (source.split(before).length !== 2) throw fault('MESH_ADMISSION_PATCH_ANCHOR');
  return source.replace(before, after);
}
export function patchMeshDeviceAdmissionSource(input) {
  const bytes = Buffer.from(input), hash = sha(bytes);
  if (hash === MESH_DEVICE_ADMISSION_PATCH.patchedSha256) return bytes;
  if (hash !== MESH_DEVICE_ADMISSION_PATCH.originalSha256) throw fault('MESH_ADMISSION_PATCH_HASH');
  let source = bytes.toString('utf8');
  const nl = source.includes('\r\n') ? '\r\n' : '\n', lines = text => text.replace(/\r?\n/g, nl);
  source = replaceOnce(source, '"use strict";', '"use strict";' + lines(HEADER));
  source = replaceOnce(source, lines(RECOVERY_BEFORE), lines(RECOVERY_AFTER));
  source = replaceOnce(source, NODE_BEFORE, lines(NODE_AFTER));
  source = replaceOnce(source, CLEANUP_BEFORE, lines(CLEANUP_AFTER));
  new Script(source, { filename: 'meshagent.js' });
  const output = Buffer.from(source);
  if (sha(output) !== MESH_DEVICE_ADMISSION_PATCH.patchedSha256) throw fault('MESH_ADMISSION_PATCH_RESULT');
  return output;
}
async function regular(filename, maxBytes) {
  const stat = await lstat(filename);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > maxBytes) throw fault('MESH_ADMISSION_PATCH_FILE');
  return { bytes: await readFile(filename), stat };
}
export function reviewedAdmissionGuardSource(input) {
  const bytes = Buffer.from(Buffer.from(input).toString('utf8').replace(/\r\n/g, '\n'));
  if (sha(bytes) !== MESH_DEVICE_ADMISSION_PATCH.guardSha256) throw fault('MESH_ADMISSION_GUARD_HASH');
  return bytes;
}
async function snapshot(meshRoot) {
  const root = path.resolve(meshRoot || path.dirname(require.resolve('meshcentral/package.json')));
  const metadata = JSON.parse((await regular(path.join(root, 'package.json'), 1048576)).bytes);
  if (metadata.name !== 'meshcentral' || metadata.version !== MESH_DEVICE_ADMISSION_PATCH.meshVersion) throw fault('MESH_ADMISSION_PATCH_VERSION');
  const sourcePath = path.join(root, 'meshagent.js'), source = await regular(sourcePath, 8 * 1024 * 1024), hash = sha(source.bytes);
  if (![MESH_DEVICE_ADMISSION_PATCH.originalSha256, MESH_DEVICE_ADMISSION_PATCH.patchedSha256].includes(hash)) throw fault('MESH_ADMISSION_PATCH_HASH');
  const guard = await regular(guardSource, 128 * 1024);
  guard.bytes = reviewedAdmissionGuardSource(guard.bytes);
  return { root, sourcePath, source, hash, guard };
}
export async function verifyDeviceAdmissionPatch({ meshRoot } = {}) {
  const data = await snapshot(meshRoot);
  if (data.hash !== MESH_DEVICE_ADMISSION_PATCH.patchedSha256) throw fault('MESH_ADMISSION_PATCH_REQUIRED');
  const installed = await regular(path.join(data.root, 'abit-device-admission.cjs'), 128 * 1024);
  if (sha(installed.bytes) !== MESH_DEVICE_ADMISSION_PATCH.guardSha256) throw fault('MESH_ADMISSION_GUARD_HASH');
  return { patchId: MESH_DEVICE_ADMISSION_PATCH.patchId, meshVersion: MESH_DEVICE_ADMISSION_PATCH.meshVersion, state: 'patched', sourceSha256: data.hash, guardSha256: sha(installed.bytes) };
}
export async function applyDeviceAdmissionPatch({ meshRoot } = {}) {
  const data = await snapshot(meshRoot), destination = path.join(data.root, 'abit-device-admission.cjs');
  const existingPatch = data.hash === MESH_DEVICE_ADMISSION_PATCH.patchedSha256;
  if (existingPatch) {
    const current = sha((await regular(destination,128*1024)).bytes);
    if (current === MESH_DEVICE_ADMISSION_PATCH.guardSha256) return { ...await verifyDeviceAdmissionPatch({meshRoot:data.root}), changed:false };
    if (current !== MESH_DEVICE_ADMISSION_PATCH.previousGuardSha256) throw fault('MESH_ADMISSION_GUARD_HASH');
  }
  const patched = patchMeshDeviceAdmissionSource(data.source.bytes);
  const temporary = [], suffix = '.abit-admission-' + randomBytes(12).toString('hex') + '.tmp';
  async function staged(filename, bytes, mode) {
    const temp = filename + suffix, handle = await open(temp, 'wx', mode);
    temporary.push(temp);
    try { await handle.writeFile(bytes); await handle.sync(); } finally { await handle.close(); }
    return temp;
  }
  try {
    // Refuse to overwrite any unrelated adjacent helper.
    try { const prior = await regular(destination, 128 * 1024); if (sha(prior.bytes) !== (existingPatch ? MESH_DEVICE_ADMISSION_PATCH.previousGuardSha256 : MESH_DEVICE_ADMISSION_PATCH.guardSha256)) throw fault('MESH_ADMISSION_GUARD_HASH'); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    const guardTemp = await staged(destination, data.guard.bytes, 0o600);
    const sourceTemp = await staged(data.sourcePath, patched, data.source.stat.mode & 0o777);
    const fresh = await snapshot(data.root);
    if (fresh.hash !== data.hash || fresh.source.stat.ino !== data.source.stat.ino) throw fault('MESH_ADMISSION_PATCH_CHANGED');
    await rename(guardTemp, destination);
    if (!existingPatch) await rename(sourceTemp, data.sourcePath);
    return { ...await verifyDeviceAdmissionPatch({ meshRoot: data.root }), changed: true };
  } finally { await Promise.all(temporary.map(filename => rm(filename, { force: true }))); }
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const action = process.argv[2];
  (action === '--apply' ? applyDeviceAdmissionPatch() : action === '--check' ? verifyDeviceAdmissionPatch() : Promise.reject(fault('MESH_ADMISSION_PATCH_USAGE')))
    .then(result => process.stdout.write(JSON.stringify(result) + '\n')).catch(error => { process.stderr.write(JSON.stringify({ code: /^MESH_ADMISSION_[A-Z_]+$/.test(error.code || '') ? error.code : 'MESH_ADMISSION_PATCH_FAILED' }) + '\n'); process.exitCode = 1; });
}
