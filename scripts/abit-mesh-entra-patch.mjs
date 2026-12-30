/**
 * Reviewed Entra extension for the exact MeshCentral 1.3.2 Google-hardened
 * webserver. Does not change accounts, grants, configuration or running services.
 */
import { createHash, randomBytes } from 'node:crypto';
import { lstat, open, readFile, rename, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Script } from 'node:vm';
import { MESH_OIDC_PATCH, patchMeshOidcSource } from './abit-mesh-oidc-patch.mjs';
import { entraUserFromClaims } from '../src/abit-entra-profile.mjs';

const require = createRequire(import.meta.url);
export const MESH_ENTRA_OIDC_PATCH = Object.freeze({
  patchId: 'abit-meshcentral-1.3.2-entra-oidc-1',
  meshVersion: '1.3.2',
  baseSha256: MESH_OIDC_PATCH.patchedSha256,
  patchedSha256: '427b543bd0e917701c5a080ecab0b98ddc01ed5331bf8667961f46a9be032e60',
  openidClientVersion: '5.7.1'
});
export class MeshEntraPatchError extends Error {
  constructor(code, message, actualSha256) { super(message); this.name = 'MeshEntraPatchError'; this.code = code; if (actualSha256) this.actualSha256 = actualSha256; }
}
const fail = (code, message, actual) => { throw new MeshEntraPatchError(code, message, actual); };
const sha256 = value => createHash('sha256').update(value).digest('hex');
const lines = value => value.replace(/\r?\n/g, '\r\n');
export const ENTRA_IDENTITY_SOURCE = '\n' + entraUserFromClaims.toString() + '\n';
export const ENTRA_START_BEFORE = "                            if (domain.authstrategies.oidc.custom.preset === 'google') {";
export const ENTRA_START_AFTER = "                            if (['google', 'azure'].includes(domain.authstrategies.oidc.custom.preset)) {";
export const ENTRA_OPTIONS_MARKER = '            // Create client and overwrite in options\n            let client = new issuer.Client(strategy.client)';
export const ENTRA_OPTIONS_SOURCE = [
  '            // ABiT Entra: one organizational tenant, code flow, S256 and minimal identity scopes.',
  "            if (preset === 'azure') {",
  "                const tenantId = strategy.custom.tenant_id;",
  "                if (typeof tenantId !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(tenantId) ||",
  "                    !issuer || issuer.issuer !== 'https://login.microsoftonline.com/' + tenantId + '/v2.0') { throw new Error('ABIT_ENTRA_ISSUER_INVALID'); }",
  "                strategy.options = { usePKCE: 'S256', params: { response_type: 'code', scope: 'openid profile email', prompt: 'select_account' } };",
  '            }',
  ENTRA_OPTIONS_MARKER
].join('\n');
export const ENTRA_PROFILE_MARKER = '                // If profile is null/undefined or roles are requested, extract user info from the tokenset';
export const ENTRA_PROFILE_SOURCE = [
  '                // The ID token has passed native signature/issuer/audience/nonce verification.',
  "                if (strategy.custom.preset === 'azure') {",
  '                    let claims;',
  "                    try { claims = tokenset && typeof tokenset.claims === 'function' ? tokenset.claims() : null; } catch { return done(new Error('ABIT_ENTRA_IDENTITY_INVALID')); }",
  '                    const entraUser = entraUserFromClaims(claims, profile, {',
  '                        tenantId: strategy.custom.tenant_id, clientId: strategy.client.client_id,',
  '                        requiredGroupIds: strategy.custom.abit_required_groups, upnDomains: strategy.custom.abit_upn_domains',
  '                    });',
  "                    if (!entraUser) { return done(new Error('ABIT_ENTRA_IDENTITY_INVALID')); }",
  '                    return done(null, entraUser);',
  '                }',
  '',
  ENTRA_PROFILE_MARKER
].join('\n');
function replaceOnce(source, before, after) {
  const i = source.indexOf(before);
  if (i < 0 || source.indexOf(before, i + before.length) >= 0) fail('MESH_ENTRA_PATCH_SOURCE', 'Expected Entra patch boundary is not unique.');
  return source.slice(0, i) + after + source.slice(i + before.length);
}
export function patchMeshEntraOidcSource(value) {
  const source = Buffer.isBuffer(value) ? value : Buffer.from(value);
  if (sha256(source) === MESH_ENTRA_OIDC_PATCH.patchedSha256) return source;
  const base = patchMeshOidcSource(source);
  let text = base.toString('utf8');
  text = replaceOnce(text, "'use strict';", "'use strict';" + lines(ENTRA_IDENTITY_SOURCE));
  text = replaceOnce(text, ENTRA_START_BEFORE, ENTRA_START_AFTER);
  text = replaceOnce(text, lines(ENTRA_OPTIONS_MARKER), lines(ENTRA_OPTIONS_SOURCE));
  text = replaceOnce(text, ENTRA_PROFILE_MARKER, lines(ENTRA_PROFILE_SOURCE));
  const patched = Buffer.from(text, 'utf8'), actual = sha256(patched);
  if (actual !== MESH_ENTRA_OIDC_PATCH.patchedSha256) fail('MESH_ENTRA_PATCH_RESULT', 'Entra patch output differs from the reviewed bytes.', actual);
  new Script(text, { filename: 'webserver.js' });
  return patched;
}
export function restoreGoogleOidcSource(value) {
  const source = Buffer.isBuffer(value) ? value : Buffer.from(value);
  if (sha256(source) === MESH_OIDC_PATCH.patchedSha256) return source;
  if (sha256(source) !== MESH_ENTRA_OIDC_PATCH.patchedSha256) fail('MESH_ENTRA_PATCH_HASH', 'Unknown native source; rollback is blocked.');
  let text = source.toString('utf8');
  text = replaceOnce(text, "'use strict';" + lines(ENTRA_IDENTITY_SOURCE), "'use strict';");
  text = replaceOnce(text, ENTRA_START_AFTER, ENTRA_START_BEFORE);
  text = replaceOnce(text, lines(ENTRA_OPTIONS_SOURCE), lines(ENTRA_OPTIONS_MARKER));
  text = replaceOnce(text, lines(ENTRA_PROFILE_SOURCE), ENTRA_PROFILE_MARKER);
  const restored = Buffer.from(text, 'utf8');
  if (sha256(restored) !== MESH_OIDC_PATCH.patchedSha256) fail('MESH_ENTRA_PATCH_RESULT', 'Google rollback output differs from the reviewed bytes.');
  return restored;
}
async function snapshot(meshRoot) {
  const root = path.resolve(meshRoot ?? path.dirname(require.resolve('meshcentral/package.json')));
  const sourcePath = path.join(root, 'webserver.js'), packagePath = path.join(root, 'package.json');
  const [packageStat, sourceStat] = await Promise.all([lstat(packagePath), lstat(sourcePath)]);
  if (!packageStat.isFile() || packageStat.isSymbolicLink() || !sourceStat.isFile() || sourceStat.isSymbolicLink() ||
      packageStat.size > 1048576 || sourceStat.size > 16 * 1024 * 1024) fail('MESH_ENTRA_PATCH_FILE', 'Native metadata and webserver must be bounded regular files.');
  const [packageBytes, source] = await Promise.all([readFile(packagePath), readFile(sourcePath)]);
  let metadata; try { metadata = JSON.parse(packageBytes.toString('utf8')); } catch { fail('MESH_ENTRA_PATCH_VERSION', 'Native metadata is invalid.'); }
  if (metadata.name !== 'meshcentral' || metadata.version !== MESH_ENTRA_OIDC_PATCH.meshVersion) fail('MESH_ENTRA_PATCH_VERSION', 'Entra hardening requires the pinned MeshCentral version.');
  const sourceSha256 = sha256(source);
  if (![MESH_OIDC_PATCH.originalSha256, MESH_OIDC_PATCH.patchedSha256, MESH_ENTRA_OIDC_PATCH.patchedSha256].includes(sourceSha256)) fail('MESH_ENTRA_PATCH_HASH', 'Unknown native source; startup and patching are blocked.');
  return { root, sourcePath, source, sourceStat, sourceSha256, state: sourceSha256 === MESH_ENTRA_OIDC_PATCH.patchedSha256 ? 'patched' : 'unpatched' };
}
const describe = s => ({ patchId: MESH_ENTRA_OIDC_PATCH.patchId, meshVersion: MESH_ENTRA_OIDC_PATCH.meshVersion, state: s.state, sourceSha256: s.sourceSha256, expectedPatchedSha256: MESH_ENTRA_OIDC_PATCH.patchedSha256 });
export async function inspectEntraOidcPatch({ meshRoot } = {}) { return describe(await snapshot(meshRoot)); }
export async function verifyEntraOidcPatch(options = {}) {
  const result = await inspectEntraOidcPatch(options);
  if (result.state !== 'patched') fail('MESH_ENTRA_PATCH_REQUIRED', 'Apply the reviewed Entra OIDC hardening before enabling work-account sign-in.');
  return result;
}
export async function applyEntraOidcPatch({ meshRoot, restoreGoogle = false } = {}) {
  const before = await snapshot(meshRoot), desired = restoreGoogle ? MESH_OIDC_PATCH.patchedSha256 : MESH_ENTRA_OIDC_PATCH.patchedSha256;
  if (before.sourceSha256 === desired) return { ...describe(before), changed: false, restoredGoogle: restoreGoogle };
  const bytes = restoreGoogle ? restoreGoogleOidcSource(before.source) : patchMeshEntraOidcSource(before.source);
  const temporaryPath = path.join(before.root, '.abit-mesh-entra-' + randomBytes(12).toString('hex') + '.tmp');
  let temporaryOwned = false;
  try {
    const h = await open(temporaryPath, 'wx', before.sourceStat.mode & 0o777); temporaryOwned = true;
    try { await h.writeFile(bytes); await h.sync(); } finally { await h.close(); }
    const fresh = await snapshot(before.root);
    if (fresh.sourceSha256 !== before.sourceSha256 || fresh.sourceStat.ino !== before.sourceStat.ino) fail('MESH_ENTRA_PATCH_CHANGED', 'Native source changed during patch application.');
    await rename(temporaryPath, before.sourcePath); temporaryOwned = false;
    const after = await snapshot(before.root);
    if (after.sourceSha256 !== desired) fail('MESH_ENTRA_PATCH_RESULT', 'Written native source failed verification.');
    return { ...describe(after), changed: true, restoredGoogle: restoreGoogle };
  } finally { if (temporaryOwned) await rm(temporaryPath, { force: true }); }
}
async function main(args) {
  if (args.length !== 1 || !['--check', '--apply', '--restore-google'].includes(args[0])) fail('MESH_ENTRA_PATCH_USAGE', 'Use --check, --apply or --restore-google.');
  const result = args[0] === '--check' ? await verifyEntraOidcPatch() : await applyEntraOidcPatch({ restoreGoogle: args[0] === '--restore-google' });
  process.stdout.write(JSON.stringify(result) + '\n');
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv.slice(2)).catch(error => {
  process.stderr.write(JSON.stringify({ code: error instanceof MeshEntraPatchError ? error.code : 'MESH_ENTRA_PATCH_FAILED' }) + '\n'); process.exitCode = 1;
});
