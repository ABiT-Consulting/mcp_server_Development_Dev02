import { createHash, randomBytes } from 'node:crypto';
import { lstat, open, readFile, rename, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Script } from 'node:vm';

const require = createRequire(import.meta.url);

/**
 * Google-only hardening for the exact MeshCentral 1.3.2 webserver.
 * Native openid-client verifies the provider tokens; this patch requires its
 * validated issuer/subject/email claims and pins code flow, PKCE and chooser.
 * The ordinary Mesh local-password MFA policy and account ACLs are unchanged.
 */
export const MESH_OIDC_PATCH = Object.freeze({
  patchId: 'abit-meshcentral-1.3.2-google-oidc-1',
  meshVersion: '1.3.2',
  originalSha256: '227d30751c6a7bd79c81feffd6e309aac9efd8de86e7a806dcbc603cebb1606a',
  patchedSha256: '82006f89c34743659831ab54aac59525f19c4e5902db61a946f3d72d660c54b5',
  openidClientVersion: '5.7.1',
});
const MAX_SOURCE_BYTES = 16 * 1024 * 1024;

// Inserted before the upstream factory. The TokenSet has already passed native
// openid-client signature/issuer/audience/nonce validation.
const GOOGLE_IDENTITY = String.raw`
function GetAbitGoogleOidcUser(tokenset, profile) {
    let claims;
    try { claims = tokenset && typeof tokenset.claims == 'function' ? tokenset.claims() : null; } catch (ex) { return null; }
    if (!claims || claims.iss !== 'https://accounts.google.com' ||
        typeof claims.sub !== 'string' || !/^[A-Za-z0-9_-]{1,255}$/.test(claims.sub) ||
        claims.email_verified !== true || typeof claims.email !== 'string' ||
        claims.email.length > 320 || /[\x00-\x20\x7f]/.test(claims.email) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(claims.email)) { return null; }
    if (profile && profile.sub !== claims.sub) { return null; }
    const name = profile && typeof profile.name == 'string' ? profile.name : (typeof claims.name == 'string' ? claims.name : claims.email);
    return { strategy: 'oidc', sid: '~oidc:' + claims.sub, name: name.slice(0, 256),
        email: claims.email, email_verified: true, preset: 'google' };
}
`;
const STRATEGY_NAME = String.fromCharCode(96) + 'oidc-' + '$' + '{domain.id}' + String.fromCharCode(96);
const START_BEFORE = [
  "                        obj.app.get(authURL, function (req, res, next) {",
  "                            var domain = getDomain(req);",
  "                            if (domain.passport == null) { next(); return; }",
  "                            domain.passport.authenticate(" + STRATEGY_NAME + ", { failureRedirect: domain.url, failureFlash: true })(req, res, next);",
  "                        });"
].join('\n');
const START_AFTER = [
  "                        obj.app.get(authURL, function (req, res, next) {",
  "                            var domain = getDomain(req);",
  "                            if (domain.passport == null) { next(); return; }",
  "                            const authOptions = { failureRedirect: domain.url, failureFlash: true };",
  "                            if (domain.authstrategies.oidc.custom.preset === 'google') {",
  "                                authOptions.nonce = obj.crypto.randomBytes(32).toString('base64url');",
  "                                authOptions.prompt = 'select_account';",
  "                            }",
  "                            domain.passport.authenticate(" + STRATEGY_NAME + ", authOptions)(req, res, next);",
  "                        });"
].join('\n');
const OPTIONS_BEFORE = '            // Create client and overwrite in options\n            let client = new issuer.Client(strategy.client)';
const OPTIONS_AFTER = [
  '            // ABiT Google profile: code only, S256, minimal identity scopes and an explicit chooser.',
  "            if (preset === 'google') {",
  "                if (!issuer || issuer.issuer !== 'https://accounts.google.com') { throw new Error('ABIT_GOOGLE_ISSUER_INVALID'); }",
  "                strategy.options = { usePKCE: 'S256', params: { response_type: 'code', scope: 'openid profile email', prompt: 'select_account' } };",
  '            }',
  '            // Create client and overwrite in options',
  '            let client = new issuer.Client(strategy.client)'
].join('\n');
const PROFILE_BEFORE = '                // If profile is null/undefined or roles are requested, extract user info from the tokenset';
const PROFILE_AFTER = [
  "                // Google identity is bound to the validated ID token, never an email fallback.",
  "                if (strategy.custom.preset === 'google') {",
  '                    const googleUser = GetAbitGoogleOidcUser(tokenset, profile);',
  "                    if (!googleUser) { return done(new Error('ABIT_GOOGLE_IDENTITY_INVALID')); }",
  '                    return done(null, googleUser);',
  '                }',
  '',
  PROFILE_BEFORE
].join('\n');

export class MeshOidcPatchError extends Error {
  constructor(code, message) { super(message); this.name = 'MeshOidcPatchError'; this.code = code; }
}
function fail(code, message) { throw new MeshOidcPatchError(code, message); }
function sha256(value) { return createHash('sha256').update(value).digest('hex'); }
function defaultMeshRoot() { return path.dirname(require.resolve('meshcentral/package.json')); }
function replaceExactlyOnce(text, before, after) {
  const first = text.indexOf(before);
  if (first < 0 || text.indexOf(before, first + before.length) !== -1) {
    fail('MESH_OIDC_PATCH_ANCHOR', 'The reviewed Google OIDC patch anchor does not occur exactly once.');
  }
  return text.slice(0, first) + after + text.slice(first + before.length);
}
export function patchMeshOidcSource(source) {
  if (typeof source !== 'string' && !Buffer.isBuffer(source) && !(source instanceof Uint8Array)) throw new TypeError('Mesh source must be bytes or text.');
  const bytes = Buffer.from(source), hash = sha256(bytes);
  if (hash === MESH_OIDC_PATCH.patchedSha256) return Buffer.from(bytes);
  if (hash !== MESH_OIDC_PATCH.originalSha256) fail('MESH_OIDC_PATCH_HASH', 'Unknown Mesh webserver content; Google OIDC hardening was not applied.');
  let text = bytes.toString('utf8');
  const newline = text.includes('\r\n') ? '\r\n' : '\n';
  const lines = value => value.replace(/\r?\n/g, newline);
  text = replaceExactlyOnce(text, "'use strict';", "'use strict';" + lines(GOOGLE_IDENTITY));
  text = replaceExactlyOnce(text, lines(START_BEFORE), lines(START_AFTER));
  text = replaceExactlyOnce(text, lines(OPTIONS_BEFORE), lines(OPTIONS_AFTER));
  text = replaceExactlyOnce(text, PROFILE_BEFORE, lines(PROFILE_AFTER));
  const patched = Buffer.from(text, 'utf8');
  if (sha256(patched) !== MESH_OIDC_PATCH.patchedSha256) fail('MESH_OIDC_PATCH_RESULT', 'Google OIDC patch output differs from the reviewed bytes.');
  new Script(text, { filename: 'webserver.js' });
  return patched;
}
async function readSnapshot(meshRoot) {
  const root = path.resolve(meshRoot ?? defaultMeshRoot());
  const packagePath = path.join(root, 'package.json'), sourcePath = path.join(root, 'webserver.js');
  const [packageStat, sourceStat] = await Promise.all([lstat(packagePath), lstat(sourcePath)]);
  if (!packageStat.isFile() || packageStat.isSymbolicLink() || !sourceStat.isFile() || sourceStat.isSymbolicLink() ||
      packageStat.size > 1048576 || sourceStat.size > MAX_SOURCE_BYTES) fail('MESH_OIDC_PATCH_FILE', 'Mesh metadata and webserver must be bounded regular files.');
  const [packageBytes, source] = await Promise.all([readFile(packagePath), readFile(sourcePath)]);
  let metadata; try { metadata = JSON.parse(packageBytes.toString('utf8')); } catch { fail('MESH_OIDC_PATCH_VERSION', 'Mesh metadata is invalid.'); }
  if (metadata.name !== 'meshcentral' || metadata.version !== MESH_OIDC_PATCH.meshVersion) fail('MESH_OIDC_PATCH_VERSION', 'The Google patch requires MeshCentral 1.3.2.');
  const sourceSha256 = sha256(source);
  if (![MESH_OIDC_PATCH.originalSha256, MESH_OIDC_PATCH.patchedSha256].includes(sourceSha256)) fail('MESH_OIDC_PATCH_HASH', 'Unknown Mesh webserver content; startup and patching are blocked.');
  return { root, sourcePath, source, sourceStat, sourceSha256, state: sourceSha256 === MESH_OIDC_PATCH.patchedSha256 ? 'patched' : 'unpatched' };
}
function describe(snapshot) {
  return { patchId: MESH_OIDC_PATCH.patchId, meshVersion: MESH_OIDC_PATCH.meshVersion, state: snapshot.state,
    sourceSha256: snapshot.sourceSha256, expectedPatchedSha256: MESH_OIDC_PATCH.patchedSha256 };
}
export async function inspectOidcPatch({ meshRoot } = {}) { return describe(await readSnapshot(meshRoot)); }
export async function verifyOidcPatch(options = {}) {
  const result = await inspectOidcPatch(options);
  if (result.state !== 'patched') fail('MESH_OIDC_PATCH_REQUIRED', 'Apply the reviewed Google OIDC hardening before enabling Google sign-in.');
  return result;
}
export async function applyOidcPatch({ meshRoot } = {}) {
  const snapshot = await readSnapshot(meshRoot);
  if (snapshot.state === 'patched') return { ...describe(snapshot), changed: false };
  const patched = patchMeshOidcSource(snapshot.source);
  const temporaryPath = path.join(snapshot.root, '.abit-mesh-oidc-' + randomBytes(12).toString('hex') + '.tmp');
  let ownedTemporary = false;
  try {
    const handle = await open(temporaryPath, 'wx', snapshot.sourceStat.mode & 0o777);
    ownedTemporary = true;
    try { await handle.writeFile(patched); await handle.sync(); } finally { await handle.close(); }
    const fresh = await readSnapshot(snapshot.root);
    if (fresh.sourceSha256 !== snapshot.sourceSha256 || fresh.sourceStat.ino !== snapshot.sourceStat.ino) fail('MESH_OIDC_PATCH_CHANGED', 'Mesh source changed during Google patch application.');
    await rename(temporaryPath, snapshot.sourcePath);
    ownedTemporary = false;
    return { ...(await verifyOidcPatch({ meshRoot: snapshot.root })), changed: true };
  } finally { if (ownedTemporary) await rm(temporaryPath, { force: true }); }
}
async function main(args) {
  if (args.length !== 1 || !['--check', '--apply'].includes(args[0])) fail('MESH_OIDC_PATCH_USAGE', 'Use --check or --apply.');
  const result = args[0] === '--apply' ? await applyOidcPatch() : await verifyOidcPatch();
  process.stdout.write(JSON.stringify(result) + '\n');
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch(error => { process.stderr.write(JSON.stringify({ code: error instanceof MeshOidcPatchError ? error.code : 'MESH_OIDC_PATCH_FAILED' }) + '\n'); process.exitCode = 1; });
}
