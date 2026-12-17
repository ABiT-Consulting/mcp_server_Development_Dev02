import { createHash, randomBytes } from 'node:crypto';
import { lstat, open, readFile, rename, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Script } from 'node:vm';

const require = createRequire(import.meta.url);

/**
 * Two reviewed edits to the exact npm MeshCentral 1.3.2 meshcentral.js:
 * - use the reviewed Windows service helper;
 * - stop before any runtime dependency installation can execute.
 * npm installation and service management deliberately remain outside this module.
 */
export const MESH_SECURITY_PATCH = Object.freeze({
  patchId: 'abit-meshcentral-1.3.2-security-1',
  meshVersion: '1.3.2',
  originalSha256: 'dbfa118209cfe476c64bf9821b20d046df7365eb01b683c9229931fe5d1c5621',
  patchedSha256: 'e3871973721ef1f85bdf33c325969cbacf2d9e97b8fcb8f20830486302e2cf73',
  nodeWindowsVersion: '1.0.0-beta.8',
});

const INSTALLER_ANCHOR = 'function InstallModuleEx(modulenames, args, func) {';
const INSTALLER_GUARD = "    throw new Error('ABIT_RUNTIME_INSTALL_DISABLED: Install reviewed dependencies with npm ci before startup.');";
const OLD_WINDOWS_PIN = "modules.push('node-windows@0.1.14');";
const NEW_WINDOWS_PIN = "modules.push('node-windows@1.0.0-beta.8');";
const MAX_SOURCE_BYTES = 16 * 1024 * 1024;

export class MeshSecurityPatchError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'MeshSecurityPatchError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new MeshSecurityPatchError(code, message);
}

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function defaultMeshRoot() {
  return path.dirname(require.resolve('meshcentral/package.json'));
}

function replaceExactlyOnce(text, before, after) {
  const first = text.indexOf(before);
  if (first < 0 || text.indexOf(before, first + before.length) !== -1) {
    fail('MESH_SECURITY_PATCH_ANCHOR', 'The reviewed MeshCentral patch anchor does not occur exactly once.');
  }
  return text.slice(0, first) + after + text.slice(first + before.length);
}

/** Pure transformation. Only the two exact, reviewed source byte sequences are accepted. */
export function patchMeshSource(source) {
  if (typeof source !== 'string' && !Buffer.isBuffer(source) && !(source instanceof Uint8Array)) {
    throw new TypeError('MeshCentral source must be a string or byte buffer.');
  }
  const bytes = Buffer.from(source);
  const hash = sha256(bytes);
  if (hash === MESH_SECURITY_PATCH.patchedSha256) return Buffer.from(bytes);
  if (hash !== MESH_SECURITY_PATCH.originalSha256) {
    fail('MESH_SECURITY_PATCH_HASH', 'Unknown MeshCentral source content; the reviewed security patch was not applied.');
  }

  let text = bytes.toString('utf8');
  const newline = text.includes('\r\n') ? '\r\n' : '\n';
  text = replaceExactlyOnce(text, OLD_WINDOWS_PIN, NEW_WINDOWS_PIN);
  text = replaceExactlyOnce(text, INSTALLER_ANCHOR, INSTALLER_ANCHOR + newline + INSTALLER_GUARD);
  const patched = Buffer.from(text, 'utf8');
  if (sha256(patched) !== MESH_SECURITY_PATCH.patchedSha256) {
    fail('MESH_SECURITY_PATCH_RESULT', 'The MeshCentral patch output does not match the reviewed security patch.');
  }
  new Script(text, { filename: 'meshcentral.js' });
  return patched;
}

async function readSnapshot(meshRoot) {
  const root = path.resolve(meshRoot ?? defaultMeshRoot());
  const packagePath = path.join(root, 'package.json');
  const sourcePath = path.join(root, 'meshcentral.js');
  const [packageStat, sourceStat] = await Promise.all([lstat(packagePath), lstat(sourcePath)]);
  if (!packageStat.isFile() || packageStat.isSymbolicLink() ||
      !sourceStat.isFile() || sourceStat.isSymbolicLink()) {
    fail('MESH_SECURITY_PATCH_FILE', 'MeshCentral package metadata and source must be regular files.');
  }
  if (packageStat.size > 1024 * 1024 || sourceStat.size > MAX_SOURCE_BYTES) {
    fail('MESH_SECURITY_PATCH_FILE', 'MeshCentral package metadata or source exceeds the reviewed size limit.');
  }
  const [packageBytes, source] = await Promise.all([readFile(packagePath), readFile(sourcePath)]);
  let metadata;
  try {
    metadata = JSON.parse(packageBytes.toString('utf8'));
  } catch {
    fail('MESH_SECURITY_PATCH_VERSION', 'MeshCentral package metadata is invalid.');
  }
  if (metadata.name !== 'meshcentral' || metadata.version !== MESH_SECURITY_PATCH.meshVersion) {
    fail('MESH_SECURITY_PATCH_VERSION', 'The security patch requires the exact MeshCentral 1.3.2 package.');
  }
  const sourceSha256 = sha256(source);
  if (![MESH_SECURITY_PATCH.originalSha256, MESH_SECURITY_PATCH.patchedSha256].includes(sourceSha256)) {
    fail('MESH_SECURITY_PATCH_HASH', 'Unknown MeshCentral source content; startup and patching are blocked.');
  }
  return {
    root, sourcePath, source, sourceStat, sourceSha256,
    packageSha256: sha256(packageBytes),
    state: sourceSha256 === MESH_SECURITY_PATCH.patchedSha256 ? 'patched' : 'unpatched',
  };
}

function describe(snapshot) {
  return {
    patchId: MESH_SECURITY_PATCH.patchId,
    meshVersion: MESH_SECURITY_PATCH.meshVersion,
    nodeWindowsVersion: MESH_SECURITY_PATCH.nodeWindowsVersion,
    state: snapshot.state,
    sourceSha256: snapshot.sourceSha256,
    expectedPatchedSha256: MESH_SECURITY_PATCH.patchedSha256,
  };
}

/** Read-only inspection. Unknown upstream or locally modified source fails closed. */
export async function inspectSecurityPatch({ meshRoot } = {}) {
  return describe(await readSnapshot(meshRoot));
}

/** Read-only launcher gate. An unpatched source is not permitted to start. */
export async function verifySecurityPatch(options = {}) {
  const result = await inspectSecurityPatch(options);
  if (result.state !== 'patched') {
    fail('MESH_SECURITY_PATCH_REQUIRED',
      'MeshCentral security patch is required. Complete the reviewed dependency preflight and apply the ABiT patch before startup.');
  }
  return result;
}

/**
 * Explicit build/install-time mutation, never called automatically by a launcher.
 * The temporary file is owned, written completely, and renamed in the same directory.
 */
export async function applySecurityPatch({ meshRoot } = {}) {
  const snapshot = await readSnapshot(meshRoot);
  if (snapshot.state === 'patched') return { ...describe(snapshot), changed: false };
  const patched = patchMeshSource(snapshot.source);
  const temporaryPath = path.join(snapshot.root, '.abit-mesh-security-' + randomBytes(12).toString('hex') + '.tmp');
  let ownedTemporary = false;
  try {
    const handle = await open(temporaryPath, 'wx', snapshot.sourceStat.mode & 0o777);
    ownedTemporary = true;
    try {
      await handle.writeFile(patched);
      await handle.sync();
    } finally {
      await handle.close();
    }

    // Refuse an intervening package/source change rather than overwriting it.
    const latest = await readSnapshot(snapshot.root);
    if (latest.packageSha256 !== snapshot.packageSha256) {
      fail('MESH_SECURITY_PATCH_CHANGED', 'MeshCentral package metadata changed while preparing the security patch.');
    }
    if (latest.state === 'patched') return { ...describe(latest), changed: false };
    if (latest.sourceSha256 !== snapshot.sourceSha256) {
      fail('MESH_SECURITY_PATCH_CHANGED', 'MeshCentral source changed while preparing the security patch.');
    }

    await rename(temporaryPath, snapshot.sourcePath);
    ownedTemporary = false;
    const verified = await verifySecurityPatch({ meshRoot: snapshot.root });
    return { ...verified, changed: true };
  } finally {
    if (ownedTemporary) await rm(temporaryPath, { force: true });
  }
}

async function runCli(args) {
  let action = 'check';
  let meshRoot;
  let actionSeen = false;
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    if (argument === '--check' || argument === '--apply') {
      if (actionSeen) throw new Error('Choose only one of --check or --apply.');
      action = argument.slice(2);
      actionSeen = true;
    } else if (argument === '--mesh-root') {
      meshRoot = args[++index];
      if (!meshRoot || meshRoot.startsWith('--')) throw new Error('--mesh-root requires a package directory.');
    } else {
      throw new Error('Usage: node scripts/abit-mesh-security-patch.mjs [--check|--apply] [--mesh-root DIRECTORY]');
    }
  }
  const result = action === 'apply'
    ? await applySecurityPatch({ meshRoot })
    : await verifySecurityPatch({ meshRoot });
  process.stdout.write(JSON.stringify(result) + '\n');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCli(process.argv.slice(2)).catch((error) => {
    process.stderr.write(JSON.stringify({
      error: error.code ?? 'MESH_SECURITY_PATCH_FAILED',
      message: error.message,
    }) + '\n');
    process.exitCode = 1;
  });
}
