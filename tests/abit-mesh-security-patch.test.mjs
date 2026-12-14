import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import vm from 'node:vm';
import test from 'node:test';
import {
  MESH_SECURITY_PATCH,
  applySecurityPatch,
  inspectSecurityPatch,
  patchMeshSource,
  verifySecurityPatch,
} from '../scripts/abit-mesh-security-patch.mjs';

const require = createRequire(import.meta.url);
const execFileAsync = promisify(execFile);
const installedRoot = path.dirname(require.resolve('meshcentral/package.json'));
const installedSource = await readFile(path.join(installedRoot, 'meshcentral.js'));
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const initialInstalledHash = sha256(installedSource);
const guardLine = "    throw new Error('ABIT_RUNTIME_INSTALL_DISABLED: Install reviewed dependencies with npm ci before startup.');";
const installerAnchor = 'function InstallModuleEx(modulenames, args, func) {';
const oldPin = "modules.push('node-windows@0.1.14');";
const newPin = "modules.push('node-windows@1.0.0-beta.8');";

// Tests work before or after the reviewed install step. No installed source is changed.
assert.ok([MESH_SECURITY_PATCH.originalSha256, MESH_SECURITY_PATCH.patchedSha256].includes(initialInstalledHash));
const originalSource = initialInstalledHash === MESH_SECURITY_PATCH.originalSha256
  ? installedSource
  : Buffer.from(installedSource.toString('utf8')
      .replace(newPin, oldPin)
      .replace(installerAnchor + '\r\n' + guardLine, installerAnchor));
assert.equal(sha256(originalSource), MESH_SECURITY_PATCH.originalSha256);

function hasCode(expected) {
  return (error) => {
    assert.equal(error.code, expected);
    return true;
  };
}

async function fixture(t, { source = originalSource, version = '1.3.2' } = {}) {
  const meshRoot = await mkdtemp(path.join(os.tmpdir(), 'abit-mesh-security-'));
  t.after(() => rm(meshRoot, { recursive: true, force: true }));
  await writeFile(path.join(meshRoot, 'package.json'), JSON.stringify({ name: 'meshcentral', version }));
  await writeFile(path.join(meshRoot, 'meshcentral.js'), source);
  return meshRoot;
}

test('reviewed upstream source produces exactly the approved patched hash and only two edits', () => {
  const patched = patchMeshSource(originalSource);
  assert.equal(sha256(patched), MESH_SECURITY_PATCH.patchedSha256);
  const text = patched.toString('utf8');
  assert.equal(text.split(newPin).length - 1, 1);
  assert.equal(text.split(guardLine).length - 1, 1);
  assert.equal(text.includes(oldPin), false);
  const restored = text.replace(newPin, oldPin)
    .replace(installerAnchor + '\r\n' + guardLine, installerAnchor);
  assert.deepEqual(Buffer.from(restored), originalSource);
  assert.doesNotThrow(() => new vm.Script(text, { filename: 'meshcentral.js' }));
});

test('pure patch is idempotent and does not mutate the supplied buffer', () => {
  const input = Buffer.from(originalSource);
  const patched = patchMeshSource(input);
  assert.deepEqual(input, originalSource);
  assert.deepEqual(patchMeshSource(patched), patched);
  assert.notEqual(patchMeshSource(patched), patched);
});

test('runtime installer fails before resolving child_process or evaluating module names', () => {
  const text = patchMeshSource(originalSource).toString('utf8');
  const start = text.indexOf(installerAnchor);
  const end = text.indexOf('// Detect CTRL-C on Linux and stop nicely', start);
  assert.ok(start >= 0 && end > start);
  const installer = text.slice(start, end);
  let requireCalls = 0;
  let joinedNames = 0;
  const context = vm.createContext({
    require() {
      requireCalls += 1;
      throw new Error('Runtime dependency access must not happen');
    },
  });
  vm.runInContext(installer, context, { timeout: 1000 });
  const names = { join() { joinedNames += 1; throw new Error('Module names must not be evaluated'); } };
  assert.throws(
    () => context.InstallModuleEx(names, {}, () => assert.fail('Installer callback must not run')),
    /ABIT_RUNTIME_INSTALL_DISABLED: Install reviewed dependencies with npm ci before startup\./,
  );
  assert.equal(requireCalls, 0);
  assert.equal(joinedNames, 0);
});

test('unknown upstream, local modifications and newline conversion fail closed', () => {
  for (const changed of [
    Buffer.concat([originalSource, Buffer.from('\n// local edit\n')]),
    Buffer.from(originalSource.toString('utf8').replace(/\r\n/g, '\n')),
    Buffer.from('function InstallModuleEx(modulenames, args, func) {}'),
  ]) {
    assert.throws(() => patchMeshSource(changed), hasCode('MESH_SECURITY_PATCH_HASH'));
  }
});

test('read-only inspection identifies unpatched source and launcher verification blocks it', async (t) => {
  const meshRoot = await fixture(t);
  const inspected = await inspectSecurityPatch({ meshRoot });
  assert.equal(inspected.state, 'unpatched');
  assert.equal(inspected.sourceSha256, MESH_SECURITY_PATCH.originalSha256);
  await assert.rejects(verifySecurityPatch({ meshRoot }), hasCode('MESH_SECURITY_PATCH_REQUIRED'));
  assert.deepEqual(await readFile(path.join(meshRoot, 'meshcentral.js')), originalSource);
  assert.deepEqual((await readdir(meshRoot)).sort(), ['meshcentral.js', 'package.json']);
});

test('explicit application updates only the fixture and a second application does not write', async (t) => {
  const meshRoot = await fixture(t);
  const first = await applySecurityPatch({ meshRoot });
  assert.equal(first.changed, true);
  assert.equal(first.state, 'patched');
  assert.equal(first.sourceSha256, MESH_SECURITY_PATCH.patchedSha256);
  const verified = await verifySecurityPatch({ meshRoot });
  assert.equal(verified.nodeWindowsVersion, '1.0.0-beta.8');
  const before = await stat(path.join(meshRoot, 'meshcentral.js'));
  const second = await applySecurityPatch({ meshRoot });
  const after = await stat(path.join(meshRoot, 'meshcentral.js'));
  assert.equal(second.changed, false);
  assert.equal(after.mtimeMs, before.mtimeMs);
  assert.equal(sha256(await readFile(path.join(meshRoot, 'meshcentral.js'))), MESH_SECURITY_PATCH.patchedSha256);
  assert.deepEqual((await readdir(meshRoot)).sort(), ['meshcentral.js', 'package.json']);
});

test('unknown package versions and package names are rejected before writing', async (t) => {
  const meshRoot = await fixture(t, { version: '1.3.3' });
  await assert.rejects(applySecurityPatch({ meshRoot }), hasCode('MESH_SECURITY_PATCH_VERSION'));
  await writeFile(path.join(meshRoot, 'package.json'), JSON.stringify({ name: 'other-package', version: '1.3.2' }));
  await assert.rejects(applySecurityPatch({ meshRoot }), hasCode('MESH_SECURITY_PATCH_VERSION'));
  assert.deepEqual(await readFile(path.join(meshRoot, 'meshcentral.js')), originalSource);
});

test('unknown on-disk source is preserved and no temporary patch file remains', async (t) => {
  const source = Buffer.concat([originalSource, Buffer.from('\r\n// preserved local change\r\n')]);
  const meshRoot = await fixture(t, { source });
  await assert.rejects(applySecurityPatch({ meshRoot }), hasCode('MESH_SECURITY_PATCH_HASH'));
  await assert.rejects(inspectSecurityPatch({ meshRoot }), hasCode('MESH_SECURITY_PATCH_HASH'));
  assert.deepEqual(await readFile(path.join(meshRoot, 'meshcentral.js')), source);
  assert.deepEqual((await readdir(meshRoot)).sort(), ['meshcentral.js', 'package.json']);
});

test('CLI defaults to read-only verification and requires explicit --apply', async (t) => {
  const meshRoot = await fixture(t);
  const cli = fileURLToPath(new URL('../scripts/abit-mesh-security-patch.mjs', import.meta.url));
  await assert.rejects(
    execFileAsync(process.execPath, [cli, '--mesh-root', meshRoot], { windowsHide: true }),
    (error) => {
      assert.equal(error.code, 1);
      assert.equal(JSON.parse(error.stderr.trim()).error, 'MESH_SECURITY_PATCH_REQUIRED');
      return true;
    },
  );
  assert.deepEqual(await readFile(path.join(meshRoot, 'meshcentral.js')), originalSource);
  const { stdout } = await execFileAsync(
    process.execPath, [cli, '--apply', '--mesh-root', meshRoot], { windowsHide: true },
  );
  assert.equal(JSON.parse(stdout.trim()).changed, true);
  const checked = await execFileAsync(process.execPath, [cli, '--check', '--mesh-root', meshRoot], { windowsHide: true });
  assert.equal(JSON.parse(checked.stdout.trim()).sourceSha256, MESH_SECURITY_PATCH.patchedSha256);
});

test('installed MeshCentral is unchanged by fixture tests', async () => {
  const after = await readFile(path.join(installedRoot, 'meshcentral.js'));
  assert.equal(sha256(after), initialInstalledHash);
});
