import { before, after, test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { MeshStartError, assertHubNodeVersion, validateMeshConfiguration, inspectMeshDependencies, preflightMesh, launchMesh } from '../scripts/abit-mesh-start.mjs';
import { buildReleasePlan } from '../scripts/abit-remote-configure.mjs';
import { ensurePrivateDirectory } from '../src/abit-private-runtime.mjs';
import { MESH_SECURITY_PATCH, MeshSecurityPatchError } from '../scripts/abit-mesh-security-patch.mjs';
import { MESH_OIDC_PATCH, MeshOidcPatchError } from '../scripts/abit-mesh-oidc-patch.mjs';
const verifiedOidcPatch = async () => ({ ...MESH_OIDC_PATCH, state: 'patched', sourceSha256: MESH_OIDC_PATCH.patchedSha256 });
const verifiedPatch = async () => ({ ...MESH_SECURITY_PATCH, state: 'patched', sourceSha256: MESH_SECURITY_PATCH.patchedSha256 });
const tick = () => new Promise(resolve => setImmediate(resolve));
function launchFixture(plan, options = {}) { return launchMesh(plan, { securityVerifier: verifiedPatch, ...options }); }

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const meshPackage = path.join(root, 'node_modules', 'meshcentral', 'package.json');
let directory, configPath, configuration;
before(() => {
  directory = fs.mkdtempSync(path.join(os.tmpdir(), 'abit-mesh-start-'));
  ensurePrivateDirectory(directory);
  configPath = path.join(directory, 'config.json');
  configuration = structuredClone(buildReleasePlan().meshConfig);
  configuration.settings.filesPath = path.join(directory, 'server-files');
  fs.writeFileSync(configPath, JSON.stringify(configuration), { mode: 0o600 });
  ensurePrivateDirectory(directory);
});
after(() => fs.rmSync(directory, { recursive: true, force: true }));
function lookup(overrides = {}, seen = []) {
  const packages = {
    meshcentral: { name: 'meshcentral', version: '1.3.2', filename: meshPackage, dependencies: { minimist: '1.2.8', otplib: '13.4.1', ws: '8.21.1', 'node-forge': '1.4.1' } },
    minimist: { version: '1.2.8' }, otplib: { version: '13.4.1' },
    ws: { version: '8.23.2' }, 'node-forge': { version: '1.4.5' },
    'node-windows': { version: '1.0.0-beta.8' }, 'loadavg-windows': { version: '1.1.1' },
    'https-proxy-agent': { version: '7.0.6' },
    'openid-client': { version: '5.7.1' }, passport: { version: '0.7.0' }, 'connect-flash': { version: '0.1.1' }, ...overrides
  };
  return (name, from) => {
    seen.push({ name, from });
    if (!packages[name]) throw new MeshStartError('DEPENDENCY_MISSING', 'Missing reviewed package: ' + name);
    return packages[name];
  };
}
function changed(callback) { const value = structuredClone(configuration); callback(value); return value; }
function fakeProcess() { const value = new EventEmitter(); value.pid = 4242; return value; }
function fakeChild({ closeOnEnd = false, closeOnInterrupt = false } = {}) {
  const child = new EventEmitter();
  child.stdin = new EventEmitter();
  child.signals = [];
  child.stdin.end = () => { child.pipeEnded = true; if (closeOnEnd) queueMicrotask(() => child.emit('close', 0, null)); };
  child.kill = signal => {
    child.signals.push(signal);
    if ((signal === 'SIGINT' && closeOnInterrupt) || signal === 'SIGKILL') queueMicrotask(() => child.emit('close', null, signal));
    return true;
  };
  return child;
}
test('private generated configuration passes without starting Mesh or mutating files', async () => {
  const before = fs.readFileSync(configPath, 'utf8');
  const plan = await preflightMesh({ configPath, lookup: lookup(), platform: 'win32', env: {}, securityVerifier: verifiedPatch });
  assert.equal(plan.meshVersion, '1.3.2');
  assert.equal(plan.checkedDependencyCount, 6);
  assert.equal(plan.securityPatch.sourceSha256, MESH_SECURITY_PATCH.patchedSha256);
  assert.equal(plan.dataPath, directory);
  assert.equal(plan.agentPort, 3897);
  assert.equal(fs.readFileSync(configPath, 'utf8'), before);
  assert.equal(Object.hasOwn(plan, 'configuration'), false);
  assert.equal(Object.hasOwn(plan, 'sessionKey'), false);
});
test('missing explicit configuration and nonprivate storage fail closed', async () => {
  await assert.rejects(preflightMesh({}), error => error.code === 'CONFIG_REQUIRED');
  await assert.rejects(preflightMesh({ configPath: path.join(directory, 'other.json') }), error => error.code === 'CONFIG_INVALID');
  await assert.rejects(preflightMesh({ configPath, privacyCheck: () => { throw new MeshStartError('PRIVATE_PATH_REQUIRED', 'Private ACL required'); } }), error => error.code === 'PRIVATE_PATH_REQUIRED');
});
test('unsafe listeners, aliases, MFA bypass, writable-file roots and duplicate keys are rejected', () => {
  const changes = [
    c => { c.settings.portBind = '0.0.0.0'; },
    c => { c.settings.agentPortBind = '192.0.2.2'; },
    c => { c.settings.tlsOffload = true; },
    c => { c.settings.agentPortTls = true; },
    c => { c.settings.redirPort = 80; },
    c => { c.settings.mpsPort = 4433; },
    c => { c.settings.agentPort = c.settings.port; },
    c => { c.settings.ignoreAgentHashCheck = true; },
    c => { c.settings.selfUpdate = true; },
    c => { c.settings.agentAliasDNS = 'another.example.invalid'; },
    c => { c.domains.console.certUrl = 'http://mcp.abit.ai/'; },
    c => { c.domains.console.allowedOrigin = true; },
    c => { c.domains.console.allowedOrigin.push('untrusted.example.invalid'); },
    c => { c.domains.console.passwordRequirements.skip2factor = '127.0.0.1'; },
    c => { c.settings.filesPath = directory; },
    c => { c.settings.filesPath = path.dirname(directory); },
    c => { c.settings.PORTBIND = '0.0.0.0'; },
    c => { c.settings.install = true; },
    c => { c.settings.dbShowConfigFile = 'synthetic-private-config'; }
  ];
  for (const mutate of changes) assert.throws(() => validateMeshConfiguration(changed(mutate), directory), error => error instanceof MeshStartError);
  assert.throws(() => validateMeshConfiguration(null, directory), error => error.code === 'CONFIG_INVALID');
});
test('optional integrations are blocked before upstream can install unreviewed packages', () => {
  for (const mutate of [
    c => { c.smtp = { password: 'synthetic-not-for-output' }; },
    c => { c.settings.plugins = { enabled: true }; },
    c => { c.settings.mongodb = 'synthetic-connection'; },
    c => { c.domains.console.authstrategies = {}; },
    c => { c.domains.console.newAccountsCaptcha = true; },
    c => { c.domains.console.passwordRequirements.banCommonPasswords = true; }
  ]) {
    assert.throws(() => validateMeshConfiguration(changed(mutate), directory), error => error.code === 'DEPENDENCY_REVIEW_REQUIRED' && !error.message.includes('synthetic'));
  }
});
test('Windows exact dependency pins fail before startup when missing or mismatched', () => {
  assert.throws(() => inspectMeshDependencies({ platform: 'win32', env: {}, lookup: lookup({ 'node-windows': null }) }), error => error.code === 'DEPENDENCY_MISSING');
  assert.throws(() => inspectMeshDependencies({ platform: 'win32', env: {}, lookup: lookup({ 'node-windows': { version: '0.1.14' } }) }), error => error.code === 'DEPENDENCY_VERSION');
  assert.throws(() => inspectMeshDependencies({ platform: 'win32', env: {}, lookup: lookup({ 'loadavg-windows': { version: '1.0.0' } }) }), error => error.code === 'DEPENDENCY_VERSION');
  assert.throws(() => inspectMeshDependencies({ platform: 'win32', env: {}, lookup: lookup({ meshcentral: { version: '1.3.3' } }) }), error => error.code === 'DEPENDENCY_VERSION');
});
test('Linux excludes Windows-only packages and package resolution starts inside Mesh', () => {
  const seen = [];
  const result = inspectMeshDependencies({ platform: 'linux', env: {}, lookup: lookup({ 'node-windows': null, 'loadavg-windows': null }, seen) });
  assert.equal(result.checkedDependencyCount, 4);
  assert.equal(seen.some(item => item.name === 'node-windows'), false);
  assert.equal(seen.find(item => item.name === 'otplib').from, meshPackage);
});
test('ambient proxy support is checked without exposing a proxy credential', () => {
  assert.throws(() => inspectMeshDependencies({ platform: 'linux', env: { HTTPS_PROXY: 'http://fixture:secret@proxy.invalid' }, lookup: lookup({ 'https-proxy-agent': null }) }), error => error.code === 'DEPENDENCY_MISSING' && !error.message.includes('secret'));
});
test('launcher uses pinned entry, explicit datapath and upstream launch-parent args; exit code propagates', async () => {
  const parent = fakeProcess(), child = fakeChild();
  let invocation;
  const plan = { meshEntry: path.join(path.dirname(meshPackage), 'meshcentral.js'), dataPath: directory };
  const result = launchFixture(plan, { parent, spawnImpl: (executable, args, options) => { invocation = { executable, args, options }; return child; } });
  await tick();
  child.emit('close', 7, null);
  assert.equal(await result, 7);
  assert.equal(invocation.executable, process.execPath);
  assert.deepEqual(invocation.args, ['--disable-proto=delete', plan.meshEntry, '--datapath', directory, '--launch', '4242']);
  assert.equal(invocation.options.cwd, directory);
  assert.equal(invocation.options.shell, undefined);
  assert.equal(parent.listenerCount('SIGTERM'), 0);
});
test('POSIX termination requests upstream SIGINT and cleans parent listeners', async () => {
  const parent = fakeProcess(), child = fakeChild({ closeOnInterrupt: true });
  const result = launchFixture({ meshEntry: 'fixture', dataPath: directory }, { parent, platform: 'linux', spawnImpl: () => child });
  await tick();
  parent.emit('SIGTERM');
  assert.equal(await result, 128 + os.constants.signals.SIGINT);
  assert.deepEqual(child.signals, ['SIGINT']);
  assert.equal(parent.listenerCount('SIGINT'), 0);
});
test('Windows termination closes upstream parent pipe without starting another process', async () => {
  const parent = fakeProcess(), child = fakeChild({ closeOnEnd: true });
  const result = launchFixture({ meshEntry: 'fixture', dataPath: directory }, { parent, platform: 'win32', spawnImpl: () => child });
  await tick();
  parent.emit('SIGINT');
  assert.equal(await result, 0);
  assert.equal(child.pipeEnded, true);
  assert.deepEqual(child.signals, []);
});
test('child startup errors do not echo potentially sensitive raw messages', async () => {
  const parent = fakeProcess(), child = fakeChild();
  const result = launchFixture({ meshEntry: 'fixture', dataPath: directory }, { parent, spawnImpl: () => child });
  await tick();
  child.emit('error', new Error('synthetic-secret-must-not-escape'));
  await assert.rejects(result, error => error.code === 'SPAWN_FAILED' && !error.message.includes('synthetic-secret'));
  assert.equal(parent.listenerCount('exit'), 0);
});

test('upstream MeshCentral environment overrides cannot bypass the reviewed private configuration', async () => {
  await assert.rejects(preflightMesh({ configPath, env: { MESHCENTRAL_INSTALL: 'true' } }), error => error.code === 'ENV_OVERRIDE_DENIED');
  await assert.rejects(preflightMesh({ configPath, env: { meshcentral_pass: 'synthetic-secret-not-for-output' } }), error => error.code === 'ENV_OVERRIDE_DENIED' && !error.message.includes('synthetic'));
});

test('hub Node floor matches Mesh requirements without raising the separate device-worker floor', () => {
  for (const version of ['22.21.1', '22.22.0', '24.0.0', '24.15.0']) assert.doesNotThrow(() => assertHubNodeVersion(version));
  for (const version of ['20.21.1', '22.13.0', '22.20.99', '22.21.0', '22.21.1-rc.1', 'invalid']) assert.throws(() => assertHubNodeVersion(version), error => error.code === 'NODE_VERSION');
});
test('reviewed Mesh base overrides reject the vulnerable upstream ws and forge pins', () => {
  for (const overrides of [{ ws: { version: '8.21.1' } }, { 'node-forge': { version: '1.4.1' } }]) {
    assert.throws(() => inspectMeshDependencies({ platform: 'linux', env: {}, lookup: lookup(overrides) }), error => error.code === 'DEPENDENCY_VERSION');
  }
});
test('preflight verifies the resolved Mesh entry and rejects an absent or changed security patch', async () => {
  let observed;
  const plan = await preflightMesh({
    configPath, lookup: lookup(), platform: 'linux', env: {},
    securityVerifier: async value => { observed = value; return verifiedPatch(); }
  });
  assert.deepEqual(observed, { meshRoot: path.dirname(plan.meshEntry) });
  for (const result of [
    { ...(await verifiedPatch()), state: 'unpatched', sourceSha256: MESH_SECURITY_PATCH.originalSha256 },
    { ...(await verifiedPatch()), sourceSha256: '0'.repeat(64) }
  ]) {
    await assert.rejects(preflightMesh({ configPath, lookup: lookup(), platform: 'linux', env: {}, securityVerifier: async () => result }), error => error.code === 'MESH_SECURITY_PATCH_REQUIRED');
  }
});
test('launch rechecks patch integrity and never spawns on patch or verification failure', async () => {
  let spawned = false;
  const plan = { meshEntry: 'fixture-meshcentral.js', dataPath: directory };
  const spawnImpl = () => { spawned = true; throw new Error('must not spawn'); };
  await assert.rejects(launchMesh(plan, { spawnImpl, securityVerifier: async () => { throw new MeshSecurityPatchError('MESH_SECURITY_PATCH_HASH', 'Unknown source content'); } }), error => error.code === 'MESH_SECURITY_PATCH_HASH');
  await assert.rejects(launchMesh(plan, { spawnImpl, securityVerifier: async () => { throw new Error('synthetic-private-path'); } }), error => error.code === 'MESH_SECURITY_PATCH_FAILED' && !error.message.includes('synthetic'));
  assert.equal(spawned, false);
});

function googleConfiguration() {
  return changed(c => {
    c.domains.console.authStrategies = {
      oidc: {
        client: { client_id: '123-fixture.apps.googleusercontent.com', client_secret: 'synthetic-private-client-secret', redirect_uri: 'https://mcp.abit.ai/console/auth-oidc-callback' },
        custom: { preset: 'google' }, newAccounts: true, newAccountsRights: []
      }
    };
  });
}
test('opted-in Google config enables only verified identities with no default server grants', () => {
  const result = validateMeshConfiguration(googleConfiguration(), directory);
  assert.equal(result.googleOidc, true);
  assert.equal(JSON.stringify(result).includes('synthetic'), false);
  assert.equal(validateMeshConfiguration(configuration, directory).googleOidc, false);
});
test('Google config rejects alternate providers, bypasses, groups and ambiguous client overrides', () => {
  const changes = [
    c => { c.domains.console.authStrategies.oidc.issuer = 'https://untrusted.invalid'; },
    c => { c.domains.console.authStrategies.oidc.options = { usePKCE: false }; },
    c => { c.domains.console.authStrategies.oidc.custom.preset = 'azure'; },
    c => { c.domains.console.authStrategies.oidc.custom.claims = { uuid: 'email' }; },
    c => { c.domains.console.authStrategies.oidc.groups = { siteadmin: ['all'] }; },
    c => { c.domains.console.authStrategies.oidc.newAccountsRights = ['fulladmin']; },
    c => { c.domains.console.authStrategies.oidc.newAccountsUserGroups = ['pilot']; },
    c => { c.domains.console.authStrategies.oidc.newAccountRealms = ['all']; },
    c => { c.domains.console.authStrategies.oidc.client.redirect_uri = 'https://another.invalid/callback'; },
    c => { c.domains.console.authStrategies.oidc.client.redirect_uris = ['https://mcp.abit.ai/console/auth-oidc-callback']; },
    c => { c.domains.console.authStrategies.oidc.client.client_id = 'not-a-google-client'; },
    c => { c.domains.console.authStrategies.oidc.client.client_secret = ''; },
    c => { c.domains.console.authStrategies.oidc.client.client_secret = 'synthetic\nsecret'; },
    c => { c.domains.console.authStrategies.oidc.client.CLIENT_ID = 'duplicate'; },
    c => { c.domains.console.newAccounts = true; },
    c => { c.domains[''].newAccounts = true; },
    c => { c.domains.console.newAccountsRights = ['fulladmin']; },
    c => { c.domains.console.newAccountsUserGroups = ['pilot']; },
    c => { c.domains.console.newAccountRealms = ['all']; },
    c => { c.domains.console.passwordRequirements.force2factor = false; },
    c => { c.domains.console.authStrategies.google = {}; }
  ];
  for (const change of changes) {
    const value = googleConfiguration(); change(value);
    assert.throws(() => validateMeshConfiguration(value, directory), error => error instanceof MeshStartError && !error.message.includes('synthetic'));
  }
});
test('Google pins are conditional, resolved from Mesh, and reject each missing or mismatched package', () => {
  const seen = [];
  assert.equal(inspectMeshDependencies({ platform: 'linux', env: {}, googleOidc: true, lookup: lookup({}, seen) }).checkedDependencyCount, 7);
  for (const name of ['openid-client', 'passport', 'connect-flash']) {
    assert.equal(seen.find(item => item.name === name).from, meshPackage);
    assert.throws(() => inspectMeshDependencies({ platform: 'linux', env: {}, googleOidc: true, lookup: lookup({ [name]: null }) }), error => error.code === 'DEPENDENCY_MISSING');
    assert.throws(() => inspectMeshDependencies({ platform: 'linux', env: {}, googleOidc: true, lookup: lookup({ [name]: { version: '0.0.0' } }) }), error => error.code === 'DEPENDENCY_VERSION');
  }
  assert.doesNotThrow(() => inspectMeshDependencies({ platform: 'linux', env: {}, lookup: lookup({ 'openid-client': null, passport: null, 'connect-flash': null }) }));
});
test('Google preflight verifies both source patches and exposes no OAuth credentials', async () => {
  const previous = fs.readFileSync(configPath);
  fs.writeFileSync(configPath, JSON.stringify(googleConfiguration()));
  try {
    let observed;
    const plan = await preflightMesh({ configPath, platform: 'linux', env: {}, lookup: lookup(), securityVerifier: verifiedPatch,
      oidcVerifier: async value => { observed = value; return verifiedOidcPatch(); } });
    assert.equal(plan.googleOidc, true);
    assert.deepEqual(observed, { meshRoot: path.dirname(plan.meshEntry) });
    assert.equal(plan.oidcPatch.sourceSha256, MESH_OIDC_PATCH.patchedSha256);
    assert.equal(JSON.stringify(plan).includes('synthetic'), false);
    for (const result of [
      { ...(await verifiedOidcPatch()), state: 'unpatched' },
      { ...(await verifiedOidcPatch()), sourceSha256: '0'.repeat(64) }
    ]) {
      await assert.rejects(preflightMesh({ configPath, platform: 'linux', env: {}, lookup: lookup(), securityVerifier: verifiedPatch, oidcVerifier: async () => result }), error => error.code === 'MESH_OIDC_PATCH_REQUIRED');
    }
  } finally { fs.writeFileSync(configPath, previous); }
});
test('Google launch rechecks hardening and never starts after failed source verification', async () => {
  let spawned = false;
  const plan = { meshEntry: 'fixture-meshcentral.js', dataPath: directory, googleOidc: true };
  const options = { securityVerifier: verifiedPatch, spawnImpl: () => { spawned = true; throw new Error('must not spawn'); } };
  await assert.rejects(launchMesh(plan, { ...options, oidcVerifier: async () => { throw new MeshOidcPatchError('MESH_OIDC_PATCH_HASH', 'Unknown source content'); } }), error => error.code === 'MESH_OIDC_PATCH_HASH');
  await assert.rejects(launchMesh(plan, { ...options, oidcVerifier: async () => { throw new Error('synthetic-private-value'); } }), error => error.code === 'MESH_OIDC_PATCH_FAILED' && !error.message.includes('synthetic'));
  assert.equal(spawned, false);
});

test('device admission preparation is structural but startup requires exact source, helper and registry', async () => {
  const { MESH_DEVICE_ADMISSION_PATCH } = await import('../scripts/abit-mesh-device-admission-patch.mjs');
  const databasePath = path.join(directory, 'gateway', 'auth.sqlite');
  const config = changed(value => { value.settings.abitDeviceAdmissionDatabase = databasePath; });
  assert.equal(validateMeshConfiguration(config, directory).deviceAdmissionDatabase, databasePath);
  for (const target of ['relative/auth.sqlite', path.join(directory, 'arbitrary.sqlite')]) {
    const bad = structuredClone(config); bad.settings.abitDeviceAdmissionDatabase = target;
    assert.throws(() => validateMeshConfiguration(bad, directory), { code: 'MESH_ADMISSION_CONFIG' });
  }
  const previous = fs.readFileSync(configPath); fs.writeFileSync(configPath, JSON.stringify(config));
  const verified = async () => ({ ...MESH_DEVICE_ADMISSION_PATCH, state: 'patched', sourceSha256: MESH_DEVICE_ADMISSION_PATCH.patchedSha256 });
  const base = { configPath, platform: 'linux', env: {}, privacyCheck() {}, lookup: lookup(), securityVerifier: verifiedPatch, admissionVerifier: verified, admissionRegistryVerifier: file => { assert.equal(file, databasePath); return { ready: true, schema: 1 }; } };
  try {
    const plan = await preflightMesh(base);
    assert.equal(plan.deviceAdmissionDatabase, databasePath);
    assert.equal(plan.admissionPatch.guardSha256, MESH_DEVICE_ADMISSION_PATCH.guardSha256);
    await assert.rejects(preflightMesh({ ...base, admissionVerifier: async () => ({ ...(await verified()), guardSha256: '0'.repeat(64) }) }), { code: 'MESH_ADMISSION_PATCH_REQUIRED' });
    await assert.rejects(preflightMesh({ ...base, admissionRegistryVerifier: () => ({ ready: false, schema: 1 }) }), { code: 'MESH_ADMISSION_REGISTRY_REQUIRED' });
    let spawned = false;
    await assert.rejects(launchMesh(plan, { securityVerifier: verifiedPatch, admissionVerifier: verified, admissionRegistryVerifier: () => ({ ready: false }), spawnImpl: () => { spawned = true; } }), { code: 'MESH_ADMISSION_REGISTRY_REQUIRED' });
    assert.equal(spawned, false);
  } finally { fs.writeFileSync(configPath, previous); }
});

test('Windows private ACL validator rejects null/empty/public descriptors and foreign owner in memory', async () => {
  const { windowsPrivateAclVerifierSource } = await import('../scripts/abit-mesh-start.mjs');
  const source = windowsPrivateAclVerifierSource();
  assert.match(source, /DiscretionaryAcl/); assert.match(source, /GetOwner/);
  if (process.platform !== 'win32') return;
  const { execFileSync } = await import('node:child_process');
  const script = "$ErrorActionPreference='Stop'\n" + source + String.raw`
$identity=[Security.Principal.WindowsIdentity]::GetCurrent().User
function New-FixtureAcl {
 $a=New-Object Security.AccessControl.DirectorySecurity
 $a.SetOwner($identity)
 $a.SetAccessRuleProtection($true,$false)
 return $a
}
function Add-FixtureAllow($a,$sid) {
 $principal=New-Object Security.Principal.SecurityIdentifier($sid)
 $rule=New-Object Security.AccessControl.FileSystemAccessRule($principal,'FullControl','Allow')
 $a.AddAccessRule($rule)
}
function Assert-Rejected($a) {
 $rejected=$false
 try { Assert-AbitPrivateAcl $a } catch { $rejected=$true }
 if(-not $rejected){throw 'Synthetic unsafe ACL was accepted'}
}
$good=New-FixtureAcl
Add-FixtureAllow $good $identity.Value
Assert-AbitPrivateAcl $good
$empty=New-FixtureAcl
Assert-Rejected $empty
$nullDacl=New-FixtureAcl
$nullDacl.SetSecurityDescriptorSddlForm('O:'+$identity.Value+'D:NO_ACCESS_CONTROL')
Assert-Rejected $nullDacl
$public=New-FixtureAcl
Add-FixtureAllow $public $identity.Value
Add-FixtureAllow $public 'S-1-1-0'
Assert-Rejected $public
$foreign=New-FixtureAcl
Add-FixtureAllow $foreign $identity.Value
$foreign.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-1-0')))
Assert-Rejected $foreign
'private-acl-fixtures-passed'
`;
  const output = execFileSync('powershell.exe', ['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(script,'utf16le').toString('base64')], { encoding: 'utf8', timeout: 15000, windowsHide: true, stdio: 'pipe' });
  assert.match(output, /private-acl-fixtures-passed/);
});
