import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { validateMeshConfiguration } from './abit-mesh-start.mjs';

const REPOSITORY = '/srv/abit-dev-linux/mcp_server_Development_Dev02';
const RUNTIME = path.join(REPOSITORY, '.runtime/abit-remote-release');
const BRANCH = 'feature/abit-remote-platform';
const ORIGIN = 'https://github.com/ABiT-Consulting/mcp_server_Development_Dev02.git';
const PUBLIC_ORIGIN = 'https://mcp.abit.ai';
const LOGO_PATH = '/assets/ar-logo.png';
const GATEWAY = 'abit-remote-gateway.service';
const SERVICES = [GATEWAY, 'abit-remote-mesh.service', 'abit-remote-tunnel.service', 'abit-linux-agent.service'];
const NATIVE_FILES = [
  'package-lock.json', 'node_modules/meshcentral/package.json', 'node_modules/meshcentral/meshcentral.js',
  'node_modules/meshcentral/webserver.js', 'node_modules/meshcentral/meshagent.js',
  'node_modules/meshcentral/meshuser.js', 'node_modules/openid-client/package.json'
];
const CORE_TEST_FILES = Object.freeze([
  'tests/abit-remote-ui.test.mjs',
  'tests/abit-remote-auth-browser.test.mjs',
  'tests/abit-agent-proxy.test.mjs',
  'tests/abit-console-proxy.test.mjs',
  'tests/abit-native-desktop.test.mjs',
  'tests/abit-mesh-client.test.mjs',
  'tests/abit-device-admission.test.mjs',
  'tests/abit-mesh-security-patch.test.mjs',
  'tests/abit-remote-platform.test.mjs',
  'tests/abit-remote-auth.test.mjs',
  'tests/abit-google-signin.test.mjs',
  'tests/abit-google-configure.test.mjs',
  'tests/abit-remote-configure.test.mjs',
  'tests/abit-mesh-start.test.mjs',
  'tests/abit-mesh-oidc-patch.test.mjs',
  'tests/abit-device-pairing.test.mjs',
  'tests/abit-device-pairing-release.test.mjs',
  'tests/abit-remote-jobs.test.mjs',
  'tests/abit-remote-service.test.mjs'
]);
const OPTIONAL_TEST_FILES = Object.freeze([
  'tests/abit-entra-oidc.test.mjs',
  'tests/abit-ad-auth.test.mjs',
  'tests/abit-ad-authorization.test.mjs',
  'tests/abit-ad-native.test.mjs',
  'tests/abit-ad-signin.test.mjs',
  'tests/abit-ad-verifier.test.mjs',
  'tests/abit-ad-login-budget.test.mjs',
  'tests/abit-ad-install.test.mjs',
  'tests/abit-ad-activation.test.mjs',
  'tests/abit-device-access-recovery.test.mjs',
  'tests/abit-linux-access-recovery.test.mjs',
  'tests/abit-access-recovery-ci.test.mjs',
  'tests/abit-remote-retained-ad-inspect.test.mjs',
  'tests/abit-attended-support.test.mjs',
  'tests/abit-staff-eligibility.test.mjs',
  'tests/abit-erp-staff-auth.test.mjs',
  'tests/abit-mesh-rdp-trust.test.mjs',
]);
const terminalStates = new Set(['completed', 'failed', 'timed_out', 'cancelled', 'rejected', 'expired']);
const sha256 = value => createHash('sha256').update(value).digest('hex');
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);
class ActivationError extends Error {
  constructor(code) { super(code); this.code = code; }
}
const requireCondition = (condition, code) => { if (!condition) throw new ActivationError(code); };
const codeOf = error => error instanceof ActivationError ? error.code : 'UNEXPECTED_ACTIVATION_ERROR';

function command(executable, args, { env = process.env, timeout = 20000, allowFailure = false } = {}) {
  const result = spawnSync(executable, args, { cwd: REPOSITORY, env, encoding: 'utf8', timeout, maxBuffer: 2 * 1024 * 1024 });
  if (!allowFailure) requireCondition(!result.error && result.status === 0, 'LOCAL_COMMAND_FAILED');
  return { status: result.status, error: result.error?.code, stdout: result.stdout || '' };
}
const git = (...args) => command('git', args).stdout.trim();
function regularFile(filename, { privateFile = false } = {}) {
  const info = fs.lstatSync(filename);
  requireCondition(info.isFile() && !info.isSymbolicLink(), 'REGULAR_FILE_REQUIRED');
  if (privateFile) requireCondition(info.uid === process.getuid() && (info.mode & 0o077) === 0, 'PRIVATE_FILE_REQUIRED');
  return info;
}
function noLinks(filename) {
  let current = filename;
  while (true) {
    requireCondition(!fs.lstatSync(current).isSymbolicLink(), 'SYMLINK_DENIED');
    if (current === path.dirname(current)) break;
    current = path.dirname(current);
  }
}
function hashFile(filename, options) {
  regularFile(filename, options);
  return sha256(fs.readFileSync(filename));
}
function assertSource(expectedCommit) {
  requireCondition(process.platform === 'linux' && typeof process.getuid === 'function', 'LINUX_REQUIRED');
  requireCondition(/^[a-f0-9]{40}$/.test(expectedCommit || ''), 'EXACT_COMMIT_REQUIRED');
  requireCondition(command('id', ['-un']).stdout.trim() === 'jimran@abitcons.com', 'EXECUTION_IDENTITY_MISMATCH');
  requireCondition(os.hostname() === 'abit-dev-linux', 'HOST_MISMATCH');
  requireCondition(fs.realpathSync(path.dirname(path.dirname(fileURLToPath(import.meta.url)))) === REPOSITORY, 'REPOSITORY_PATH_MISMATCH');
  requireCondition(git('rev-parse', '--show-toplevel') === REPOSITORY, 'REPOSITORY_ROOT_MISMATCH');
  requireCondition(git('remote', 'get-url', 'origin') === ORIGIN, 'REMOTE_MISMATCH');
  requireCondition(git('branch', '--show-current') === BRANCH && git('rev-parse', 'HEAD') === expectedCommit, 'SOURCE_REVISION_MISMATCH');
  requireCondition(git('status', '--porcelain', '--untracked-files=no') === '', 'TRACKED_SOURCE_DIRTY');
  noLinks(RUNTIME);
  const directory = fs.lstatSync(RUNTIME);
  requireCondition(directory.isDirectory() && directory.uid === process.getuid() && (directory.mode & 0o077) === 0, 'PRIVATE_RUNTIME_REQUIRED');
}
function protectedHashes() {
  const names = ['gateway.env', 'config.json', 'gateway/auth.key', 'gateway/jobs.key'];
  for(const name of ['gateway/attended-release.json','gateway/ABiT.Remote.Client.exe','staff-oauth.pending.json','gateway/staff-oauth.json'])if(fs.existsSync(path.join(RUNTIME,name)))names.push(name);
  for (const name of fs.readdirSync(RUNTIME).sort()) if (/\.(?:key|crt)$/.test(name)) names.push(name);
  return Object.fromEntries([...new Set(names)].sort().map(name => {
    const filename = path.join(RUNTIME, name);
    noLinks(filename);
    return [name, hashFile(filename, { privateFile: !name.endsWith('.crt') })];
  }));
}
function nativeHashes() {
  return Object.fromEntries(NATIVE_FILES.map(name => [name, hashFile(path.join(REPOSITORY, name))]));
}
function envFile() {
  const result = {};
  for (const raw of fs.readFileSync(path.join(RUNTIME, 'gateway.env'), 'utf8').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^([A-Z][A-Z0-9_]*)=(.*)$/.exec(line);
    requireCondition(match && !Object.hasOwn(result, match[1]), 'GATEWAY_ENV_INVALID');
    let value = match[2].trim();
    if (value.startsWith('"')) {
      try { value = JSON.parse(value); } catch { throw new ActivationError('GATEWAY_ENV_INVALID'); }
    } else if (value.startsWith("'")) {
      requireCondition(value.endsWith("'"), 'GATEWAY_ENV_INVALID');
      value = value.slice(1, -1);
    }
    requireCondition(typeof value === 'string' && !/[\0\r\n]/.test(value), 'GATEWAY_ENV_INVALID');
    result[match[1]] = value;
  }
  return result;
}
function assertGoogleRetained() {
  const environment = envFile();
  requireCondition(!Object.keys(environment).some(name => /^ABIT_(?:ENTRA|AD)_/i.test(name)), 'ENTRA_ACTIVATION_NOT_AUTHORIZED');
  requireCondition(!Object.keys(process.env).some(name => /^ABIT_(?:ENTRA|AD)_/i.test(name)), 'ENTRA_ACTIVATION_NOT_AUTHORIZED');
  const configuration = JSON.parse(fs.readFileSync(path.join(RUNTIME, 'config.json'), 'utf8'));
  const checked = validateMeshConfiguration(configuration, RUNTIME);
  requireCondition(checked.googleOidc === true && checked.entraOidc !== true && checked.adAuth !== true && checked.publicUrl === PUBLIC_ORIGIN, 'GOOGLE_PROVIDER_MUST_REMAIN');
  requireCondition(environment.ABIT_PUBLIC_URL === PUBLIC_ORIGIN, 'PUBLIC_ORIGIN_MISMATCH');
  requireCondition(environment.ABIT_GOOGLE_CLIENT_ID === configuration.domains.console.authStrategies.oidc.client.client_id, 'GOOGLE_CLIENT_MISMATCH');
  requireCondition(path.resolve(environment.ABIT_RUNTIME_DIR || '') === path.join(RUNTIME, 'gateway'), 'GATEWAY_RUNTIME_MISMATCH');
  requireCondition(path.resolve(environment.ABIT_MESH_CONFIG || '') === path.join(RUNTIME, 'config.json'), 'MESH_CONFIG_PATH_MISMATCH');
  return true;
}
export function focusedTestFiles() {
  const optional = OPTIONAL_TEST_FILES.filter(filename => command('git', ['cat-file', '-e', 'HEAD:' + filename], { allowFailure: true }).status === 0);
  return [...CORE_TEST_FILES, ...optional];
}
export function captureCIBaseline(expectedCommit) {
  assertSource(expectedCommit);
  assertGoogleRetained();
  const testFiles = focusedTestFiles();
  for (const filename of testFiles) regularFile(path.join(REPOSITORY, filename));
  return {
    repository: REPOSITORY, branch: BRANCH, commit: expectedCommit,
    provider: 'google', testFiles, protectedHashes: protectedHashes(), nativeHashes: nativeHashes(),
    packageLockSHA256: hashFile(path.join(REPOSITORY, 'package-lock.json')),
    logoSHA256: hashFile(path.join(REPOSITORY, 'src/abit-remote-ar.png'))
  };
}

// Separate read-only verification of the already activated company-AD profile.
// This does not authorize activation, prepare an AD plan, or change authentication.
export const CURRENT_AD_CI_PROVIDER = 'ad-with-existing-google-migration';
export const CURRENT_AD_CI_ENVIRONMENT = Object.freeze({
  ABIT_AD_ENABLED: '1',
  ABIT_AD_REALM: 'ABITCONS.COM',
  ABIT_AD_UPN_SUFFIX: 'abitcons.com',
  ABIT_AD_DC_HOSTNAME: 'devserver16.abitcons.com',
  ABIT_AD_SEARCH_BASE: 'DC=abitcons,DC=com',
  ABIT_AD_DOMAIN_SID: 'S-1-5-21-2761477701-903393555-3608614079',
  ABIT_AD_NETBIOS_DOMAIN: 'ABITCONSULTING',
  ABIT_AD_REQUIRED_GROUP_SIDS: 'S-1-5-21-2761477701-903393555-3608614079-513',
  ABIT_AD_GOOGLE_MIGRATION: '1'
});
export function validateCurrentAdCiProfile(configuration, environment, {
  runtime = RUNTIME, inheritedEnvironment = {}
} = {}) {
  requireCondition(configuration && typeof configuration === 'object' &&
    environment && typeof environment === 'object' && !Array.isArray(environment),
    'CURRENT_AD_PROFILE_REQUIRED');
  requireCondition(!Object.keys(inheritedEnvironment).some(name => /^ABIT_(?:ENTRA|AD)_/i.test(name)),
    'CURRENT_AD_INHERITED_OVERRIDE_DENIED');
  requireCondition(!Object.keys(environment).some(name => /^ABIT_ENTRA_/i.test(name)) &&
    Object.keys(environment).filter(name => /^ABIT_AD_/i.test(name))
      .every(name => Object.hasOwn(CURRENT_AD_CI_ENVIRONMENT, name)) &&
    Object.entries(CURRENT_AD_CI_ENVIRONMENT).every(([name, value]) => environment[name] === value),
    'CURRENT_AD_ENVIRONMENT_MISMATCH');
  const checked = validateMeshConfiguration(configuration, runtime);
  requireCondition(checked.adAuth === true && checked.adGoogleMigration === true &&
    checked.googleOidc === true && checked.entraOidc !== true &&
    checked.publicUrl === PUBLIC_ORIGIN, 'CURRENT_AD_PROVIDER_REQUIRED');
  const expectedPolicy = {
    realm: CURRENT_AD_CI_ENVIRONMENT.ABIT_AD_REALM,
    upnSuffix: CURRENT_AD_CI_ENVIRONMENT.ABIT_AD_UPN_SUFFIX,
    dcHostname: CURRENT_AD_CI_ENVIRONMENT.ABIT_AD_DC_HOSTNAME,
    searchBase: CURRENT_AD_CI_ENVIRONMENT.ABIT_AD_SEARCH_BASE,
    domainSid: CURRENT_AD_CI_ENVIRONMENT.ABIT_AD_DOMAIN_SID,
    netbiosDomain: CURRENT_AD_CI_ENVIRONMENT.ABIT_AD_NETBIOS_DOMAIN,
    requiredGroupSids: CURRENT_AD_CI_ENVIRONMENT.ABIT_AD_REQUIRED_GROUP_SIDS.split(',')
  };
  requireCondition(Object.entries(expectedPolicy).every(([name, value]) => same(checked.ad[name], value)),
    'CURRENT_AD_POLICY_MISMATCH');
  requireCondition(environment.ABIT_PUBLIC_URL === PUBLIC_ORIGIN &&
    environment.ABIT_GOOGLE_CLIENT_ID === configuration.domains.console.authStrategies.oidc.client.client_id,
    'CURRENT_AD_PUBLIC_PROVIDER_MISMATCH');
  requireCondition(path.resolve(environment.ABIT_RUNTIME_DIR || '') === path.join(runtime, 'gateway') &&
    path.resolve(environment.ABIT_MESH_CONFIG || '') === path.join(runtime, 'config.json') &&
    checked.adLoginAttemptDatabase === path.join(runtime, 'gateway', 'auth.sqlite') &&
    checked.deviceAdmissionDatabase === checked.adLoginAttemptDatabase &&
    environment.ABIT_DEVICE_PAIRING_ENABLED === '1',
    'CURRENT_AD_RUNTIME_MISMATCH');
  requireCondition(environment.ABIT_MESH_BASE_URL === 'http://127.0.0.1:' + checked.meshPort + '/console/' &&
    environment.ABIT_MESH_AGENT_BASE_URL === 'http://127.0.0.1:' + checked.agentPort + '/console/',
    'CURRENT_AD_NATIVE_ROUTE_MISMATCH');
  return Object.freeze({ provider: CURRENT_AD_CI_PROVIDER, readOnly: true, activationPermitted: false });
}
export function currentAdNativeHashes() {
  const extra = [
    'node_modules/meshcentral/common.js',
    'node_modules/@seald-io/nedb/package.json',
    'node_modules/@seald-io/nedb/lib/datastore.js',
    'node_modules/@seald-io/nedb/lib/model.js',
    'node_modules/@seald-io/nedb/lib/persistence.js',
    'node_modules/@seald-io/nedb/lib/storage.js'
  ];
  requireCondition(JSON.parse(fs.readFileSync(path.join(REPOSITORY, 'node_modules/meshcentral/package.json'), 'utf8')).version === '1.3.2' &&
    JSON.parse(fs.readFileSync(path.join(REPOSITORY, extra[1]), 'utf8')).version === '4.1.2',
    'CURRENT_AD_NATIVE_VERSION_MISMATCH');
  return { ...nativeHashes(), ...Object.fromEntries(extra.map(name => [name, hashFile(path.join(REPOSITORY, name))])) };
}

// Hash only the exact installed driver used by bounded offline recovery.
// No datastore, database collection or authentication object is constructed.
export function accessRecoveryDriverHashes() {
  const meshPackage = path.join(REPOSITORY, 'node_modules/meshcentral/package.json');
  const fromMesh = createRequire(meshPackage);
  const driverPackage = fromMesh.resolve('@seald-io/nedb/package.json');
  const driverEntry = fromMesh.resolve('@seald-io/nedb');
  const driverRoot = path.join(REPOSITORY, 'node_modules/@seald-io/nedb');
  requireCondition(driverPackage === path.join(driverRoot, 'package.json') &&
    driverEntry === path.join(driverRoot, 'index.js'), 'RECOVERY_DRIVER_PATH_MISMATCH');
  for (const filename of [meshPackage, driverPackage, driverEntry]) {
    noLinks(filename);
    regularFile(filename);
  }
  const lock = JSON.parse(fs.readFileSync(path.join(REPOSITORY, 'package-lock.json'), 'utf8'));
  requireCondition(JSON.parse(fs.readFileSync(meshPackage, 'utf8')).version === '1.3.2' &&
    JSON.parse(fs.readFileSync(driverPackage, 'utf8')).version === '4.1.2' &&
    lock.packages?.['node_modules/meshcentral']?.version === '1.3.2' &&
    lock.packages?.['node_modules/@seald-io/nedb']?.version === '4.1.2',
    'RECOVERY_DRIVER_VERSION_MISMATCH');
  const filenames = new Set([
    'package-lock.json', 'node_modules/meshcentral/package.json',
    'node_modules/meshcentral/common.js',
    'node_modules/@seald-io/nedb/package.json', 'node_modules/@seald-io/nedb/index.js'
  ]);
  const pending = [path.join(driverRoot, 'lib')];
  let visited = 0;
  while (pending.length) {
    const directory = pending.pop();
    noLinks(directory);
    requireCondition(fs.lstatSync(directory).isDirectory() && ++visited <= 100,
      'RECOVERY_DRIVER_TREE_INVALID');
    for (const entry of fs.readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const filename = path.join(directory, entry.name);
      requireCondition(!entry.isSymbolicLink(), 'RECOVERY_DRIVER_PATH_MISMATCH');
      if (entry.isDirectory()) pending.push(filename);
      else {
        requireCondition(entry.isFile(), 'RECOVERY_DRIVER_TREE_INVALID');
        if (entry.name.endsWith('.js')) filenames.add(path.relative(REPOSITORY, filename).split(path.sep).join('/'));
      }
    }
  }
  requireCondition(filenames.size > 5 && filenames.size <= 100, 'RECOVERY_DRIVER_TREE_INVALID');
  return Object.fromEntries([...filenames].sort().map(name => {
    const filename = path.join(REPOSITORY, name);
    noLinks(filename);
    return [name, hashFile(filename)];
  }));
}

function currentAdMeshUnitHash() {
  const name = 'abit-remote-mesh.service';
  const unit = systemctl(['cat', name]).stdout;
  const effective = systemctl(['show', name, '--property=WorkingDirectory,Environment,EnvironmentFiles,FragmentPath,DropInPaths,Type,User,Group,NeedDaemonReload']).stdout;
  const execution = systemctl(['show', name, '--property=ExecStart']).stdout;
  requireCondition(effective.includes('WorkingDirectory=' + REPOSITORY + '\n') &&
    effective.includes('NeedDaemonReload=no\n') &&
    execution.includes('abit-mesh-start.mjs') && execution.includes('config.json'),
    'CURRENT_AD_MESH_UNIT_MISMATCH');
  requireCondition(!/ABIT_(?:ENTRA|AD)_[A-Z_]*=/.test(unit + effective),
    'CURRENT_AD_INHERITED_OVERRIDE_DENIED');
  return sha256(JSON.stringify({ unit, effective }));
}
export function captureCurrentAdCIBaseline(expectedCommit) {
  assertSource(expectedCommit);
  const profile = validateCurrentAdCiProfile(
    JSON.parse(fs.readFileSync(path.join(RUNTIME, 'config.json'), 'utf8')), envFile(),
    { inheritedEnvironment: process.env });
  const testFiles = focusedTestFiles();
  for (const filename of testFiles) regularFile(path.join(REPOSITORY, filename));
  const services = servicesState();
  assertActive(services);
  return {
    repository: REPOSITORY, branch: BRANCH, commit: expectedCommit, ...profile, testFiles,
    protectedHashes: protectedHashes(), nativeHashes: currentAdNativeHashes(),
    recoveryDriverHashes: accessRecoveryDriverHashes(),
    services, gatewayUnitSHA256: serviceDefinition(), meshUnitSHA256: currentAdMeshUnitHash(),
    managerEnvironmentSHA256: managerProviderHash(),
    packageLockSHA256: hashFile(path.join(REPOSITORY, 'package-lock.json')),
    logoSHA256: hashFile(path.join(REPOSITORY, 'src/abit-remote-ar.png'))
  };
}

const serviceEnvironment = () => ({
  ...process.env,
  XDG_RUNTIME_DIR: '/run/user/' + process.getuid(),
  DBUS_SESSION_BUS_ADDRESS: 'unix:path=/run/user/' + process.getuid() + '/bus'
});
function systemctl(args, options) {
  return command('systemctl', ['--user', ...args], { ...options, env: serviceEnvironment() });
}
function serviceState(name) {
  const output = systemctl(['show', name, '--property=Id,MainPID,ActiveState,SubState,NRestarts']).stdout;
  const state = Object.fromEntries(output.trim().split('\n').map(line => line.split(/=(.*)/s).slice(0, 2)));
  requireCondition(state.Id === name, 'SERVICE_ID_MISMATCH');
  return state;
}
function servicesState() { return Object.fromEntries(SERVICES.map(name => [name, serviceState(name)])); }
function assertActive(states) {
  for (const name of SERVICES) requireCondition(states[name].ActiveState === 'active' && states[name].SubState === 'running' && Number(states[name].MainPID) > 0, 'SERVICE_NOT_HEALTHY');
}
function serviceDefinition() {
  // ExecStart's structured runtime state contains PID and start/stop timestamps.
  // Fingerprint static unit text and static effective properties instead.
  const unit = systemctl(['cat', GATEWAY]).stdout;
  const effective = systemctl(['show', GATEWAY, '--property=WorkingDirectory,Environment,EnvironmentFiles,FragmentPath,DropInPaths,Type,User,Group,NeedDaemonReload']).stdout;
  const execution = systemctl(['show', GATEWAY, '--property=ExecStart']).stdout;
  requireCondition(effective.includes('WorkingDirectory=' + REPOSITORY + '\n'), 'GATEWAY_WORKING_DIRECTORY_MISMATCH');
  requireCondition(effective.includes('NeedDaemonReload=no\n'), 'GATEWAY_UNIT_RELOAD_PENDING');
  requireCondition(execution.includes('abit-remote-platform.mjs') && execution.includes('gateway.env'), 'GATEWAY_COMMAND_MISMATCH');
  requireCondition(!/ABIT_(?:ENTRA|AD)_[A-Z_]*=/.test(unit + effective), 'ENTRA_ACTIVATION_NOT_AUTHORIZED');
  return sha256(JSON.stringify({ unit, effective }));
}
function managerProviderHash() {
  // Inspect configured startup inheritance through the authorized user bus.
  // /proc environ can be intentionally inaccessible; no privilege/permission override is used.
  const lines = systemctl(['show-environment']).stdout.split('\n').filter(line => /^ABIT_[A-Z0-9_]*=/.test(line)).sort();
  const keys = lines.map(line => line.split('=', 1)[0]);
  requireCondition(!keys.some(name => /^ABIT_(?:ENTRA|AD)_/i.test(name)), 'ENTRA_ACTIVATION_NOT_AUTHORIZED');
  return sha256(JSON.stringify(lines));
}
function assertNoUnfinishedJobs() {
  const filename = path.join(RUNTIME, 'gateway/jobs.sqlite');
  regularFile(filename, { privateFile: true });
  const db = new DatabaseSync(filename, { readOnly: true });
  try {
    db.exec('PRAGMA query_only=ON');
    const groups = db.prepare('SELECT state,COUNT(*) AS count FROM remote_jobs GROUP BY state').all();
    const unfinished = groups.filter(row => !terminalStates.has(row.state)).reduce((sum, row) => sum + Number(row.count), 0);
    requireCondition(unfinished === 0, 'UNFINISHED_REMOTE_JOBS');
    return 0;
  } finally { db.close(); }
}
async function fetchPublic(relative, maximumBytes = 1024 * 1024) {
  const response = await fetch(PUBLIC_ORIGIN + relative, { redirect: 'manual', cache: 'no-store', signal: AbortSignal.timeout(10000), headers: { Accept: relative === LOGO_PATH ? 'image/png' : 'text/html,application/json' } });
  const declaredLength = Number(response.headers.get('content-length') || 0);
  requireCondition(!declaredLength || declaredLength <= maximumBytes, 'PUBLIC_RESPONSE_TOO_LARGE');
  const reader = response.body?.getReader();
  const chunks = [];
  let length = 0;
  if (reader) while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    length += value.length;
    if (length > maximumBytes) { await reader.cancel(); throw new ActivationError('PUBLIC_RESPONSE_TOO_LARGE'); }
    chunks.push(Buffer.from(value));
  }
  return { status: response.status, type: response.headers.get('content-type') || '', location: response.headers.get('location'), bytes: Buffer.concat(chunks) };
}
async function health() {
  const response = await fetchPublic('/health', 65536);
  requireCondition(response.status === 200, 'PUBLIC_HEALTH_HTTP_FAILED');
  let body;
  try { body = JSON.parse(response.bytes.toString('utf8')); } catch { throw new ActivationError('PUBLIC_HEALTH_INVALID'); }
  requireCondition(body.status === 'ok' && body.service === 'abit-remote', 'PUBLIC_HEALTH_INVALID');
  return { status: body.status, service: body.service, version: body.version };
}
function assertBrandedLogin(page) {
  requireCondition(page.status === 200 && /text\/html/i.test(page.type), 'LOGIN_HTML_UNAVAILABLE');
  const html = page.bytes.toString('utf8');
  requireCondition(/<img\b[^>]*\bsrc=["']\/assets\/ar-logo\.png["']/i.test(html), 'LOGIN_BRAND_MISSING');
  requireCondition(/action=["']\/login\/google["']/i.test(html), 'GOOGLE_LOGIN_MISSING');
  requireCondition(!/action=["']\/login\/(?:entra|ad|work)["']/i.test(html), 'ENTRA_ACTIVATION_NOT_AUTHORIZED');
}
async function verifyBranding(logoSHA256) {
  const logo = await fetchPublic(LOGO_PATH, 8 * 1024 * 1024);
  requireCondition(logo.status === 200 && /^image\/png(?:;|$)/i.test(logo.type), 'PUBLIC_LOGO_HTTP_FAILED');
  requireCondition(logo.bytes.subarray(0, 8).equals(Buffer.from('89504e470d0a1a0a', 'hex')) && sha256(logo.bytes) === logoSHA256, 'PUBLIC_LOGO_HASH_MISMATCH');
  const login = await fetchPublic('/login');
  assertBrandedLogin(login);
  const connect = await fetchPublic('/connect');
  if (connect.status === 200) {
    requireCondition(/<img\b[^>]*\bsrc=["']\/assets\/ar-logo\.png["']/i.test(connect.bytes.toString('utf8')), 'CONNECT_BRAND_MISSING');
    return { logoSHA256, login: 'branded_google_login', connect: 'public_branded_connect_html', authenticatedConnectHtmlVerified: false };
  }
  requireCondition([302, 303].includes(connect.status) && typeof connect.location === 'string', 'CONNECT_REDIRECT_INVALID');
  const location = new URL(connect.location, PUBLIC_ORIGIN);
  requireCondition(location.origin === PUBLIC_ORIGIN && location.pathname === '/login' && !location.username && !location.password && !location.hash, 'CONNECT_REDIRECT_INVALID');
  assertBrandedLogin(await fetchPublic(location.pathname + location.search));
  return { logoSHA256, login: 'branded_google_login', connect: 'branded_login_redirect', authenticatedConnectHtmlVerified: false };
}
function writeRecord(filename, record, initial = false) {
  const bytes = JSON.stringify(record, null, 2) + '\n';
  if (initial) {
    const descriptor = fs.openSync(filename, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | fs.constants.O_NOFOLLOW, 0o600);
    try { fs.writeFileSync(descriptor, bytes); fs.fsyncSync(descriptor); } finally { fs.closeSync(descriptor); }
    return;
  }
  regularFile(filename, { privateFile: true });
  const temporary = filename + '.' + process.pid + '.' + randomUUID() + '.tmp';
  const descriptor = fs.openSync(temporary, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(descriptor, bytes); fs.fsyncSync(descriptor); } finally { fs.closeSync(descriptor); }
  try { fs.renameSync(temporary, filename); } finally { try { fs.unlinkSync(temporary); } catch {} }
}
export function parseActivationArguments(argv) {
  const values = {};
  for (let index = 0; index < argv.length; index += 2) {
    const key = argv[index];
    requireCondition(['--expected-commit', '--run-id'].includes(key) && !Object.hasOwn(values, key) && argv[index + 1], 'ARGUMENTS_INVALID');
    values[key] = argv[index + 1];
  }
  requireCondition(/^[a-f0-9]{40}$/.test(values['--expected-commit'] || '') && /^[0-9]{1,16}$/.test(values['--run-id'] || ''), 'ARGUMENTS_INVALID');
  return { expectedCommit: values['--expected-commit'], runId: values['--run-id'] };
}
export async function activateBranding({ expectedCommit, runId }) {
  assertSource(expectedCommit);
  requireCondition(/^[0-9]{1,16}$/.test(runId || ''), 'RUN_ID_INVALID');
  const stem = runId + '-' + expectedCommit.slice(0, 12);
  const ciPath = path.join(RUNTIME, 'ar-ci-' + stem + '.json');
  const receiptPath = path.join(RUNTIME, 'ar-branding-activation-' + stem + '.json');
  const lockPath = path.join(RUNTIME, 'ar-branding-activation.lock');
  const lockValue = { pid: process.pid, runId, commit: expectedCommit, nonce: randomUUID() };
  let lock;
  try { lock = fs.openSync(lockPath, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | fs.constants.O_NOFOLLOW, 0o600); }
  catch (error) { throw new ActivationError(error.code === 'EEXIST' ? 'ACTIVATION_LOCK_EXISTS' : 'ACTIVATION_LOCK_UNAVAILABLE'); }
  let record = { schema: 1, phase: 'preflight', sourceCommit: expectedCommit, runId, startedAt: new Date().toISOString(), activationAttempted: false, originalCommandsReplayed: 0 };
  let receiptCreated = false;
  try {
    fs.writeFileSync(lock, JSON.stringify(lockValue)); fs.fsyncSync(lock);
    requireCondition(!fs.existsSync(receiptPath), 'ACTIVATION_RECEIPT_ALREADY_EXISTS');
    writeRecord(receiptPath, record, true); receiptCreated = true;
    regularFile(ciPath, { privateFile: true });
    const ci = JSON.parse(fs.readFileSync(ciPath, 'utf8'));
    requireCondition(ci.schema === 1 && ci.phase === 'verified' && ci.commit === expectedCommit && ci.runId === runId && ci.testExitCode === 0 && ci.remoteHeadVerified === expectedCommit && ci.rollbackCommitRetainedInRemoteHistory === true, 'CI_EVIDENCE_REQUIRED');
    requireCondition(same(ci.testFiles, focusedTestFiles()) && /^[a-f0-9]{40}$/.test(ci.sourceBefore || ''), 'CI_EVIDENCE_INVALID');
    const tapPath = path.join(RUNTIME, 'ar-ci-' + stem + '.tap');
    requireCondition(hashFile(tapPath, { privateFile: true }) === ci.tapSHA256, 'CI_TAP_HASH_MISMATCH');
    requireCondition(command('git', ['merge-base', '--is-ancestor', ci.sourceBefore, expectedCommit], { allowFailure: true }).status === 0, 'ROLLBACK_HISTORY_UNVERIFIED');
    const baseline = captureCIBaseline(expectedCommit);
    requireCondition(same(baseline, ci.baseline), 'STATE_CHANGED_AFTER_CI');
    const before = servicesState();
    assertActive(before);
    const managerEnvironmentHash = managerProviderHash();
    const definitionHash = serviceDefinition();
    const beforeHealth = await health();
    assertNoUnfinishedJobs();
    record = {
      ...record, previousSourceCommit: ci.sourceBefore, previousCommitRetainedInRemoteHistory: ci.rollbackCommitRetainedInRemoteHistory === true,
      ciEvidence: ciPath, ciEvidenceSHA256: hashFile(ciPath, { privateFile: true }), protectedHashes: baseline.protectedHashes,
      nativeHashes: baseline.nativeHashes, logoSHA256: baseline.logoSHA256, packageLockSHA256: baseline.packageLockSHA256,
      servicesBefore: before, healthBefore: beforeHealth, serviceDefinitionSHA256: definitionHash,
      managerABITEnvironmentSHA256: managerEnvironmentHash,
      providerVerification: ['private gateway.env', 'effective systemd unit environment', 'systemd user manager environment', 'public Google sign-in HTML'],
      providerRetained: 'google', unfinishedJobsBefore: 0,
      rollbackInstructions: [
        'Inspect this receipt and current service/health state before any further action; a timeout does not authorize another restart.',
        'The prior source commit is recorded above and remains an ancestor of the verified remote commit. Verify the actual prior running revision using the preceding successful activation receipt before preparing a reviewed rollback commit.',
        'Preserve unrelated source work and all runtime databases, credentials, certificates, device IDs and configuration. Do not restore auth/jobs databases or rerun installer/remote commands.',
        'Use a separately reviewed Azure DevOps run for any necessary rollback. This helper performs no automatic rollback or retry.'
      ]
    };
    writeRecord(receiptPath, record);
    // Recheck immediately before the only mutating service operation.
    assertSource(expectedCommit);
    assertGoogleRetained();
    requireCondition(same(protectedHashes(), baseline.protectedHashes) && same(nativeHashes(), baseline.nativeHashes), 'STATE_CHANGED_BEFORE_ACTIVATION');
    requireCondition(same(servicesState(), before) && serviceDefinition() === definitionHash && managerProviderHash() === managerEnvironmentHash, 'SERVICE_CHANGED_BEFORE_ACTIVATION');
    assertNoUnfinishedJobs();
    record.phase = 'gateway_restart_requested';
    record.activationAttempted = true;
    writeRecord(receiptPath, record);
    const restarted = systemctl(['restart', GATEWAY], { timeout: 25000, allowFailure: true });
    requireCondition(!restarted.error && restarted.status === 0, 'GATEWAY_RESTART_OUTCOME_UNVERIFIED');
    let after, afterHealth;
    for (let attempt = 0; attempt < 10; attempt++) {
      try {
        after = servicesState(); assertActive(after);
        requireCondition(after[GATEWAY].MainPID !== before[GATEWAY].MainPID, 'GATEWAY_PID_NOT_CHANGED');
        afterHealth = await health();
        break;
      } catch (error) {
        if (attempt === 9) throw error;
        await delay(1000);
      }
    }
    requireCondition(managerProviderHash() === managerEnvironmentHash, 'PROVIDER_STARTUP_ENVIRONMENT_CHANGED');
    assertGoogleRetained();
    requireCondition(serviceDefinition() === definitionHash, 'SERVICE_DEFINITION_CHANGED');
    for (const name of SERVICES.filter(value => value !== GATEWAY)) requireCondition(same(after[name], before[name]), 'UNRELATED_SERVICE_CHANGED');
    requireCondition(same(protectedHashes(), baseline.protectedHashes), 'PROTECTED_FILES_CHANGED');
    requireCondition(same(nativeHashes(), baseline.nativeHashes), 'INSTALLED_DEPENDENCIES_CHANGED');
    assertSource(expectedCommit);
    const branding = await verifyBranding(baseline.logoSHA256);
    record = { ...record, phase: 'verified', verifiedAt: new Date().toISOString(), servicesAfter: after, healthAfter: afterHealth, branding, protectedFilesUnchanged: true, installedDependenciesUnchanged: true, unrelatedServicesUnchanged: true };
    writeRecord(receiptPath, record);
    return { phase: record.phase, sourceCommit: expectedCommit, receiptPath, health: afterHealth, branding, providerRetained: 'google' };
  } catch (error) {
    if (receiptCreated) {
      record.phase = record.activationAttempted ? 'activation_outcome_unverified' : 'preflight_failed';
      record.failedAt = new Date().toISOString();
      record.failureCode = codeOf(error);
      record.requiresReconciliation = record.activationAttempted;
      try { record.servicesObservedAfterFailure = servicesState(); } catch {}
      try { writeRecord(receiptPath, record); } catch {}
    }
    throw new ActivationError(codeOf(error));
  } finally {
    fs.closeSync(lock);
    try {
      const current = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
      if (current.nonce === lockValue.nonce) fs.unlinkSync(lockPath);
    } catch {}
  }
}

// Shared local release guards. No caller input selects paths, units or providers.
export const releaseGuards = Object.freeze({
  repository: REPOSITORY, runtime: RUNTIME, publicOrigin: PUBLIC_ORIGIN,
  assertSource, regularFile, noLinks, hashFile, protectedHashes, nativeHashes, envFile,
  servicesState, assertActive, assertNoUnfinishedJobs, serviceDefinition, managerProviderHash,
  fetchPublic, health, writeRecord, systemctl,
});

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const result = await activateBranding(parseActivationArguments(process.argv.slice(2)));
    process.stdout.write(JSON.stringify(result) + '\n');
  } catch (error) {
    process.stderr.write(JSON.stringify({ status: 'not_verified', code: codeOf(error), note: 'Read the private CI/activation receipt before retrying. No automatic restart or rollback was performed.' }) + '\n');
    process.exitCode = 1;
  }
}
