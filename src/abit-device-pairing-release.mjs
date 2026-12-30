import { readFileSync, lstatSync, existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { preflightMesh } from '../scripts/abit-mesh-start.mjs';
import { validateEntraConfiguration } from './abit-entra-profile.mjs';
import { validateAdConfiguration, adConfigurationFromNative } from './abit-ad-profile.mjs';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const WINDOWS_AGENT_PIN = Object.freeze({
  tag: 'legacy-1.2.6', filename: 'MeshService64.exe', size: 3444736,
  sha384: '319d3ad514173be85838bf7ba5995e11671d8f8e6df8e51b74c8304c3caf70e754e69db74b1baec1a6430ece213ab293'
});
export const LINUX_AGENT_PIN = Object.freeze({
  tag: 'legacy-1.2.6', filename: 'meshagent_x86-64', size: 3757520,
  sha384: '1bf04d9ced5c4be006d1ed714da04048d26e8f3ffdd02f39b69a73b6d73da98682dda7401ef33f04c621549aff6c3a28'
});
export const WINDOWS_NODE_PIN = Object.freeze({
  version: '24.24.0', url: 'https://nodejs.org/dist/v24.24.0/node-v24.24.0-win-x64.zip',
  sha256: '97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc'
});
export const WINDOWS_NODE_ARCHIVE = Object.freeze({
  filename: 'node-v24.24.0-win-x64.zip',
  route: '/install/node-v24.24.0-win-x64.zip', size: 37858374
});
const hash = (algorithm, bytes) => createHash(algorithm).update(bytes).digest('hex');
const samePath = (a, b) => process.platform === 'win32' ? path.resolve(a).toLowerCase() === path.resolve(b).toLowerCase() : path.resolve(a) === path.resolve(b);
function fail() { throw new Error('Device pairing requires the reviewed Mesh admission configuration, reviewed sign-in and pinned installation artifacts.'); }
function regular(filename, maximum) {
  for (let current = path.resolve(filename); current !== path.dirname(current); current = path.dirname(current)) {
    if (existsSync(current) && lstatSync(current).isSymbolicLink()) fail();
  }
  const stat = lstatSync(filename);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size < 1 || stat.size > maximum) fail();
  return readFileSync(filename);
}
export function readWindowsNodeArchive(filename) {
  const bytes = regular(filename, WINDOWS_NODE_ARCHIVE.size);
  if (bytes.length !== WINDOWS_NODE_ARCHIVE.size || hash('sha256', bytes) !== WINDOWS_NODE_PIN.sha256) fail();
  return bytes;
}
function normalize(value) {
  if (Array.isArray(value)) return value.map(normalize);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key.toLowerCase(), normalize(item)]));
  return value;
}
export function renderWindowsInstaller(source, publicUrl) {
  const origin = new URL(publicUrl);
  if (origin.protocol !== 'https:' || origin.username || origin.password || origin.pathname !== '/' || origin.search || origin.hash || /['\r\n\0]/.test(origin.origin)) fail();
  const marker = "$script:AbitPublicOrigin='https://mcp.abit.ai'";
  if (source.indexOf(marker) < 0 || source.indexOf(marker) !== source.lastIndexOf(marker)) fail();
  return source.replace(marker, "$script:AbitPublicOrigin='" + origin.origin + "'");
}
export function renderLinuxInstaller(source, publicUrl) {
  const origin = new URL(publicUrl);
  if (origin.protocol !== 'https:' || origin.username || origin.password || origin.pathname !== '/' || origin.search || origin.hash) fail();
  const marker = "PUBLIC_ORIGIN = 'https://mcp.abit.ai'";
  if (!source.includes(marker) || source.indexOf(marker) !== source.lastIndexOf(marker)) fail();
  return source.replace(marker, "PUBLIC_ORIGIN = '" + origin.origin + "'");
}
export function verifyPairingIdentityProvider({ plan, config, googleClientId, entra, ad, adGoogleMigration = false }) {
  if (typeof adGoogleMigration !== 'boolean') fail();
  if (ad !== undefined) {
    const expected = validateAdConfiguration(ad), domain = config.domains?.console;
    if (entra !== undefined || plan.adAuth !== true || plan.entraOidc || domain?.auth !== 'abit-ad' ||
        JSON.stringify(adConfigurationFromNative(domain.abitad)) !== JSON.stringify(expected) ||
        JSON.stringify(plan.ad) !== JSON.stringify(expected) || plan.adGoogleMigration !== adGoogleMigration ||
        (domain.abitad_google_migration === true) !== adGoogleMigration || (typeof googleClientId === 'string') !== adGoogleMigration ||
        plan.googleOidc !== adGoogleMigration || typeof plan.adLoginAttemptDatabase !== 'string' ||
        typeof config.settings?.abitadloginattemptdatabase !== 'string' ||
        !samePath(plan.adLoginAttemptDatabase, config.settings.abitadloginattemptdatabase)) fail();
    if (adGoogleMigration && (domain.authstrategies?.oidc?.custom?.preset !== 'google' ||
        domain.authstrategies.oidc.client?.client_id !== googleClientId)) fail();
    return adGoogleMigration ? 'ad-google-migration' : 'ad';
  }
  if (adGoogleMigration || plan.adAuth || config.domains?.console?.auth === 'abit-ad') fail();
  if (googleClientId !== undefined && entra !== undefined) fail();
  const native = config.domains?.console?.authstrategies?.oidc;
  if (entra !== undefined) {
    const expected = validateEntraConfiguration(entra);
    if (plan.entraOidc !== true || plan.googleOidc !== false || native?.custom?.preset !== 'azure' ||
        native?.client?.client_id !== expected.clientId || native.custom.tenant_id !== expected.tenantId ||
        JSON.stringify(native.custom.abit_required_groups) !== JSON.stringify(expected.requiredGroupIds) ||
        JSON.stringify(native.custom.abit_upn_domains) !== JSON.stringify(expected.upnDomains) ||
        JSON.stringify(plan.entra) !== JSON.stringify(expected)) fail();
    return 'entra';
  }
  if (typeof googleClientId !== 'string' || plan.googleOidc !== true || plan.entraOidc ||
      native?.custom?.preset !== 'google' || native?.client?.client_id !== googleClientId) fail();
  return 'google';
}
export async function loadDevicePairingRelease({
  publicUrl, runtimeDirectory, meshConfigPath, googleClientId, entra, ad, adGoogleMigration = false, meshBaseUrl, meshAgentBaseUrl, root = repository
}) {
  if (typeof meshConfigPath !== 'string' || !path.isAbsolute(meshConfigPath) || (typeof googleClientId !== 'string' && entra === undefined && ad === undefined) || !runtimeDirectory) fail();
  const plan = await preflightMesh({ configPath: meshConfigPath, root });
  const config = normalize(JSON.parse(regular(meshConfigPath, 1048576).toString('utf8')));
  const databasePath = path.join(path.resolve(runtimeDirectory), 'auth.sqlite');
  verifyPairingIdentityProvider({ plan, config, googleClientId, entra, ad, adGoogleMigration });
  if (plan.publicUrl !== new URL(publicUrl).origin ||
      typeof config.settings?.abitdeviceadmissiondatabase !== 'string' || !samePath(config.settings.abitdeviceadmissiondatabase, databasePath) ||
      (ad !== undefined && (typeof plan.adLoginAttemptDatabase !== 'string' || !samePath(plan.adLoginAttemptDatabase, databasePath)))) fail();
  const web = new URL(meshBaseUrl), agent = new URL(meshAgentBaseUrl);
  if (![web, agent].every(url => url.protocol === 'http:' && ['127.0.0.1','localhost','[::1]'].includes(url.hostname) && url.pathname === '/console/' && !url.username && !url.password && !url.search && !url.hash) ||
      Number(web.port) !== plan.meshPort || Number(agent.port) !== plan.agentPort) fail();
  const nativePath = path.join(plan.dataPath, 'agentbuilds', WINDOWS_AGENT_PIN.tag, WINDOWS_AGENT_PIN.filename);
  const nativeBytes = regular(nativePath, WINDOWS_AGENT_PIN.size);
  if (nativeBytes.length !== WINDOWS_AGENT_PIN.size || hash('sha384', nativeBytes) !== WINDOWS_AGENT_PIN.sha384) fail();
  // This is an optional, fixed public artifact, never a request-selected file or proxy.
  // Keep verified bytes in memory so later disk replacement cannot change a response.
  const nodeArchivePath = path.join(plan.dataPath, WINDOWS_NODE_ARCHIVE.filename);
  const nodeArchiveBytes = lstatSync(nodeArchivePath, {throwIfNoEntry: false}) ? readWindowsNodeArchive(nodeArchivePath) : undefined;
  const bootstrapBytes = regular(path.join(root, 'scripts', 'abit-device-bootstrap.ps1'), 256 * 1024);
  const installer = renderWindowsInstaller(regular(path.join(root, 'scripts', 'abit-connect-windows.ps1'), 256 * 1024).toString('utf8'), publicUrl);
  const linuxPath = path.join(plan.dataPath, 'agentbuilds', LINUX_AGENT_PIN.tag, LINUX_AGENT_PIN.filename);
  let linuxAgent, linuxInstaller;
  // Linux remains unavailable rather than weakening the artifact gate; Windows is independent.
  if (existsSync(linuxPath)) {
    try {
      const bytes = regular(linuxPath, LINUX_AGENT_PIN.size);
      if (bytes.length !== LINUX_AGENT_PIN.size || hash('sha384', bytes) !== LINUX_AGENT_PIN.sha384 ||
          bytes.subarray(0, 4).toString('hex') !== '7f454c46' || bytes[4] !== 2 || bytes[5] !== 1 || bytes.readUInt16LE(18) !== 62) fail();
      linuxInstaller = renderLinuxInstaller(regular(path.join(root, 'scripts', 'abit-connect-linux.sh'), 256 * 1024).toString('utf8'), publicUrl);
      linuxAgent = Object.freeze({path: linuxPath, sha384: LINUX_AGENT_PIN.sha384, size: LINUX_AGENT_PIN.size});
    } catch { linuxAgent = undefined; linuxInstaller = undefined; }
  }
  return Object.freeze({
    verified: true, publicUrl: plan.publicUrl, databasePath,
    artifacts: Object.freeze({
      nativeAgent: Object.freeze({path: nativePath, sha384: WINDOWS_AGENT_PIN.sha384, size: WINDOWS_AGENT_PIN.size}),
      bootstrap: Object.freeze({url: plan.publicUrl + '/install/windows-bootstrap.ps1', sha256: hash('sha256', bootstrapBytes)}),
      nodeRuntime: WINDOWS_NODE_PIN, ...(linuxAgent ? {linuxAgent} : {})
    }),
    installer, bootstrapBytes, nodeArchiveBytes, linuxInstaller
  });
}
