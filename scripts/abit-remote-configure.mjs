/**
 * Produce a private, inactive ABiT Remote release candidate.
 * No services, accounts, sockets, downloads, DNS or tunnel changes are performed.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, writeFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { randomBytes } from 'node:crypto';
import { ensurePrivateDirectory } from '../src/abit-private-runtime.mjs';
import { assertHubNodeVersion } from './abit-mesh-start.mjs';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pinnedMeshVersion = '1.3.2';
const nativeWebSockets = ['agent.ashx', 'meshrelay.ashx', 'devicefile.ashx', 'agenttransfer.ashx'];
const nativeHttp = ['meshagents', 'agentdownload.ashx'];

function fail(message) { throw new Error(message); }
function httpsOrigin(value) {
  let url; try { url = new URL(value); } catch { fail('Public URL must be a valid HTTPS origin.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash) fail('Public URL must be a bare HTTPS origin.');
  if (['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) fail('Use a public staging or production hostname; this configurator does not replace the loopback pilot.');
  return url;
}
function safePath(value) {
  const result = path.resolve(value);
  if (/[\r\n\0']/.test(result)) fail('The runtime path cannot contain control characters or an apostrophe.');
  return result;
}
function checkAncestors(target) {
  let current = target;
  while (current !== path.dirname(current)) {
    if (existsSync(current) && lstatSync(current).isSymbolicLink()) fail('Runtime paths cannot cross a symbolic link or junction.');
    current = path.dirname(current);
  }
}
function callbackUri(value) {
  let url; try { url = new URL(value); } catch { fail('OAuth redirect must be an exact HTTPS URI copied from connector management.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || /[\r\n\0'<>*\\]/.test(value)) fail('OAuth redirect must be exact HTTPS; wildcards and placeholders are forbidden.');
  if (url.hostname !== 'chatgpt.com' || url.port || url.search) fail('This release helper accepts only the exact ChatGPT HTTPS callback, without query parameters.');
  if (url.pathname !== '/connector_platform_oauth_redirect' && !/^\/connector\/oauth\/[A-Za-z0-9_-]+$/.test(url.pathname)) fail('Copy the full callback URI shown by ChatGPT; do not invent a callback ID.');
  if (/callback[_-]?id|replace|example|placeholder/i.test(url.pathname)) fail('A placeholder callback is not a usable allowlist entry.');
  return url.href;
}
function portNumber(value, name) {
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) fail(name + ' must be an unprivileged TCP port from 1024 to 65535.');
  return port;
}
function envValue(value) {
  const s = String(value);
  if (/[\r\n\0']/.test(s)) fail('An environment value contains an unsupported character.');
  return "'" + s + "'";
}
export function buildReleasePlan(options = {}) {
  const publicUrl = httpsOrigin(options.publicUrl || 'https://mcp.abit.ai');
  const runtimeBase = path.join(repository, '.runtime');
  const output = safePath(options.output || path.join(runtimeBase, 'abit-remote-release'));
  const relative = path.relative(runtimeBase, output);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) fail('Output must be an application-owned child of this repository .runtime directory.');
  checkAncestors(output);
  const gatewayPort = portNumber(options.gatewayPort || 3895, 'Gateway port');
  const meshPort = portNumber(options.meshPort || 3896, 'Mesh web port');
  const agentPort = portNumber(options.agentPort || 3897, 'Mesh native agent port');
  if (new Set([gatewayPort, meshPort, agentPort]).size !== 3) fail('Gateway, Mesh web and native agent ports must be distinct.');
  const redirects = [...new Set((options.oauthRedirects || []).map(callbackUri))];
  const meshPackage = JSON.parse(readFileSync(path.join(repository, 'node_modules/meshcentral/package.json'), 'utf8'));
  if (meshPackage.version !== pinnedMeshVersion) fail('Review and test the configurator before using another MeshCentral version.');
  const gatewayEnv = {
    ABIT_PUBLIC_URL: publicUrl.origin,
    ABIT_BIND_HOST: '127.0.0.1',
    ABIT_TRUST_LOOPBACK_PROXY: 'true',
    ABIT_PORT: gatewayPort,
    ABIT_MESH_BASE_URL: 'http://127.0.0.1:' + meshPort + '/console/',
    ABIT_MESH_AGENT_BASE_URL: 'http://127.0.0.1:' + agentPort + '/console/',
    ABIT_RUNTIME_DIR: path.join(output, 'gateway'),
    ABIT_OAUTH_REDIRECT_URIS: JSON.stringify(redirects),
    ABIT_INTERNAL_HOSTS: JSON.stringify(['127.0.0.1:' + gatewayPort])
  };
  const meshConfig = {
    settings: {
      cert: publicUrl.hostname, port: meshPort, portBind: '127.0.0.1', aliasPort: Number(publicUrl.port || 443),
      agentPort, agentPortBind: '127.0.0.1', agentPortTls: false,
      agentAliasDNS: publicUrl.hostname, agentAliasPort: Number(publicUrl.port || 443),
      tlsOffload: '127.0.0.1', exactPorts: true, redirPort: 0, mpsPort: 0, WANonly: true,
      selfUpdate: false, noAgentUpdate: 1, lockAgentDownload: true,
      agentDownloads: { enabled: true, fetchReleases: false, checkIntervalHours: 0 },
      agentPong: 60, amtScanner: false, meshScanner: false, webRTC: false, autoBackup: false,
      filesPath: path.join(output, 'server-files')
    },
    domains: {
      '': { title: 'ABiT Remote', newAccounts: false },
      console: {
        title: 'ABiT Remote Console', newAccounts: false, certUrl: publicUrl.origin + '/',
        allowedOrigin: [publicUrl.hostname, '127.0.0.1'], lockAgentDownload: true,
        agentConfig: ['webSocketMaskOverride=1'],
        passwordRequirements: { min: 16, max: 128, upper: 1, lower: 1, numeric: 1, nonalpha: 1, force2factor: true },
        twoFactorCookieDurationDays: 0
      }
    }
  };
  return {
    schema: 'abit-remote-release-plan/v1', output, repository, publicUrl: publicUrl.origin,
    gatewayPort, meshPort, agentPort, gatewayEnv, meshConfig,
    callbacksConfigured: redirects.length, requiresObservedCallback: redirects.length === 0,
    meshVersion: pinnedMeshVersion,
    publicNativeRoutes: { websocket: nativeWebSockets.map(p => '/console/' + p), get: nativeHttp.map(p => '/console/' + p) },
    activation: 'not-performed'
  };
}
function operatorNotes(plan) {
  return [
    '# ABiT Remote — inactive release candidate',
    '',
    'This directory is private. It contains configuration and will hold credentials after startup.',
    'Generation did not start processes, install services, create accounts, download agents or change DNS/tunnels.',
    'Use the exact reviewed release and complete ABIT_REMOTE_PLATFORM.md acceptance gates before production approval.',
    '',
    '## Identity and private storage',
    'Generate and later run the gateway/Mesh services under the intended dedicated service identity.',
    'The helper grants only that Windows identity, SYSTEM and Administrators, or POSIX owner-only permissions.',
    'A different service identity requires a deliberate ACL/ownership migration. Never grant Everyone or world write.',
    'Both services need their own process supervision; the gateway identity needs no local administrator/root rights.',
    'Keep the Mesh datapath recursively private (POSIX directories0700/files0600). Put gateway Playwright software/browser caches in a separate private runtime such as .runtime/abit-browser-runtime, outside the Mesh datapath.',
    'Mesh device -fullinstall creates a privileged device service; review and authorize that target before installation.',
    '',
    '## Private bootstrap and accounts',
    'Keep all listeners loopback and the public route disabled while creating the initial Mesh administrator.',
    'Temporarily enable newAccounts only in the console domain for that private bootstrap; the first account is administrator.',
    'Restore newAccounts:false immediately after the private first-administrator bootstrap; public self-registration stays disabled.',
    'For an existing account without MFA, a password-verified ABiT login redirects to /mfa/setup with a separate restricted enrollment session.',
    'Add its private setup key to the account owner authenticator and verify a current six-digit TOTP code. This session grants no dashboard/API, console/device or OAuth-consent access.',
    'After setup, sign in again with password plus TOTP before dashboard access or explicit AI-client consent. Ordinary MFA enrollment does not require a private Mesh-console tunnel.',
    'Never enable skip2factor for the private proxy address or publish authenticator setup material in logs/source.',
    'For a new named owner, use /setup to create a browser-bound request. A fresh MFA-authenticated full administrator approves that exact non-secret request ID, account and group through /api/setup/approve.',
    'The same browser privately chooses a 16..128-character password with uppercase, lowercase, digit and symbol. Approval is expiring and single-use; existing accounts are not reset.',
    'Owner provisioning grants only its approved group profile (pilot rights131087), with siteadmin0 and no automatic dashboard/OAuth login. Complete password login, /mfa/setup and a fresh password+TOTP login before normal access.',
    'Create other named operator accounts and device-group permissions deliberately; do not share the administrator account.',
    'Grant command/file/desktop rights deliberately. Installer possession is enrollment authority, not an expiring pairing code.',
    'Expiring device-enrollment pairing remains separate from the approved browser-bound owner-account flow.',
    '',
    '## Dependency preparation (after review, no activation)',
    'The hub requires Node22.21.1 or newer; Node24 is the tested family. The separate device worker requires Node22.13+.',
    'Run from the reviewed repository: npm ci --ignore-scripts. On the production Linux hub use npm ci --omit=optional --ignore-scripts.',
    'After every npm ci, apply the exact reviewed patch: node scripts/abit-mesh-security-patch.mjs --apply',
    'Verify it without changes: node scripts/abit-mesh-security-patch.mjs --check',
    'The patch accepts only the approved Mesh1.3.2 source hash, updates the Windows helper pin and disables runtime npm installation.',
    'Windows hubs require node-windows1.0.0-beta.8 and loadavg-windows1.1.1; Linux hubs omit those optional helpers.',
    'The lockfile pins reviewed ws8.23.2/forge1.4.5 overrides and the patched transitive dependencies. Never use npm audit fix --force.',
    'Recheck the resolved tree with npm audit --omit=dev (add --omit=optional for the Linux installation), then run the release test gate.',
    '',
    '## Manual candidate start (after review, not performed by this script)',
    'Mesh preflight: npm run start:mesh -- --config "' + path.join(plan.output, 'config.json') + '" --check',
    'Mesh start: npm run start:mesh -- --config "' + path.join(plan.output, 'config.json') + '"',
    'ABIT_MESH_CONFIG may supply that same explicit path. The launcher checks private ACLs, loopback configuration, reviewed dependency overrides and the security-patch hash before startup.',
    'Missing/mismatched packages, an unpatched or changed Mesh entry, and unreviewed integrations fail closed. The launcher does not install packages or apply patches.',
    'Gateway: node --env-file="' + path.join(plan.output, 'gateway.env') + '" src/abit-remote-platform.mjs',
    'Run from: ' + plan.repository,
    'Mesh may fetch its manifest-pinned native agent artifacts when explicitly started; record verified release hashes.',
    'Do not point either process at the existing Dev-02 or Linux live runtime.',
    '',
    '## Public proxy/TLS contract',
    'Forward ' + plan.publicUrl + ' to http://127.0.0.1:' + plan.gatewayPort + ' with the public Host header unchanged.',
    'ABIT_TRUST_LOOPBACK_PROXY=true trusts client-IP forwarding only from loopback; keep ABIT_BIND_HOST=127.0.0.1.',
    'The local edge proxy/tunnel must overwrite X-Forwarded-For with the verified client IP, never preserve a caller-supplied value. This keeps per-client rate limits separate.',
    'Support HTTP/1.1 WebSocket Upgrade end-to-end. Disable caching of OAuth, MCP, console and native responses.',
    'Use a verified public HTTPS certificate and exact hostname. The Mesh certUrl must see the certificate native agents see.',
    'Mesh web/native HTTP listeners are loopback behind TLS offload; remote upstreams require separately verified TLS.',
    'Do not enable ignoreAgentHashCheck or TLS verification bypasses. Test edge certificate renewal and agent reconnect.',
    'Idle proxy timeouts must exceed agent keepalive; use at least 600 seconds and verify actual tunnel behavior.',
    'Do not put browser-only Access/login challenges in front of native agent paths or OAuth/MCP client endpoints.',
    'The gateway must support ABIT_MESH_AGENT_BASE_URL and the following exact native endpoint allowlist:',
    'WebSocket: ' + plan.publicNativeRoutes.websocket.join(', '),
    'GET: ' + plan.publicNativeRoutes.get.join(', '),
    'Native forwarding carries no ABiT dashboard cookie, Mesh user cookie or user Authorization header.',
    'Mesh independently authenticates agents, signed relay/download cookies and update tokens; untrusted query strings are not logs.',
    'Keep control.ashx, meshsettings, account pages and other /console paths behind dashboard authentication.',
    'Signed-in browser console traffic uses the Mesh web listener; native traffic uses the dedicated agent listener.',
    'Keep AMT/MQTT/APF disabled. Do not publish a blanket unauthenticated /console proxy.',
    'Mesh console allowedOrigin is an explicit hostname list: public host plus 127.0.0.1 for private adapter/proxy calls.',
    'The ABiT gateway separately requires the canonical Host and validates any supplied Origin; preserve these at the edge.',
    'A tunnel configuration is a reviewed new route, never an automatic edit to an existing connector.',
    '',
    '## OAuth and CSP',
    'MCP URL: ' + plan.publicUrl + '/mcp',
    'Resource metadata: ' + plan.publicUrl + '/.well-known/oauth-protected-resource/mcp',
    'Copy the exact ChatGPT management callback into ABIT_OAUTH_REDIRECT_URIS, encoded as a JSON array.',
    'This candidate uses DCR and PKCE S256, not CIMD/private_key_jwt. Keep registered client credentials durable.',
    'A callback-ID-specific HTTPS URI is normally required for a new connection; no wildcard is permitted.',
    'The stable connector_platform_oauth_redirect URI is allowed only when ChatGPT actually displays it for that connection.',
    'The reviewed OAuth integration does not advertise RFC9207 issuer-response support; use the exact callback displayed for the connection.',
    'Do not set authorization_response_iss_parameter_supported without exact iss on every success/error OAuth redirect.',
    'ABiT dashboard CSP allows its inline CSS and self-hosted script. Do not apply that CSP to all Mesh pages.',
    'Mesh console has its own script/worker/CSP requirements. Test native/file dialogs through the final proxy.',
    '',
    '## Device package workflow',
    'In the signed-in remote console choose the authorized device group and correct OS/architecture.',
    'Export raw agent binary from /console/meshagents?id=<architecture-id> and settings from /console/meshsettings?id=<group-id>.',
    'These downloads require the operator session. Transfer files and independent SHA-384 records through an approved channel.',
    'Run the matching scripts/abit-device-bootstrap helper without Install first; inspect its validation result.',
    'Only the explicit Install switch invokes the upstream -fullinstall --copy-msh=1 command.',
    'Node22.13+ (Node24 is the tested family) must be available to the eventual device service identity for ABiT tools.',
    'Verify hostname, group/account, Node service PATH and selected native session in the dashboard after installation.',
    'Do not replace an existing Mesh agent using these helpers; use a separately reviewed migration/upgrade.',
    '',
    '## Release/rollback',
    'No public release is approved by this generated file. Confirm hostname ownership, exact proxy routing and all pending gates.',
    'Before changing a route, record the release revision, dependency lock, protected configuration, Mesh certificates and job databases.',
    'Stop candidate processes gracefully before a consistent backup; preserve encryption keys and Mesh agent-server identity certificates.',
    'An approved rollback restores matching code/data/configuration and prior routing; never regenerate keys for an existing database.',
    'Keep existing connectors until external ChatGPT and Windows/Linux device verification passes.',
    'Reconcile uncertain jobs from durable receipts before retrying operations.',
    ''
  ].join('\n');
}
export function writeReleasePlan(plan) {
  checkAncestors(plan.output);
  if (existsSync(plan.output) && readdirSync(plan.output).length) fail('Refusing to overwrite a nonempty candidate directory.');
  const privateRoot = ensurePrivateDirectory(plan.output);
  if (realpathSync(privateRoot) !== realpathSync(plan.output)) fail('Unexpected private runtime location.');
  const meshConfig = structuredClone(plan.meshConfig);
  meshConfig.settings.sessionKey = randomBytes(48).toString('hex');
  const files = {
    'config.json': JSON.stringify(meshConfig, null, 2) + '\n',
    'gateway.env': '# Inactive ABiT release candidate. Load with node --env-file; do not source as shell code.\n' + Object.entries(plan.gatewayEnv).map(([key, value]) => key + '=' + envValue(value)).join('\n') + '\n',
    'release-manifest.json': JSON.stringify({ schema: plan.schema, createdAt: new Date().toISOString(), activation: plan.activation, publicUrl: plan.publicUrl, meshVersion: plan.meshVersion, callbacksConfigured: plan.callbacksConfigured, requiresObservedCallback: plan.requiresObservedCallback, publicNativeRoutes: plan.publicNativeRoutes }, null, 2) + '\n',
    'OPERATIONS.md': operatorNotes(plan)
  };
  for (const [name, value] of Object.entries(files)) writeFileSync(path.join(privateRoot, name), value, { flag: 'wx', mode: 0o600 });
  ensurePrivateDirectory(privateRoot);
  return { directory: privateRoot, files: Object.keys(files), activation: 'not-performed', callbacksConfigured: plan.callbacksConfigured, requiresObservedCallback: plan.requiresObservedCallback };
}
function parseArgs(args) {
  const options = { oauthRedirects: [] };
  const names = { '--public-url': 'publicUrl', '--output': 'output', '--gateway-port': 'gatewayPort', '--mesh-port': 'meshPort', '--agent-port': 'agentPort' };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--write') options.write = true;
    else if (arg === '--help' || arg === '-h') options.help = true;
    else if (arg === '--oauth-redirect') { if (!args[i + 1] || args[i + 1].startsWith('--')) fail('Missing --oauth-redirect value.'); options.oauthRedirects.push(args[++i]); }
    else if (names[arg]) { if (!args[i + 1] || args[i + 1].startsWith('--')) fail('Missing ' + arg + ' value.'); options[names[arg]] = args[++i]; }
    else fail('Unknown configurator option.');
  }
  return options;
}
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    assertHubNodeVersion();
    const options = parseArgs(process.argv.slice(2));
    if (options.help) {
      console.log('Usage: node scripts/abit-remote-configure.mjs --public-url https://mcp.abit.ai [--oauth-redirect EXACT_CHATGPT_CALLBACK] [--output .runtime/abit-remote-release] [--gateway-port 3895 --mesh-port 3896 --agent-port 3897] [--write]\nWithout --write, validates a plan only. No command activates services, agents, DNS or tunnels. A missing callback remains deny-all.');
    } else {
      const plan = buildReleasePlan(options);
      console.log(JSON.stringify(options.write ? writeReleasePlan(plan) : { valid: true, writesPerformed: false, activation: plan.activation, directory: plan.output, publicUrl: plan.publicUrl, callbacksConfigured: plan.callbacksConfigured, requiresObservedCallback: plan.requiresObservedCallback, ports: { gateway: plan.gatewayPort, meshWeb: plan.meshPort, meshAgent: plan.agentPort } }, null, 2));
    }
  } catch (error) {
    console.error(JSON.stringify({ error: error?.code === 'ENOENT' ? 'Pinned dependencies or required parent directory are unavailable.' : error.message }));
    process.exitCode = 1;
  }
}
