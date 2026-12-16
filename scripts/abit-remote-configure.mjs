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
import { validateEntraConfiguration, entraIssuer } from '../src/abit-entra-profile.mjs';
import { validateAdConfiguration, adNativeConfiguration } from '../src/abit-ad-profile.mjs';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pinnedMeshVersion = '1.3.2';
const googleIssuer = 'https://accounts.google.com';
const googleCallbackPath = '/console/auth-oidc-callback';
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
function googleStrategy(publicUrl, environment) {
  const clientId = environment?.ABIT_GOOGLE_CLIENT_ID;
  const clientSecret = environment?.ABIT_GOOGLE_CLIENT_SECRET;
  if (typeof clientId !== 'string' || clientId.length > 256 || !/^[0-9]+(?:-[A-Za-z0-9_-]+)?\.apps\.googleusercontent\.com$/.test(clientId) ||
      typeof clientSecret !== 'string' || !/^[\x21-\x7e]{1,4096}$/.test(clientSecret)) {
    fail('Google OIDC requires valid ABIT_GOOGLE_CLIENT_ID and ABIT_GOOGLE_CLIENT_SECRET environment values; use a private Node --env-file. Credential values are not printed.');
  }
  return {
    client: { client_id: clientId, client_secret: clientSecret, redirect_uri: publicUrl.origin + googleCallbackPath },
    custom: { preset: 'google' },
    newAccounts: true,
    newAccountsRights: []
  };
}
function entraStrategy(publicUrl, environment) {
  const split = value => value ? String(value).split(',').map(item => item.trim()).filter(Boolean) : undefined;
  let config;
  try { config = validateEntraConfiguration({
    tenantId: environment?.ABIT_ENTRA_TENANT_ID, clientId: environment?.ABIT_ENTRA_CLIENT_ID,
    requiredGroupIds: split(environment?.ABIT_ENTRA_REQUIRED_GROUP_IDS), upnDomains: split(environment?.ABIT_ENTRA_UPN_DOMAINS)
  }); } catch { fail('Entra requires an exact organizational tenant, application client ID and valid work-account policy in the protected environment.'); }
  const clientSecret = environment?.ABIT_ENTRA_CLIENT_SECRET;
  if (typeof clientSecret !== 'string' || !/^[\x21-\x7e]{1,4096}$/.test(clientSecret)) fail('Entra requires its private client credential through a protected environment file, never a command-line value.');
  return {
    config,
    strategy: {
      client: { client_id: config.clientId, client_secret: clientSecret, redirect_uri: publicUrl.origin + googleCallbackPath },
      custom: { preset: 'azure', tenant_id: config.tenantId, abit_required_groups: [...config.requiredGroupIds], abit_upn_domains: [...config.upnDomains] },
      newAccounts: true, newAccountsRights: []
    }
  };
}
function adPolicy(environment) {
  try { return validateAdConfiguration({
    realm:environment?.ABIT_AD_REALM, upnSuffix:environment?.ABIT_AD_UPN_SUFFIX,
    dcHostname:environment?.ABIT_AD_DC_HOSTNAME, searchBase:environment?.ABIT_AD_SEARCH_BASE,
    domainSid:environment?.ABIT_AD_DOMAIN_SID, netbiosDomain:environment?.ABIT_AD_NETBIOS_DOMAIN,
    requiredGroupSids:typeof environment?.ABIT_AD_REQUIRED_GROUP_SIDS === 'string' ? environment.ABIT_AD_REQUIRED_GROUP_SIDS.split(',').map(value=>value.trim()).filter(Boolean) : undefined
  }); } catch { fail('Direct AD requires the pinned realm, company UPN suffix, private DC, search base, domain SID, NetBIOS domain and allowed group SIDs in the protected environment.'); }
}
export function buildReleasePlan(options = {}, environment = process.env) {
  const publicUrl = httpsOrigin(options.publicUrl || 'https://mcp.abit.ai');
  if (options.googleOidc !== undefined && typeof options.googleOidc !== 'boolean') fail('Google OIDC requires an explicit boolean opt-in.');
  if (options.entraOidc !== undefined && typeof options.entraOidc !== 'boolean') fail('Entra OIDC requires an explicit boolean opt-in.');
  if (options.googleOidc === true && options.entraOidc === true) fail('Select either Google or Entra OIDC for the native console callback.');
  if (options.adAuth !== undefined && typeof options.adAuth !== 'boolean') fail('Direct AD requires an explicit boolean opt-in.');
  if (options.adGoogleMigration !== undefined && typeof options.adGoogleMigration !== 'boolean') fail('AD Google migration requires an explicit boolean opt-in.');
  if ((options.adAuth && options.entraOidc) || (options.adGoogleMigration && (!options.adAuth || !options.googleOidc)) ||
      (options.adAuth && !!options.googleOidc !== !!options.adGoogleMigration)) fail('Direct AD permits only its explicit existing-Google-only migration profile alongside Google.');
  const ad = options.adAuth === true ? adPolicy(environment) : null;
  const google = options.googleOidc === true ? googleStrategy(publicUrl, environment) : null;
  const entra = options.entraOidc === true ? entraStrategy(publicUrl, environment) : null;
  if (options.devicePairing !== undefined && typeof options.devicePairing !== 'boolean') fail('Device pairing requires an explicit boolean opt-in.');
  if (options.devicePairing === true && !google && !entra && !ad) fail('Self-service device pairing requires the reviewed Google, Entra or direct AD sign-in configuration.');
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
        passwordRequirements: { min: 12, max: 128, upper: 1, lower: 1, numeric: 1, nonalpha: 1, force2factor: true },
        twoFactorCookieDurationDays: 0
      }
    }
  };
  if (google) {
    meshConfig.domains.console.authStrategies = { oidc: google };
    gatewayEnv.ABIT_GOOGLE_CLIENT_ID = google.client.client_id;
  }
  if (entra) {
    meshConfig.domains.console.authStrategies = { oidc: entra.strategy };
    gatewayEnv.ABIT_ENTRA_TENANT_ID = entra.config.tenantId;
    gatewayEnv.ABIT_ENTRA_CLIENT_ID = entra.config.clientId;
    gatewayEnv.ABIT_ENTRA_REQUIRED_GROUP_IDS = entra.config.requiredGroupIds.join(',');
    gatewayEnv.ABIT_ENTRA_UPN_DOMAINS = entra.config.upnDomains.join(',');
  }
  if (ad) {
    meshConfig.settings.abitAdLoginAttemptDatabase = path.join(output, 'gateway', 'auth.sqlite');
    Object.assign(meshConfig.domains.console, {
      auth:'abit-ad', abitad:adNativeConfiguration(ad),
      ldapUserKey:'abitImmutableId', ldapUserName:'samAccountName',
      ldapUserEmail:'userPrincipalName', ldapUserRealName:'displayName',
      ...(options.adGoogleMigration ? {abitad_google_migration:true} : {})
    });
    Object.assign(gatewayEnv, {
      ABIT_AD_ENABLED:'1', ABIT_AD_REALM:ad.realm, ABIT_AD_UPN_SUFFIX:ad.upnSuffix,
      ABIT_AD_DC_HOSTNAME:ad.dcHostname, ABIT_AD_SEARCH_BASE:ad.searchBase,
      ABIT_AD_DOMAIN_SID:ad.domainSid, ABIT_AD_NETBIOS_DOMAIN:ad.netbiosDomain,
      ABIT_AD_REQUIRED_GROUP_SIDS:ad.requiredGroupSids.join(','),
      ...(options.adGoogleMigration ? {ABIT_AD_GOOGLE_MIGRATION:'1'} : {})
    });
  }
  if (options.devicePairing === true) {
    meshConfig.settings.abitDeviceAdmissionDatabase = path.join(output, 'gateway', 'auth.sqlite');
    gatewayEnv.ABIT_DEVICE_PAIRING_ENABLED = '1';
    gatewayEnv.ABIT_MESH_CONFIG = path.join(output, 'config.json');
  }
  return {
    schema: 'abit-remote-release-plan/v1', output, repository, publicUrl: publicUrl.origin,
    gatewayPort, meshPort, agentPort, gatewayEnv, meshConfig,
    callbacksConfigured: redirects.length, requiresObservedCallback: redirects.length === 0,
    meshVersion: pinnedMeshVersion,
    googleOidcConfigured: google !== null,
    ...(ad ? {adAuthConfigured:true, ad, adGoogleMigration:options.adGoogleMigration === true} : {}),
    ...(entra ? { entraOidcConfigured: true, entraOidc: { tenantId: entra.config.tenantId, issuer: entraIssuer(entra.config), redirectUri: entra.strategy.client.redirect_uri, scopes: ['openid', 'profile', 'email'], requiredGroupIds: [...entra.config.requiredGroupIds], upnDomains: [...entra.config.upnDomains], memberClaimRequired: true } } : {}),
    devicePairingConfigured: options.devicePairing === true,
    googleOidc: google ? { issuer: googleIssuer, redirectUri: google.client.redirect_uri, scopes: ['openid', 'profile', 'email'] } : null,
    publicNativeRoutes: { websocket: nativeWebSockets.map(p => '/console/' + p), get: nativeHttp.map(p => '/console/' + p) },
    activation: 'not-performed'
  };
}
function operatorNotes(plan) {
  return [
    '# ABiT Remote - inactive release candidate',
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
    'The same browser privately chooses a 12..128-character password with uppercase, lowercase, digit and symbol. Approval is expiring and single-use; existing accounts are not reset.',
    'Owner provisioning grants only its approved group profile (pilot rights131087), with siteadmin0 and no automatic dashboard/OAuth login. Complete password login, /mfa/setup and a fresh password+TOTP login before normal access.',
    'Create other named operator accounts and device-group permissions deliberately; do not share the administrator account.',
    'Grant command/file/desktop rights deliberately. Installer possession is enrollment authority, not an expiring pairing code.',
    'Expiring device-enrollment pairing remains separate from the approved browser-bound owner-account flow.',
    '',
    '## Google sign-in (explicit opt-in)',
    plan.googleOidcConfigured ? 'This inactive candidate contains the approved Google OIDC configuration. It does not register a Google client or verify a real Google login.' : 'Google OIDC is not configured. Supplying credentials without --google-oidc never enables it.',
    'To opt in, provide ABIT_GOOGLE_CLIENT_ID and ABIT_GOOGLE_CLIENT_SECRET through the environment or a protected Node --env-file, then pass --google-oidc. Never put credential values in command-line arguments.',
    'The Google client must be a Web application in an authorized ABiT Cloud project. Use External audience for consumer Gmail and Workspace users, with only openid profile email scopes.',
    'Register this exact Google redirect URI: ' + plan.publicUrl + googleCallbackPath + '. This is separate from the ChatGPT redirect allowlist.',
    'Of generated files, only private Mesh config.json contains the Google client secret. gateway.env receives the non-secret client ID for conditional login UI; previews, manifests and these notes contain no Google credential values.',
    'The reviewed Mesh Google preset patch enforces issuer ' + googleIssuer + ', authorization code flow, PKCE S256, per-request nonce and prompt=select_account. Do not add unreviewed issuer/options/claims overrides.',
    'Only the Google strategy may create federated accounts; public password signup stays disabled. No automatic device-group grants are configured. Complete the private administrator bootstrap before exposing a new hub.',
    'Do not automatically link an existing password account or grant server access from a matching email address. Account linking and device rights require explicit verified authorization.',
    'Production Google branding requires accurate support/ownership details, a verified domain, a public app homepage and applicable privacy/terms URLs. Supply real information; this generator creates no legal policy or provider registration.',
    'Google may apply its own account-security challenge. Federated login does not turn off MFA for local administrative accounts.',
    '',
    '## Microsoft Entra work-account sign-in (explicit opt-in)',
    plan.entraOidcConfigured ? 'This inactive candidate contains the reviewed tenant-specific Entra OIDC profile. It does not register an application, synchronize AD users, grant access or verify a real company login.' : 'Entra is not configured. Supplying Entra environment values without --entra-oidc does not enable it.',
    'Supply ABIT_ENTRA_TENANT_ID, ABIT_ENTRA_CLIENT_ID and ABIT_ENTRA_CLIENT_SECRET through a protected Node environment file. ABIT_ENTRA_REQUIRED_GROUP_IDS and ABIT_ENTRA_UPN_DOMAINS are optional comma-separated policy values; company domains default to abitcons.com.',
    'Register a single-tenant Web application with this exact redirect URI: ' + plan.publicUrl + googleCallbackPath + '. Keep the separately observed ChatGPT callback unchanged.',
    'The tenant must contain the actual intended AD users with a working approved authentication/synchronization arrangement. A tenant discovery response alone does not prove this.',
    'Require user assignment in the enterprise application. Configure the optional acct ID-token claim: only explicit member value0 is accepted; guests and missing membership claims are rejected.',
    'Identity and ownership use tenantID plus immutable objectID. UPN/mail are display and company-domain filter values, never linking keys or automatic device grants.',
    'When required group IDs are configured, every listed group must be in the signed ID token. Missing, malformed, partial or overage group claims fail closed. No Microsoft Graph directory permissions or automatic group-grant calls are used.',
    'Group membership in an ID token describes sign-in time. Trusted directory/admin revocation can call revokeWorkIdentity to end that work user sessions and revoke connector grants; automatic directory synchronization is not provided by this release.',
    'Plan and verify the explicit existing Google-to-work-account device/group migration before disabling the old sign-in. Preserve agent/node certificates and encrypted job history; do not link by matching email or reinstall existing agents.',
    'Client secrets remain only in private Mesh config.json. Gateway settings contain tenant/client/policy metadata; previews and operator notes never print credentials.',
    '',
    '## Dependency preparation (after review, no activation)',
    'The hub requires Node22.21.1 or newer; Node24 is the tested family. The separate device worker requires Node22.13+.',
    plan.entraOidcConfigured ? 'For an Entra-enabled candidate, include the pinned openid-client5.7.1, passport0.7.0 and connect-flash0.1.1 optional dependencies with npm ci --ignore-scripts.' : plan.googleOidcConfigured ? 'For this Google-enabled candidate, run npm ci --ignore-scripts with optional dependencies included on Windows and Linux. Do not use --omit=optional: Google requires the reviewed openid-client5.7.1, passport0.7.0 and connect-flash0.1.1.' : 'Run from the reviewed repository: npm ci --ignore-scripts. A Linux hub without Google OIDC may use npm ci --omit=optional --ignore-scripts.',
    'After every npm ci, apply the exact reviewed patch: node scripts/abit-mesh-security-patch.mjs --apply',
    'Verify it without changes: node scripts/abit-mesh-security-patch.mjs --check',
    ...(plan.entraOidcConfigured ? ['Apply the reviewed Entra extension: node scripts/abit-mesh-entra-patch.mjs --apply', 'Verify without changes: node scripts/abit-mesh-entra-patch.mjs --check', 'A reviewed rollback can restore the exact Google native bytes with --restore-google; restore matching provider configuration before restarting.'] : []),
    ...(plan.googleOidcConfigured ? ['Apply the additional reviewed Google OIDC patch: node scripts/abit-mesh-oidc-patch.mjs --apply', 'Verify it without changes: node scripts/abit-mesh-oidc-patch.mjs --check'] : []),
    'The patch accepts only the approved Mesh1.3.2 source hash, updates the Windows helper pin and disables runtime npm installation.',
    'Windows hubs require node-windows1.0.0-beta.8 and loadavg-windows1.1.1; Linux hubs do not use those Windows-specific helpers.',
    'The lockfile pins reviewed ws8.23.2/forge1.4.5 overrides and the patched transitive dependencies. Never use npm audit fix --force.',
    (plan.googleOidcConfigured || plan.entraOidcConfigured) ? 'Recheck npm audit --omit=dev with optional dependencies included, then run the release test gate.' : 'Recheck npm audit --omit=dev (add --omit=optional only for a Linux installation without Google OIDC), then run the release test gate.',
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
    'The one-command Windows installer supplies a managed private Node runtime. Legacy Windows/Linux devices still require a compatible Node22.13+ executable accessible to the service identity.',
    'Verify hostname, owning account/group, selected runtime and native session after installation. New Windows pairing must confirm its exact certificate identity online.',
    'Do not replace an existing Mesh agent using these helpers; use a separately reviewed migration/upgrade.',
    '',
    '## Direct Windows Active Directory',
    plan.adAuthConfigured ? 'The inactive candidate uses online company AD authentication. It does not enable login, synchronize users, change AD policy or transfer existing device rights.' : 'Direct AD is disabled unless --ad-auth is explicitly supplied.',
    'The reviewed Linux gateway requires fresh private Kerberos credentials, independent KDC verification and LDAP GSSAPI confidentiality to the pinned DC. No simple LDAP bind, cached password or PAM authorization fallback is permitted.',
    'Supply the exact ABIT_AD_REALM, ABIT_AD_UPN_SUFFIX, ABIT_AD_DC_HOSTNAME, ABIT_AD_SEARCH_BASE, ABIT_AD_DOMAIN_SID, ABIT_AD_NETBIOS_DOMAIN and ABIT_AD_REQUIRED_GROUP_SIDS policy. No directory bind password is stored.',
    'Apply scripts/abit-mesh-ad-patch.mjs explicitly after npm ci and verify its exact pin before startup. An unavailable trusted KDC verifier or directory denies sign-in.',
    'The optional --ad-google-migration requires --ad-auth and --google-oidc. Google then accepts only existing immutable identities; new Google accounts are rejected. Retire that temporary option after an actual private AD login and explicit SID-based server access transfer.',
    'Gateway AD authority requires a positive online directory status no older than 300 seconds. Confirmed directory denial revokes that SID\'s grants and dashboard sessions; unavailability denies further use after the existing proof expires without permanently revoking on an outage.',
    'Directory accounts are separate identities keyed by domain SID and object SID. Never infer server access from a shared email address. Account passwords and MFA rules remain controlled by AD; local administrator policy is unchanged.',
    '',
    '## One-command Windows pairing',
    'Pairing opt-in: ' + (plan.devicePairingConfigured ? 'configured; not activated' : 'disabled'),
    'The --device-pairing option requires a reviewed --google-oidc, --entra-oidc or --ad-auth provider and adds the exact same private gateway auth.sqlite admission database to the native service.',
    'Before native startup, use scripts/abit-device-pairing-prepare.mjs --config PATH --write to initialize the auth key/database and durable admission schema without creating any device or group.',
    'Apply the reviewed scripts/abit-mesh-device-admission-patch.mjs explicitly after npm ci. Both native launcher and gateway verify the patch and private registry before enabling pairing.',
    'The verified raw Windows agent must exist at agentbuilds/legacy-1.2.6/MeshService64.exe beneath this Mesh datapath. The pinned release gateway rehashes it before serving installation.',
    'The /connect page serves the one-command Windows installer only after identity-provider configuration, native admission, exact database binding and pinned artifacts pass preflight.',
    'The command installs a private Node runtime and Automatic background service, binds the native certificate identity to the approved account, and reports Connected only after exact account/group/node readback.',
    'Run the actual selected-provider callback and new Windows server pairing acceptance before declaring rollout complete. Existing pilot agent ownership is preserved.',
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
    'release-manifest.json': JSON.stringify({ schema: plan.schema, createdAt: new Date().toISOString(), activation: plan.activation, publicUrl: plan.publicUrl, meshVersion: plan.meshVersion, callbacksConfigured: plan.callbacksConfigured, requiresObservedCallback: plan.requiresObservedCallback, googleOidcConfigured: plan.googleOidcConfigured, googleOidc: plan.googleOidc, ...(plan.entraOidcConfigured ? { entraOidcConfigured: true, entraOidc: plan.entraOidc } : {}), ...(plan.adAuthConfigured ? {adAuthConfigured:true, ad:plan.ad, adGoogleMigration:plan.adGoogleMigration} : {}), devicePairingConfigured: plan.devicePairingConfigured, publicNativeRoutes: plan.publicNativeRoutes }, null, 2) + '\n',
    'OPERATIONS.md': operatorNotes(plan)
  };
  for (const [name, value] of Object.entries(files)) writeFileSync(path.join(privateRoot, name), value, { flag: 'wx', mode: 0o600 });
  ensurePrivateDirectory(privateRoot);
  return { directory: privateRoot, files: Object.keys(files), activation: 'not-performed', callbacksConfigured: plan.callbacksConfigured, requiresObservedCallback: plan.requiresObservedCallback, googleOidcConfigured: plan.googleOidcConfigured, googleOidc: plan.googleOidc, ...(plan.entraOidcConfigured ? { entraOidcConfigured: true, entraOidc: plan.entraOidc } : {}), ...(plan.adAuthConfigured ? {adAuthConfigured:true, ad:plan.ad, adGoogleMigration:plan.adGoogleMigration} : {}) };
}
function parseArgs(args) {
  const options = { oauthRedirects: [] };
  const names = { '--public-url': 'publicUrl', '--output': 'output', '--gateway-port': 'gatewayPort', '--mesh-port': 'meshPort', '--agent-port': 'agentPort' };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--write') options.write = true;
    else if (arg === '--google-oidc') options.googleOidc = true;
    else if (arg === '--entra-oidc') options.entraOidc = true;
    else if (arg === '--ad-auth') options.adAuth = true;
    else if (arg === '--ad-google-migration') options.adGoogleMigration = true;
    else if (arg === '--device-pairing') options.devicePairing = true;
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
      console.log('Usage: node scripts/abit-remote-configure.mjs --public-url https://mcp.abit.ai [--oauth-redirect EXACT_CHATGPT_CALLBACK] [--google-oidc | --entra-oidc | --ad-auth] [--ad-google-migration] [--device-pairing] [--output .runtime/abit-remote-release] [--gateway-port 3895 --mesh-port 3896 --agent-port 3897] [--write]\nWithout --write, validates a plan only. No command activates services, agents, DNS or tunnels. A missing ChatGPT callback remains deny-all. Provider opt-in requires its tenant/client/secret settings through the environment or a private Node --env-file. Entra uses ABIT_ENTRA_TENANT_ID, ABIT_ENTRA_CLIENT_ID and ABIT_ENTRA_CLIENT_SECRET. Never pass credential values as command-line arguments.');
    } else {
      const plan = buildReleasePlan(options);
      console.log(JSON.stringify(options.write ? writeReleasePlan(plan) : { valid: true, writesPerformed: false, activation: plan.activation, directory: plan.output, publicUrl: plan.publicUrl, callbacksConfigured: plan.callbacksConfigured, requiresObservedCallback: plan.requiresObservedCallback, googleOidcConfigured: plan.googleOidcConfigured, googleOidc: plan.googleOidc, ...(plan.entraOidcConfigured ? { entraOidcConfigured: true, entraOidc: plan.entraOidc } : {}), ...(plan.adAuthConfigured ? {adAuthConfigured:true, ad:plan.ad, adGoogleMigration:plan.adGoogleMigration} : {}), ports: { gateway: plan.gatewayPort, meshWeb: plan.meshPort, meshAgent: plan.agentPort } }, null, 2));
    }
  } catch (error) {
    console.error(JSON.stringify({ error: error?.code === 'ENOENT' ? 'Pinned dependencies or required parent directory are unavailable.' : error.message }));
    process.exitCode = 1;
  }
}
