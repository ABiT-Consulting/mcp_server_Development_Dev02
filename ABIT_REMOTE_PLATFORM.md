# ABiT Remote Platform - Product, Release and Acceptance Specification

Status: approved live pilot updated and verified on 2026-12-16. Real Google sign-in and an actual ChatGPT connection completed a read-only DEV-02 command. The existing DEV-02 agent was adopted; JAM completed a fresh native installation through a reviewed post-install continuation. Both devices are online for jmkamran3@gmail.com. A repeat invocation of the published installer returned already-installed without changing the native identity or ownership receipt. An uninterrupted clean run of the final one-command installer, host reboot and upgrade/rollback remain separate gates. Persistent connector authorization is active at code 4de62a7; the existing ChatGPT connection automatically refreshed and executed a DEV-02 command without a new login.
Target: ABiT-owned https://mcp.abit.ai; dashboard /, remote MCP /mcp, Mesh console /console/.
Branch: feature/abit-remote-platform in the existing canonical checkout.
This document records implementation and release gates; it does not authorize production release or SAP posting.

## 1. Product outcome

One ChatGPT connection selects an explicitly authorized Windows or Linux device for files, code, commands, services, browser and native desktop work.
Accounts, grants, revocation, durable jobs and clear session identity belong to ABiT's hosted platform.
No Remote Desktop Commander subscription or vendor monthly tool-call quota is required.
CPU, memory, storage, bandwidth, operating-system permissions and ChatGPT limits still apply.
Supported devices and capabilities must be identified by tested OS/version and observed availability.

## 2. Source scope and migration

The approved pilot extends the existing repository on feature/abit-remote-platform.
The new gateway entry is src/abit-remote-platform.mjs; the existing src/server.js is not replaced.
Existing deployed connectors and unrelated working-tree changes remain outside the candidate.
The live pilot uses loopback ports 3895 for the gateway, 3896 for the Mesh browser listener and 3897 for native agents.
Verify that these ports and the target hostname are available on the chosen release host.
Keep the existing connector available during an approved pilot and retain a documented rollback.
Private runtime state, enrollment settings, auth keys, test credentials and deployment environment files are not source artifacts.
The Mesh datapath is recursively private: POSIX directories0700/files0600. Keep the gateway Playwright installation/cache outside it, under .runtime/abit-browser-runtime. Browser software executables and caches have different permission requirements and must not be placed inside .runtime/abit-remote-release.
A DNS record or an HTTP response alone does not prove that this candidate has been published.

## 3. Built versus verified

Current checkpoint: approved live pilot on 2026-12-16. The actual owner ChatGPT connection is now verified separately from the earlier public SDK acceptance. Section 16 preserves the historical 2026-12-15 evidence; sections 9 and 17 record the later connection and pairing status.

| Capability | Recorded evidence | Still required |
| --- | --- | --- |
| Gateway/public route | ABIT-DEV-LINUX deployment; exact public /health returned service abit-remote/version0.1.0-preview; public authenticated console HTTP and WebSocket control passed | Longer-running edge/TLS renewal and general production recovery coverage. |
| Account/OAuth/MFA | Earlier local password/TOTP and SDK acceptance passed; real Google sign-in as jmkamran3@gmail.com, without separate ABiT TOTP, then actual ChatGPT consent/code exchange passed on 2026-12-16 | Additional real-account switching/revocation coverage; local password-owner handover is separate from the verified Google journey. |
| Dashboard | Devices/Jobs/Audit component tests; real delegated-account dashboard/console; public login page visually checked; Devices page showed DEV-02 and jam online under jmkamran3@gmail.com | Remaining owner browser journeys and client application UAT. |
| Persistent device agents | DEV-02 Windows x64 LocalSystem service and Linux x64 jimran user service installed, online and reconnected with the same identities after individual idle service restarts; JAM fresh native service observed Running/Automatic/LocalSystem, with reviewed continuation and repeat-installer identity preservation | Host reboot, exercised JAM recovery, controlled upgrade and full rollback tests. |
| Device rights/commands/files | Real public MCP identity, permitted DEV-02 shell, wrong-device denial, file create/read/edit, original backup, metadata preservation and stale-hash rejection passed; public MCP selection/identity verified on Linux as well; actual JAM CMD and PowerShell hostname jobs completed with exitCode 0 and output jam | Full OS/version and client workload coverage, including JAM browser/native-session QA. |
| Jobs | Public cancellation reached cancelled/CANCELLED; earlier real pilot covered duplicate receipts and cross-user denial | Broader network-loss and durable recovery cases on the public deployment. |
| Managed browser | Public MCP prepared pinned Chromium on DEV-02; observed-reference fill/click/wait/snapshot verified fixture text and returned a valid JPEG; browser session closed | Application-specific QA login and client regression/UAT suites. |
| Native desktop prototype | Linux production driver verified exact session 1 capture, typing/save with independent 63-byte file proof, and one mouse click with independent caret response. Public MCP view-only open/snapshot/close returned 1920 x 1080; feature enabled | Locked/UAC/multiuser edge cases, Linux desktop support and application UAT. |
| Windows bootstrap privacy | Official package and settings hashes checked; real installation and post-install ACL hardening passed; executable access preserved; future private child inheritance verified | Upgrade/rollback and reboot verification. |
| ChatGPT connection | The existing jmkamran3@gmail.com connection automatically refreshed and ran DEV-02 PowerShell hostname without a new login (job 1f42387c-205d-4bcc-9212-4e90cde49d50, exitCode 0, output DEV-02); the same connection selected JAM and ran PowerShell hostname (job 37207469-c0b1-4fd5-910f-348764cf3b1a, exitCode 0, output jam) | Additional connected-account journeys; remaining operational gates in section 11. |

Historical foreground-agent pilots in section 15 installed no persistent service and are not the current deployment.
The approved live pilot, its permanent agents and remaining gates are recorded in section 16.
Implementation, component tests, private integration and public verification remain distinct statuses.

## 4. Architecture and boundaries

Selected pilot foundation: Apache-2.0 MeshCentral plus ABiT MCP gateway, durable job store and Playwright/native adapters.
Retain upstream notices and review component licenses; adoption remains contingent on production acceptance.
Gateway owns dashboard sessions/OAuth and routes only devices authorized by Mesh for that authenticated account.
Mesh owns device transport, native agent identity, console sessions, group grants and native relay authentication.
A dedicated native listener separates agent traffic from signed-in browser console traffic.
Device requests carry explicit device IDs; no global last-selected device may redirect concurrent chats.
Full shell rights expose everything the selected OS identity can access; labels and path hints are not a sandbox.
Restricted roles require structured operations plus actual OS/process/network enforcement.
The deployed pilot uses a reviewed package scoped to an approved device group.
The live hub exposes expiring browser-approved device codes and verified Windows installation assets for private runtime installation and permanent certificate-bound service enrollment. DEV-02 retained its existing agent through a reviewed native grant. JAM completed a fresh native installation using a reviewed post-install continuation, and a subsequent public-installer invocation verified the existing installation without replacing its identity. An uninterrupted clean run of the final one-command installer remains a separate acceptance gate. See section 17.

## 5. Generate an inactive release candidate

Requirements: locked dependencies installed, hub Node22.21.1+; Node24.15.0 is the observed Windows test runtime.
Installed candidate dependencies include SDK1.32.2, Zod4.6.7, Express5.2.1, ws8.23.2, MeshCentral1.3.2 and Playwright1.66.0.
The exact lock includes reviewed security overrides. The complete resolved-tree audit reports zero known vulnerabilities at the recorded candidate check.
Mesh startup is hash-verified and patched to refuse runtime dependency installation; its Windows helper is pinned to node-windows1.0.0-beta.8.
Install from the lock in the existing repository. Google-enabled hubs require optional dependencies on both Windows and Linux; a Linux hub without Google OIDC may add --omit=optional:

    npm ci --ignore-scripts
    node scripts/abit-mesh-security-patch.mjs --apply
    node scripts/abit-mesh-security-patch.mjs --check

Generate a private release plan:

    node scripts/abit-remote-configure.mjs --public-url https://mcp.abit.ai
    node scripts/abit-remote-configure.mjs --public-url https://mcp.abit.ai --write

The first command validates a plan; the second writes only ignored .runtime/abit-remote-release files.
It creates config.json, gateway.env, release-manifest.json and OPERATIONS.md with private permissions.
It never starts services, creates accounts, downloads agents, publishes a route or changes existing connectors.
It refuses nonempty output directories, path escapes, duplicate configured ports and wildcard/placeholder callbacks.
Without --oauth-redirect copied from the actual ChatGPT management page, OAuth registration remains deny-all.
Review the generated files under the intended service identity before any activation.
Do not print session keys, enrollment settings, token-bearing URLs, cookies or private configuration in tickets/logs.

## 6. Identities, accounts and MFA

Use dedicated service identities for gateway and Mesh; local administrator/root access is unnecessary for those server processes.
Generate private storage as the intended identity. Windows ACLs admit that identity, SYSTEM and Administrators; POSIX storage is owner-only.
Changing identity requires a deliberate ACL/ownership migration, never a broad Everyone/world grant.
For a new deployment, keep listeners loopback and the public route disabled during the initial Mesh administrator bootstrap.
Temporarily enable console.newAccounts only for that private bootstrap; create the first administrator, then restore false.
The first Mesh account is privileged. Public password self-registration stays disabled; create named operator accounts and explicit device-group rights. Google federation uses the separate verified identity flow described below.

Local password-account MFA enrollment uses ABiT's /mfa/setup flow. Ordinary Google sign-in does not require a separate ABiT authenticator. After a password-verified login detects missing MFA, it creates a separate, limited enrollment session.
That session cannot access dashboard APIs, console/device tools or OAuth consent. The account owner adds the private setup key to an authenticator and verifies a current six-digit TOTP code.
Successful setup clears enrollment state and returns to login; a fresh password+TOTP login is required before dashboard access or OAuth consent.
Setup is bound to its account/session, same-origin CSRF checks, expiry and attempt limits. A new owner does not need a private Mesh-console tunnel just to enroll MFA.
Never put setup keys, recovery material or passwords into source, chat transcripts or ordinary logs.
The required MFA policy has no skip2factor exception for the adapter/proxy loopback address.

Named owner accounts can be requested at /setup. The request is bound to an HttpOnly browser cookie and exposes only a non-secret request ID for administrative approval.
A currently MFA-authenticated full Mesh administrator approves the exact request, account name and device group through /api/setup/approve. The same requesting browser then chooses the account password privately; approval is expiring, CSRF-protected and single-use.
The live password policy is 12 to 128 characters, including uppercase, lowercase, digit and symbol. Existing accounts are refused rather than overwritten or reset.
Provisioning grants siteadmin=0 and exactly the approved group rights; the owner pilot profile uses rights 131087. It does not set emailVerified, send a secret invitation link or automatically create a dashboard/OAuth session.
The new owner must complete password login, the limited /mfa/setup flow, and a fresh password+TOTP login before normal account access.
The live administrator/operator and a nonhuman owner-flow fixture passed real MFA and OAuth verification. The human owner handover remains pending.
ABiT login verifies Mesh userinfo, displays the account and obtains explicit AI-client consent.
Dashboard sign-out, OAuth grant revocation and device revocation are separate operations; test each.
A valid ABiT refresh token cannot repair an expired/revoked upstream Mesh login session; require a fresh authenticated login.

### Google sign-in registration and configuration

Google federation was activated and a real sign-in as jmkamran3@gmail.com completed on the approved hub. The Google callback and subsequent ChatGPT consent/token exchange were independently verified on 2026-12-16; see section 9. Configuration generation remains a separate inactive preparation step and must not be mistaken for successful account authentication.

Historical prepared-state verification passed the combined 121/121 release checks with zero skipped tests, covering the Google relay, authentication, platform, console-session lifecycle, native/configuration security and actual Chromium form flows. A separate isolated run of pinned MeshCentral completed real Google discovery and produced the expected authorization redirect with the exact callback, state, nonce, PKCE S256, account chooser and minimal scopes. Its safe receipt is `.runtime/abit-remote-release/google-native-start-acceptance.json`. This proves the authorization-start boundary; it does not prove Google account sign-in, callback completion, account linking or a live ChatGPT connection.

Use an authorized ABiT-owned Google Cloud project and create an OAuth client of type **Web application**. Configure the audience as **External** to admit consumer Gmail and Google Workspace accounts. Authentication uses only `openid profile email`; Gmail mailbox access is outside this sign-in feature. See [Google Web client setup](https://developers.google.com/identity/gsi/web/guides/get-google-api-clientid) and [application audience/publishing rules](https://developers.google.com/identity/protocols/oauth2/production-readiness/overview).

| Registration field | Approved live value |
| --- | --- |
| Application identity | ABiT Remote, with accurate support and project contact details |
| Authorized domain | abit.ai |
| Authorized redirect URI | https://mcp.abit.ai/console/auth-oidc-callback |
| JavaScript origin, if a Google Identity Services JavaScript flow is used | https://mcp.abit.ai |
| Identity issuer | https://accounts.google.com |
| Scopes | openid profile email |

The Google redirect URI must match exactly, including path, case and trailing slash. It receives Google's response at ABiT; it is **not** the ChatGPT connector callback. The separately observed ChatGPT callback still belongs in `ABIT_OAUTH_REDIRECT_URIS`. Google `prompt=select_account` requests account selection; a stale `login_hint` must not silently pick a previous account. See [Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect).

For production branding, provide the real public application homepage, privacy/terms URLs, support details and verified domain ownership required by [Google's OAuth policies](https://developers.google.com/identity/protocols/oauth2/policies) and [brand verification guidance](https://developers.google.com/identity/verification/authentication-policy-compliance). Those external registrations and organization-approved policy details are prerequisites, not artifacts generated by this script. Current Google documentation exempts identity-only Testing apps from the test-user allowlist restriction; production branding remains a separate requirement.

Store the provider-issued values under `ABIT_GOOGLE_CLIENT_ID` and `ABIT_GOOGLE_CLIENT_SECRET` in the intended service environment or a protected local environment file. A private file must have the owner-only POSIX permissions or Windows ACLs described above. Do not put either credential value in a command-line argument, source control, chat or ordinary logs.

To preview using a private environment file in the existing project runtime:

    node --env-file=.runtime/abit-google.env scripts/abit-remote-configure.mjs --public-url https://mcp.abit.ai --google-oidc

The preview checks credential presence/format and emits only non-secret enablement/issuer/callback/scope metadata; it makes no request to Google and writes no files. Missing or malformed credentials with `--google-oidc` fail before output creation. Credentials without that flag do not enable Google sign-in. `--write` retains the existing private, inactive-candidate behavior and refuses any nonempty target directory; never use it to overwrite the running hub configuration.

Of the generated files, only private Mesh `config.json` receives the Google client secret. `gateway.env` receives the non-secret `ABIT_GOOGLE_CLIENT_ID` for conditional login UI. The generated manifest, operator notes and CLI summaries contain no credential values.

For the existing pilot runtime, use the narrow merge helper with the downloaded **Google Web client JSON** kept in that runtime with the same private file permissions. It accepts file paths, never plaintext credentials:

    node scripts/abit-google-configure.mjs --config .runtime/abit-remote-release/config.json --gateway-env .runtime/abit-remote-release/gateway.env --credentials-file .runtime/abit-remote-release/google-client.json

The default is a read-only preview of the exact origin/callback, client-ID fingerprint and property names to change. It verifies the approved Mesh profile, private files, exact registered callback and any existing Google configuration. It refuses conflicting providers/credentials, symlinks, hardlinks, broad permissions, concurrent input changes and unresolved previous transactions. It preserves unrelated configuration and environment values.

After reviewing the preview, the same command with `--write` adds only the approved Mesh strategy and gateway client ID. It creates verified private backups in the **same existing runtime directory** and uses atomic replacement for each target file; no service restart, Google network call or account grant is performed. An interrupted two-file update is rolled back when its exact outcome is known. An uncertain result retains a recovery marker and blocks another attempt; review it and the verified backups privately before restarting services. Do not treat this configuration write as activation or a successful Google login.

The Mesh configuration uses only `console.authStrategies.oidc` with `client`, `custom: { preset: 'google' }`, strategy-only `newAccounts: true`, and `newAccountsRights: []`. The reviewed upstream patch supplies authorization-code flow, PKCE S256, per-request nonce, verified Google identity claims, exact scopes and the account chooser. Do not add unreviewed issuer, options, claims or automatic-group overrides.

Global and console password self-registration remain disabled; local administrators retain mandatory MFA. Complete the private administrator bootstrap before exposing a new hub. Federated identities receive no configured automatic device-group grants, and Google sign-in alone does not authorize server access. Link an existing account or grant device rights only through the approved verified flow; never merge accounts solely because email addresses match. Google can still require its own account-security verification.

Google requires the approved optional dependencies `openid-client5.7.1`, `passport0.7.0` and `connect-flash0.1.1`. For a Google-enabled hub on either Windows or Linux, retain optional dependencies and apply both asserted upstream patches:

    npm ci --ignore-scripts
    node scripts/abit-mesh-security-patch.mjs --apply
    node scripts/abit-mesh-security-patch.mjs --check
    node scripts/abit-mesh-oidc-patch.mjs --apply
    node scripts/abit-mesh-oidc-patch.mjs --check

Do not use `--omit=optional` for Google deployment. Before activation, validate the protected configuration and verify a real Google callback, account switching, exact account/group rights, absence of a separate ABiT TOTP prompt for the federated login, and the real ChatGPT consent/tool flow. Until those checks pass, report Google sign-in as prepared rather than live.

## 7. Windows/Linux device enrollment

From the authenticated /console/ UI, select the authorized device group and exact OS/architecture.
Upstream raw agent route is /console/meshagents?id=<architecture-id>; settings route is /console/meshsettings?id=<group-id>.
lockAgentDownload stays enabled; these operator downloads retain authenticated Mesh rights checks.
Export both files through the signed-in browser and record their SHA-384 hashes in an approved package record.
Transfer the files and trusted hash record through an authorized channel; enrollment settings are private.
Do not paste dashboard cookies or enrollment identifiers into shell commands to fetch protected downloads.
The bootstrap helpers consume local files and independently supplied hashes; default mode performs verification only.
Windows parameters: -AgentPath, -SettingsPath, -ExpectedSHA384, -ExpectedSettingsSHA384, -PublicUrl.
Linux parameters: --agent, --settings, --sha384, --settings-sha384, --public-url.
Only explicit -Install / --install invokes upstream -fullinstall --copy-msh=1. The approved DEV-02 pilot executed the Windows helper and installed its persistent service; earlier synthetic/helper checks did not. The current Linux pilot instead uses an explicitly installed user service, not the privileged Linux helper installation path.
Helpers verify the public wss host/path, server/group fields, package hashes and Node22.13+; Linux checks ELF architecture.
Existing Mesh installations are refused. Use a separately reviewed migration/upgrade rather than overwriting device identity.
Native full-install creates a privileged SYSTEM/root device service; authorize the target and capability scope first. The installed DEV-02 service is LocalSystem. The Linux pilot agent runs as jimran with no effective capabilities and NoNewPrivileges=1; its tools have that user's OS access, not root access.
Linux helper currently requires systemd. Other init systems and unsupported architectures remain separate procedures.
After installation verify dashboard hostname, group/account, actual service identity and Node service PATH. Both current pilot agents passed reconnect after their own idle service restart with the same device ID. Neither host was rebooted; reboot/upgrade recovery remains a separate gate.
The Windows bootstrap protects installed .db/.msh state and future state-file inheritance for SYSTEM/Administrators, preserves executable access for interactive helpers and saves a private pre-change ACL backup.
Managed browser/helper prerequisites and interactive-session availability are verified separately from an online agent.

## 8. Public TLS, tunnel and native routes

Live pilot listeners: gateway127.0.0.1:3895, Mesh web127.0.0.1:3896, Mesh native127.0.0.1:3897.
ABIT_MESH_BASE_URL is http://127.0.0.1:3896/console/; ABIT_MESH_AGENT_BASE_URL is http://127.0.0.1:3897/console/.
Forward the approved public HTTPS hostname to the gateway, preserving its exact Host and HTTP/1.1 WebSocket Upgrade.
Use Mesh cert/public aliases for the external hostname/port, tlsOffload=127.0.0.1 and agentPortTls=false only on loopback.
console.certUrl must fetch the exact external TLS certificate seen by native agents; test renewal and proxy certificate changes.
Never disable agent hash checks or TLS verification to make a route connect.
Mesh console.allowedOrigin explicitly contains the public hostname and 127.0.0.1 for the private adapter/proxy.
The gateway separately checks canonical Host and any supplied Origin. ABIT_TRUST_LOOPBACK_PROXY=true trusts only loopback proxy hops for client-IP rate limiting; the gateway stays bound to 127.0.0.1. The local edge must overwrite X-Forwarded-For with the verified client IP. Caller-supplied forwarding chains must not pass through unchanged. Direct/non-loopback clients never gain proxy trust.
The native proxy accepts only the upstream-native endpoint set, preserving the stock /console path:

| Transport | Exact native paths under /console/ | Upstream authentication |
| --- | --- | --- |
| WebSocket | agent.ashx | Mesh native mutual identity handshake. |
| WebSocket | meshrelay.ashx, devicefile.ashx | Signed relay authorization and authenticated peer pairing. |
| WebSocket | agenttransfer.ashx | Short-lived signed transfer cookie. |
| GET | meshagents | Signed update authorization when no operator session exists. |
| GET | agentdownload.ashx | Short-lived signed file-download cookie. |

Native forwarding injects no dashboard/user cookie or Authorization header; strip untrusted forwarding headers and never log query tokens.
Keep control.ashx, meshsettings, account/admin pages and the remaining console behind dashboard authentication.
Signed-in browser console requests use the web listener; native requests use the separate agent listener.
The console proxy removes external client-IP forwarding/vendor headers consistently for HTTP and WebSocket requests. Mesh login cookies are bound to the trusted loopback peer; forwarding the outer Cloudflare client address into that hop invalidated otherwise valid delegated sessions and was corrected/tested in this deployment.
AMT/APF/MQTT are outside this candidate. No blanket unauthenticated /console proxy is permitted.
Disable caching and browser-only login challenges on native/OAuth/MCP routes; proxy idle timeout must exceed keepalive.
Test 600-second-or-greater WebSocket idle settings on the actual edge; CDN certificate consistency is an explicit gate.
Dashboard CSP permits its inline stylesheet/self-hosted script; do not impose that policy indiscriminately on Mesh pages.

### Device display names and endpoint alias lookup

The Devices dashboard's **Edit label** stores a private display name and up to
16 extra lookup references for the signed-in ABiT account. Enter one domain,
IPv4/IPv6 address, host:port (IPv6 with port uses brackets), or custom alias per
line. A raw port without a host is not a lookup reference. The earlier
single endpoint alias remains supported. Blank values clear the corresponding
labels. Labels are encrypted in the existing private job database. They do not
rename the Windows/Linux host, change the Mesh device, transfer ownership or
grant access.

Use `resolve_device` to match an exact name or explicitly saved reference; then
verify the returned device ID and use that ID for any separately authorized
action. DNS names and custom aliases match without regard to case, IPv6 literals
are canonicalized, and a saved `host:port` does not implicitly create a reference
for the bare host or another port. Lookup sees the acting account's current Mesh
inventory only, fails for zero or multiple matches, and does not connect to the
endpoint, perform DNS discovery or probe ports. Use the exact ID from
`list_devices` to disambiguate. Another account needs its own grants and labels.

## 9. ChatGPT connector and callback policy

Public discovery and the earlier SDK OAuth/MCP flow passed at https://mcp.abit.ai/mcp. The temporary https://mcp.abit.ai/qa/callback belonged only to the owned QA client and was removed after that acceptance.
The actual ChatGPT management page supplied https://chatgpt.com/connector/oauth/3M9Jf9hAPTnw. That exact URI is configured; no wildcard or synthetic diagnostic callback is allowed.
The owner created the ABiT Remote plugin and connected jmkamran3@gmail.com through normal Google sign-in and explicit ABiT consent. The actual ChatGPT public OAuth client uses token_endpoint_auth_method=none. Consent CSP was corrected in 29193c5 to permit only the validated callback origin on that consent response; state, CSRF, exact redirects and PKCE remain enforced.
An ordinary ChatGPT conversation then selected DEV-02 and submitted PowerShell hostname. The live job 55165575-f326-48db-abd0-e192ff30ab0a records the same principal and device, queued/running/completed transitions, exitCode 0 and output DEV-02. It completed at 07:17:07 UAE on 2026-12-16. This is actual ChatGPT tool execution, separate from the earlier SDK or direct-backend tests. The private activation receipt is .runtime/abit-remote-release/oauth-consent-csp-activation-29193c5.json.
Protected metadata: /.well-known/oauth-protected-resource/mcp; authorization metadata: /.well-known/oauth-authorization-server.
Use DCR, authorization-code PKCE S256 and exact resource binding; CIMD/private_key_jwt are not implemented here.
Copy the complete redirect URI displayed on ChatGPT's MCP management page into the exact HTTPS allowlist.
New connections normally use https://chatgpt.com/connector/oauth/{callback_id}; the braces denote an actual supplied ID, not a wildcard.
Allow https://chatgpt.com/connector_platform_oauth_redirect only when the management page actually selects it.
The stable-callback issuer feature needs exact RFC9207 iss on every success/error authorization response.
With SDK1.32.2, this candidate does not implement RFC9207 issuer identification on every authorization redirect and therefore does not advertise issuer-response support; configure the exact callback URI shown for each ChatGPT connection.
Therefore new callback-specific connections may require an explicit allowlist update; keep each registered client durable.
Verify user switching, different account permissions, expiry, rotated refresh, revocation and a new conversation/device selection.
Browser same-origin CSRF rules protect dashboard mutations; backend MCP/OAuth calls remain bearer/protocol authenticated.

### Account and server mapping

A Google identity owns, or has explicitly granted access to, its permitted devices. Pairing several servers with the same Google account makes those servers available through one ChatGPT connection for that account. A different Google account is a separate owner and must be connected as an additional account to the same ABiT Remote plugin, unless an administrator has explicitly granted the first account access. A public device-sharing UI is not implied by this permission model.
The Windows/RDP username and ChatGPT's own sign-in email do not have to match the Google identity used for ABiT Remote. Each call uses the selected ABiT account's credentials and an explicit device ID. No new public MCP backend or plugin is required for each server. See [OpenAI multi-account authentication](https://developers.openai.com/plugins/build/auth#support-multiple-accounts).

### Persistent connector authorization

Release status: activated on 2026-12-16 at code 4de62a735cd227248dd92a693c04dcf75612f0d8. Focused validation passed 119/119 on Linux; Windows passed 116 with zero failures and three POSIX-only skips. Clock-advance/restart regressions cover persistent authorization beyond the former deadline.

A consistent private SQLite backup preceded startup, which migrated exactly one eligible grant and one current refresh token while preserving other grants, identities, encrypted credentials, token hashes, historical records and clients. Only the gateway restarted; Mesh, tunnel and Linux-agent processes stayed unchanged, all four services remained active and public health passed. The existing ChatGPT connection returned jmkamran3@gmail.com and DEV-02 online without a new login. Actual automatic refresh was independently confirmed by consumption of the migrated refresh token and issuance of its persistent replacement, with authorization-code and client counts unchanged.

Post-activation ChatGPT job 1f42387c-205d-4bcc-9212-4e90cde49d50 ran PowerShell hostname on DEV-02 and completed at 08:03:14 UAE with exitCode 0 and output DEV-02. No nonterminal jobs remained at final verification. Private operational evidence: .runtime/abit-remote-release/oauth-persistent-activation-4de62a7.json.

The platform opts into persistentAuthorization=true; the lower-level createRemoteAuth default remains bounded unless explicitly enabled. Persistent grants and rotating refresh tokens use expires_at=0 as an explicit no-time-expiry value accepted only in persistent mode. There is no recurring seven-day approval or inactivity deadline for that connector authorization. Access tokens still expire after 10 minutes, and ChatGPT obtains replacements through the refresh flow. Dashboard sessions remain limited to eight hours, so the website may ask for Google sign-in again without disconnecting the installed agent or the separate ChatGPT authorization.

Startup migration is transactional and idempotent. It upgrades only unrevoked, unexpired legacy grants for the configured resource/scope, with an existing registered client and an unused, unexpired refresh token bound to the same grant, client, resource and scope. It preserves account/device ownership, token hashes, encrypted upstream credentials, IDs and consumed-token history. Expired or revoked grants and unused consent records are not resurrected. Valid pending authorization codes may complete their normal checked exchange and acquire the current policy; code expiry, CSRF, PKCE and client binding are still required.

Refresh tokens remain single-use and rotate on every refresh. Reuse of a consumed refresh token revokes its grant family, including historical consumed tokens after their old deadline. Access, authorization-code and dashboard-session expiries remain finite. Disconnect/revocation, lost device rights, or an invalid upstream Mesh session can still require fresh authentication; persistent authorization does not repair a revoked provider session or bypass device permissions.

An old gateway version, or explicit bounded mode, rejects zero-expiry grants rather than accepting them without checks. For rollback, preserve consumed-token and revocation history; do not restore a pre-migration auth database over a connection that has since refreshed. Reconnection or a separately reviewed forward migration is required to return such grants to bounded mode safely.

## 10. Jobs, browser and native-session correctness

Persist central acceptance before dispatch and device receipts before effects; bind request ID, device, operation hash and deadline.
Actual states include queued, running, completed, failed, timed_out, cancel_requested, cancelled, rejected, expired and outcome_unknown.
Duplicate delivery must reuse the existing receipt; a lost response is an uncertain outcome requiring reconciliation.
Never retry uncertain SAP posts, deployments or service mutations automatically; retain request identity across disconnects.
Cancellation is a request until observed; record output limits, exit status, times and whether output was truncated.
Windows background services are separate from interactive user desktops; Session0 alone is not native UI availability.
Identify and serialize the authorized user/session/window. Call native list_sessions and select its observed os_session_id explicitly for Windows; there is no automatic console or other-user selection.
Fresh inventory checks bind capture/input to that account and OS session; locked, UAC, changed-owner or disconnected states must be reported without retargeting.
Live jam.kamran session 1 capture, benign keyboard/save and pointer effects passed through the production Linux gateway topology, with independent saved-file and editor-state verification. Section 16 records the actual evidence and remaining coverage.
Linux native desktop is separate from shell/browser support; test it before advertising.
Use isolated managed browser contexts per job and account/environment; never share one persistent profile concurrently.
Private QA DNS/TLS access, correct SAP company, AG Grid editor commits and UDF/FMS outcomes require actual UI assertions.
Use read-only backend verification alongside UI evidence; screenshots alone do not establish posting success.
Protect screenshots, traces, network data and cookies with authorization, bounded retention and resource ceilings.

## 11. Acceptance gates before production

| Gate | Required evidence |
| --- | --- |
| Accounts | Login/out/switch, MFA, cross-account device/job/artifact denial and independent grant revocation. |
| Install | Fresh Windows/Linux native services, correct identity, Node PATH, reboot/reconnect and controlled upgrade. |
| Public route | Real native handshake, update/download token checks, long WebSockets, TLS renewal, spoofed headers and revoked credentials. |
| ChatGPT | Exact callback, discovery/DCR/consent/PKCE, refresh/revoke and explicit requests to two authorized devices. |
| Files/commands | Read/search/edit/restore, binary/empty transfer, nonzero exit, timeout, confirmed cancellation on both OS adapters. |
| Native UI | Correct session screenshot/benign input; locked, disconnected, multiuser, UAC and concurrent-input behavior. |
| Browser | Isolated QA login, screenshots/console/network evidence and one repeatable InterMarket regression suite. |
| Recovery | Agent/gateway/network restart, duplicate/expired delivery, durable uncertain-result reconciliation and bounded storage. |
| Operations | Authorized disposable-service control, backups/restores, retention, alerting, resource caps and rollback evidence. |

Keep incomplete gates pending. Production release and SAP accounting/stock postings require their specific authorization.

## 12. Approved deployment and rollback

Record the exact reviewed source revision, dependency lock, agent release hashes, process identities, routes and pre-change health.
Back up matching private Mesh databases/certificates/configuration and gateway databases/encryption keys consistently.
Activate only the approved candidate; verify dashboard, console, OAuth/MCP, native transport and device jobs externally.
Retain existing Dev-02/Linux connectors until replacement and rollback are both demonstrated.
A rollback restores matching code, data, keys and routing; never generate replacement keys for an existing encrypted database.
Preserve the Mesh agent-server identity certificates so enrolled devices retain their authenticated server identity.
Reconcile outstanding jobs from receipts/target systems before repeating operations after rollback.
Report implementation, tests, deployment and external verification separately, with concrete remaining blockers.

## 13. References

- [OpenAI authentication and exact callback guidance](https://developers.openai.com/plugins/build/auth)
- [MeshCentral official reverse proxy and TLS guide](https://docs.meshcentral.com/meshcentral/)
- [MeshCentral server and native endpoint implementation](https://github.com/Ylianst/MeshCentral/blob/master/webserver.js)
- [Mesh relay authentication](https://github.com/Ylianst/MeshCentral/blob/master/meshrelay.js)
- [Upstream Linux install/download procedure](https://github.com/Ylianst/MeshCentral/blob/master/agents/meshinstall-linux.sh)
- [Windows native service installer](https://github.com/Ylianst/MeshAgent/blob/master/meshservice/ServiceMain.c)
- [MCP authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization) and [RFC9207](https://www.rfc-editor.org/rfc/rfc9207)
- [Windows interactive services](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services) and [Playwright authentication](https://playwright.dev/docs/auth)
- Version-specific route/config evidence: installed MeshCentral1.3.2 source, SDK1.32.2 handlers, private pilot reports and listed local tests.

## 14. Current limits and validation commands

Run npm run test:remote for focused unit/component suites. Run npm run test:remote:native only on an approved Windows x64 pilot host; it owns and cleans its temporary Mesh and native-agent processes.
Public commands require Node 22+ on the target; browser preparation installs the pinned Playwright package and Chromium in the target private runtime.
Public file edits accept at most 1 MiB of UTF-8 content. Hash conflict checks are optimistic; concurrent editors must still coordinate.
Replacement preserves supported owner/permission metadata and creates a private backup. Symbolic links, hard links and Windows named data streams are rejected instead of losing their semantics.
Known credential file names are masked by read_text_file; inspect required non-secret fields on the device. Pattern redaction is not universal secret detection.
API/MCP authentication precedes the 8 MiB JSON parser; compressed request bodies are refused. Default transport ceilings are 8 MiB HTTP JSON, 10 MiB Mesh output and 8 MiB stored result, allowing escaped output expansion. These are resource bounds, not monthly billing quotas.
ABIT_ENABLE_NATIVE_DESKTOP defaults to false. Its prototype uses the target native KVM relay and never the gateway desktop. Enable only after service-mode/interactive-session acceptance.
Keep optional dependencies enabled on Windows and on Google-enabled Linux hubs. A Linux hub without Google OIDC may use npm ci --omit=optional --ignore-scripts. Apply the asserted security patch after every clean install, and also the asserted OIDC patch when Google is configured.
The start:mesh launcher verifies the Node minimum, exact platform dependencies and approved upstream patch before startup. Runtime dependency installation fails closed.

## 15. Historical private pilot evidence

The full Windows integration used a real verified Mesh native agent and ordinary operator account. Its ten phases passed: OAuth/PKCE, device grants, selected-host shell and duplicate-request idempotency, large-file creation/backup/replacement/stale-hash denial, observed child cancellation, cross-user job denial, browser installation/health, target-local browser fill/click/screenshot, authenticated native console HTTP200, and the real-account dashboard. Cleanup confirmed the pilot processes stopped.

That earlier pilot alone did not verify native desktop image/input, persistent service installation, public TLS routing, a live ChatGPT connection, or production publication. Later live installation/public-route and native evidence is recorded separately in section 16; the subsequently completed actual ChatGPT connection is recorded in section 9. The ingress changes also have separate HTTP regression coverage.

### Historical verification record

The focused run covered 136 tests: 120 non-envelope component checks passed, 13 of 14 command-envelope checks passed, and two opt-in native suites were skipped. The one failure exposed a real torn-heartbeat JSON race. A concurrent-reader test reproduced it; the shared inline/staged worker now publishes heartbeat files atomically. The complete affected envelope suite was then rerun: 14/14 passed, including 2,935 concurrent reads, terminal cancellation and confirmed child cleanup. This gives 134 verified component checks across the original run and the affected-suite rerun; the entire default command was not rerun after that narrow fix.

The real Windows OAuth-to-agent integration separately passed all ten phases. The final ingress HTTP regressions passed 8/8. The resolved dependency audit reported zero known vulnerabilities. At that historical checkpoint, native driver tests used fixtures and real desktop image/input had not been verified; the later native result is recorded below.

## 16. Approved live pilot checkpoint - 2026-12-15

The user approved this pilot's public activation and permanent device enrollment. This section preserves the historical 2026-12-15 deployment results and remaining steps at that time; the 2026-12-16 Google/ChatGPT acceptance and current pairing status are recorded in sections 9 and 17. Historical evidence does not turn incomplete gates into general production acceptance.

### Hub and public route

Initial public protocol acceptance used d01170fb49ee1ab3390b3a89712cf0a704a22bda (public proxy/MFA/session work and Windows bootstrap privacy). The subsequent live core activation 196d460 includes approved owner setup, command pipe-drain handling and native socket coercion. Public health, /setup and OAuth S256 metadata were verified after that activation; native feature activation is recorded separately below. The later live auth-form correction 9f38a78 and its real public browser verification are recorded in their own subsection.
The existing Linux checkout is /srv/abit-dev-linux/mcp_server_Development_Dev02.
The enabled jimran user units are abit-remote-mesh.service, abit-remote-gateway.service and abit-remote-tunnel.service; lingering is enabled.
They run as UID722237112 without sudo/root. Gateway and Mesh listeners remain loopback; the dedicated public tunnel serves https://mcp.abit.ai.
The exact public health identity/version, authenticated console HTTP and WebSocket control were verified.

The Mesh datapath is .runtime/abit-remote-release, with directories0700/files0600.
Gateway Playwright is installed at .runtime/abit-browser-runtime outside that datapath; an actual headless Chromium launch passed.
Placing browser software/cache with executable755 entries under the recursively private Mesh datapath caused a real PRIVATE_PATH_REQUIRED restart failure.
The cache was moved, owned private-state permissions were corrected, and Mesh preflight/start plus public health were verified afterward.
Keep these paths separate; do not relax private-state checks to accommodate browser binaries.

### Permanent enrolled devices

| Device | Installation and identity | Observed verification |
| --- | --- | --- |
| DEV-02, Windows Server2019 x64 | Mesh Agent Automatic service at C:\\Program Files\\Mesh Agent\\MeshAgent.exe, LocalSystem, architecture4 | Official package/settings hashes checked; online through public control; command returned DEV-02, NT AUTHORITY\\SYSTEM, session0, Node v24.15.0 from Machine PATH; same device reconnected after only the idle agent service restart. |
| abit-dev-linux, Linux x86_64 | .runtime/abit-linux-agent; enabled jimran user unit abit-linux-agent.service; UID722237112, CapEff0, NoNewPrivileges1, lingering enabled; architecture6 | Official agent manifest hash checked; remote command returned jimran@abitcons.com, UID722237112 and abit-dev-linux; after an idle agent-only restart, the same device reconnected. Public MCP later selected this Linux target and returned the same identity/hostname with Node24.22.2. |

Both devices were observed online together. The Linux device has the jimran account's permissions; this pilot does not demonstrate Linux root administration.
No host reboot was performed. Reboot persistence, controlled agent upgrades and full restore/rollback remain pending.

On DEV-02, installed enrollment/database files admit only SYSTEM/Administrators, future state files inherit those private permissions, and the executable's existing read/execute rights were preserved for interactive helpers.
The bootstrap's actual installed-service path/hash and ACL operation were exercised successfully. Its pre-change SDDL was saved privately, and a temporary inheritance probe passed and was removed.
The existing ABITMCPDev02 connector and tunnel stayed Running; the existing Desktop Commander account was not changed.

### Real public protocol acceptance

The normal SDK1.32.2 auth() path performed public discovery and dynamic client registration using the exact owned temporary QA callback https://mcp.abit.ai/qa/callback.
Real password+TOTP login, explicit consent, PKCE code exchange and a StreamableHTTP MCP session matched the pilot operator and permitted group/device.
An unauthorized device read was denied. Real public run_shell returned the DEV-02 hostname, LocalSystem identity and Node24.15.0.
File create/read/edit passed, with the original backup bytes and permission metadata verified; a stale SHA write was rejected and content remained unchanged.
Cancellation reached an observed terminal cancelled state with code CANCELLED, rather than merely acknowledging a cancellation request.
Public MCP managed-browser preparation and real DEV-02 headless Chromium actions passed. Observed references drove fill/click/wait/snapshot, confirmed the text "Verified ABiT on DEV-02", and get_browser_result returned a valid 24,259-byte JPEG. The browser session was closed.
The first owned loopback-fixture launcher exposed a command-envelope child.close pipe-drain hang after its direct child exited. That original fixture/receipt was reconciled, then a bounded connector-owned HTTP fixture was used. Every browser action still traversed the real public MCP, gateway and installed agent.
The follow-up command-envelope fix passed all 14 existing affected Windows checks and two targeted inherited-pipe cases. Device receipts completed in 2,301ms (exit0) and 2,488ms (exit7), retained the real exit status, and marked outputDrainTimedOut/output truncation. Descendants remained alive until explicit owned cleanup, and replay returned the original receipt. The first two-case assertions incorrectly included slow external shell observation time; only those assertions were corrected, then both cases passed. The broader suite was not rerun after that test-only correction.
The same targeted pair also passed on Linux at source3066d4f, with 2,217ms/2,238ms device receipt durations and descendant cleanup verified. These are code/regression results; deployment uses the separately reviewed running service revision.

The final combined targeted auth/Mesh/owner suites passed 139/139. Actual Mesh owner-flow acceptance separately verified exact browser-bound approval, private fixture password entry, one-use replay refusal, no automatic login, real MFA, fresh password+TOTP, OAuth PKCE, siteadmin=0 and the single approved Pilot group with rights 131087. The nonhuman fixture account was deleted. Earlier MFA/account verification included 39 auth/Mesh checks plus a cleaned MFA/OAuth fixture.
These checks are additional evidence sets; their counts are not added to the historical totals because suites may overlap.
The public MCP run verified explicit selection of both DEV-02 and abit-dev-linux. Final cleanup stopped the owned fixture, removed four owned fixture/proof/backup files and closed the browser. The QA OAuth grant was revoked; a subsequent request with its revoked access returned HTTP401. Protected acceptance receipts and the screenshot proof were retained.
The QA client is an acceptance fixture. This did not create a connection in the owner's ChatGPT account and did not finish owner account onboarding.

### Browser form correction and public onboarding verification

A real human owner form submission failed with ORIGIN_DENIED before account provisioning. The earlier API/SDK acceptance had verified backend account creation, MFA and OAuth, but it had not exercised the browser-generated Origin on native HTML form submissions.
The auth form pages used Referrer-Policy:no-referrer, which made Chromium serialize their native form POST Origin as null. The existing strict origin check rejected that request.

Live fix 9f38a78 changes Referrer-Policy to same-origin only on auth-form responses. The global no-referrer policy and Host, Origin, CSRF and CSP guards remain unchanged. After a gateway-only restart, public header checks passed, null and foreign Origin requests still returned HTTP403, and all four platform/agent user services remained active.

The actual Chromium regression in tests/abit-remote-auth-browser.test.mjs passed 6/6 with zero skipped tests; the existing auth suite passed 25/25. These are separate verification sets and are not added to earlier totals.
At 05:52:43 UTC, an actual public synthetic browser journey passed setup/account creation, real TOTP enrollment and fresh login; DEV-02 and abit-dev-linux were both online. Form POSTs carried the exact browser-generated Origin, and dashboard access was denied until MFA completion. The synthetic account was deleted, its two test sessions were logged out, and the browser closed.
The protected public-origin-browser-acceptance.json receipt records phase metadata and allowlisted POST path/origin observations. It also confirms the human imran account was still absent at that checkpoint. Human password/MFA handover and actual ChatGPT connection therefore remain separate, unfinished steps.
The temporary QA callback remains removed and the live exact redirect allowlist remains empty pending the callback displayed by ChatGPT.

### Native desktop acceptance

Native session selection and numeric socket compatibility passed 20/20 focused tests.
Fresh inventory selected only ABITCONSULTING\jam.kamran, OS session 1, RDP-Tcp#104. The earlier disconnected-session retry was rejected, and no other user or console was selected automatically.

The initial zero-frame failure had a concrete transport cause: stock Mesh sends protocol 2 as a number, while Playwright's routed socket serialized that number as two zero binary bytes. The isolated native driver's send wrapper restores native WebSocket number-to-string coercion while preserving strings, binary objects, receiver and exceptions. Exact private-origin routing and account/device/session checks remain in place.

After the user reconnected and unlocked the same RDP session, the Windows diagnostic driver received an actual 1920 x 1080 desktop image. Later nested Windows-to-public-console attempts suffered intermittent authority/relay failures and sent no input. Final acceptance used the intended deployed topology on Linux: gateway Chromium with loopback Mesh at 127.0.0.1:3896 and a fresh real password+TOTP pilot login. No authentication, permission, frame or OS-session guard was relaxed.

The production Linux driver visibly captured the unique owned Notepad title in session 1 at 1920 x 1080. A separately verified interactive helper had foregrounded only that Notepad process. The native bridge then typed one fixed benign marker and sent Control+S once. One stale frame was rejected before dispatch; uncertain input was not replayed. A later actual image visibly contained the exact marker.
An independent Windows filesystem read verified the saved text byte for byte: 63 bytes, SHA256 af0d4cff3d67dec3686927cf8f8ff99b5f7e4ee129a0b923b38613097bbbfc71. The same PID, creation time, session 1 and ABITCONSULTING\jam.kamran ownership were checked independently.
This proves native keyboard/save effects on the selected interactive session.
A separate pointer test then used a new uniquely titled, owned Notepad in the same session and the production Linux bridge. An earlier stale-frame attempt was rejected before dispatch. After a new actual image observation, exactly one left click was sent at image coordinate (205,87), inside the second text line, at 05:35:33 UTC; the native client then closed successfully without keyboard input or replay.
The contemporaneous pre-click image showed line 2, column 42. An independent read of the exact Notepad process/editor at 05:36:08 UTC returned EM_GETSEL 75/75, corresponding to line 2, column 21, which matches the clicked text position. The original preparation caret 0 was not treated as the before-click state. At the later read Notepad was no longer foreground/focused; no claim of continuing focus or attempt to restore it was made.
The pointer fixture content remained unchanged. Its process closed gracefully, both temporary files and all helper tasks were removed by 05:38:13 UTC, and the human session plus existing services remained healthy. The protected pointer receipt records the observed response and cleanup.

The native session and all owned diagnostic clients closed. The exact Notepad process closed gracefully; its text/focus files and all temporary helper tasks were removed. Mesh Agent, the existing Dev-02 MCP connector and its tunnel remained Running, and the human RDP session remained Active.
No server reboot, user-session reconnect/lock/logoff or Desktop Commander account change was performed by the test.

After that gate, ABIT_ENABLE_NATIVE_DESKTOP was enabled on the live 196d460 gateway with a gateway-only restart.
At 05:26:53 UTC, a new standard public SDK OAuth/MCP run confirmed the native tool was exposed, both enrolled devices were online, and exact jam.kamran session 1 view-only open/snapshot/close passed. It returned a valid 1920 x 1080 JPEG of150,744 bytes. The test used the public endpoint through the running Linux gateway; no native input was sent in this public SDK run.
The separate QA grant was revoked and its access token then returned HTTP401. This verifies public native capture/selection plus the separately proven production-driver keyboard effects; it is not an actual connection in the owner's ChatGPT account.
After the public tests, the temporary QA callback was removed and the exact live redirect allowlist became empty. Only the gateway was restarted; native remained enabled, and public health, /setup and OAuth metadata returned HTTP200. The actual ChatGPT management callback remains to be observed and configured.

### Private evidence and remaining owner steps

Operational receipts remain private and ignored by git:

- Windows: .runtime/abit-remote-release/dev02-pilot-acceptance.json, dev02-agent-acl-verification.json, dev02-native-file-proof.json and dev02-native-pointer-proof.json.
- Linux agent: .runtime/abit-linux-agent/installation-record.json and acceptance-report.json.
- Public SDK: .runtime/abit-remote-release/public-sdk-acceptance.json and public-sdk-browser-proof.jpg.
- Public browser forms: .runtime/abit-remote-release/public-origin-browser-acceptance.json.
- Linux native: .runtime/abit-remote-release/native-loopback-acceptance.json and native-loopback-current.jpg; native-pointer-retry-acceptance.json; public-native-sdk-acceptance.json and public-native-proof.jpg.

Keep enrollment settings, private keys, authenticator material, session cookies and screenshots out of committed reports.
Owner account/MFA handover, the exact callback observed in the owner's ChatGPT management page, actual connection creation/consent and real ChatGPT tool invocation are still required.
Application-specific browser/native UAT, locked/UAC/multiuser edge cases, Linux desktop capability, reboot/upgrade/restore and the remaining operational gates in section 11 remain separate acceptance items.


## 17. Self-service Windows pairing - prepared 2026-12-15, live status 2026-12-16

### Intended operator journey

The public hub and ChatGPT connector remain central. A Windows server does not host a separate MCP project or public listener.

1. Open /connect and copy the one-command Windows installer.
2. Run it in Administrator PowerShell on the intended Windows x64 server.
3. Follow the installer to the ABiT approval page, choose the Google account that should own the server, compare the displayed device code, and approve.
4. The installer obtains a single-use private package, verifies the native binary and private Node runtime, installs the Automatic Windows service and its recovery actions, and binds the resulting native certificate identity.
5. It reports Connected only after the native service accepts that certificate and the owning account's Mesh readback confirms the exact group/node online.
6. Authorize the ChatGPT ABiT Remote connector using the same Google identity. ChatGPT's own account email may be different. Device selection remains explicit on every tool call.

After successful enrollment, the server service starts with Windows and reconnects automatically. Closing PowerShell or signing out of an RDP desktop does not itself stop the installed service. The machine, service and network must remain available. Interactive desktop input still requires an appropriate available OS session. Dashboard sessions and ChatGPT authorization are separate from persistent native enrollment; the connector's persistence policy is described in section 9.

There is no ABiT monthly tool-credit counter. Short request limits, approval expiry, bounded output, job timeouts and concurrency caps protect resources and correctness; they are not purchased usage credits. Host capacity and the user's ChatGPT plan remain external limits.

### Candidate implementation

- src/abit-remote-connect.mjs and its small local JavaScript asset provide the /connect page. Dashboard Add server links use this page.
- scripts/abit-connect-windows.ps1 installs the runtime and service through the existing reviewed bootstrap. The installer does not replace a different hub's agent or an unreceipted existing agent.
- Successful installation has a protected receipt. A matching repeat invocation checks the installed identity and returns without reinstalling it. Interrupted or uncertain installation is held for reconciliation instead of silently creating a second device.
- src/abit-device-pairing.mjs stores anonymous challenge/token hashes, encrypted one-use settings and owner-session-bound approvals in the existing private auth database. A stale browser tab cannot approve under a different account.
- src/abit-mesh-device-provisioning.mjs creates one private native group using that authenticated owner's existing Mesh session. It grants no site-administrator rights and never adds the new account to existing server groups.
- src/abit-device-admission.cjs and the strict pinned native patch admit only the expected certificate after native proof. Durable revocations survive gateway restart/outage and block native tombstone recovery. Existing unmanaged pilot groups retain their current ownership.
- Native revocation closes an admitted managed agent within the bounded admission recheck/lookup interval (at most 8 seconds under the normal event-loop assumptions). It does not promise to cancel an OS command already dispatched before revocation.
- src/abit-command-envelope.mjs resolves the private compatible Node runtime for command, status, cancellation and file/browser workers. Present but unsafe/incompatible private runtime causes a clear failure, rather than silently using a different executable.
- src/abit-device-pairing-release.mjs enables public installation assets only after native launcher preflight, exact private database matching, Google client/origin matching and artifact hashes pass.

Windows private runtime: native Program Files\ABiT Remote\runtime\node.exe.
Pinned runtime: Node24.24.0 LTS, official node-v24.24.0-win-x64.zip.
SHA256: 97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc.
Pinned native package: legacy-1.2.6/MeshService64.exe, 3444736 bytes.
SHA384: 319d3ad514173be85838bf7ba5995e11671d8f8e6df8e51b74c8304c3caf70e754e69db74b1baec1a6430ece213ab293.
The bootstrap download hash is calculated from the exact reviewed bootstrap bytes served by the hub.

This one-command candidate is Windows x64. The existing Linux pilot agent remains persistent; a matching self-service Linux installer is not included in this change.

### Prepare and enable only in an approved release

The release generator's explicit --device-pairing option requires --google-oidc. It points the native admission guard and gateway to the same private gateway/auth.sqlite and sets ABIT_DEVICE_PAIRING_ENABLED=1 plus ABIT_MESH_CONFIG. Defaults leave self-service pairing disabled.

For an existing deployment, preserve the existing config, auth key/database, Mesh certificates, native identities and original service configuration. Apply only the reviewed additions to that existing private configuration. Do not generate a replacement auth key or a fresh identity database.

Before starting the patched native service, initialize the schema using scripts/abit-device-pairing-prepare.mjs --config <absolute private config.json> --write. Its default mode is read-only preview; explicit write initializes missing auth state through the normal auth module and preserves an existing key and durable admission/revocation records. It does not create a device, Google account, group or service.

After locked dependency installation, explicitly apply the reviewed native admission patch with scripts/abit-mesh-device-admission-patch.mjs --apply. Mesh startup and the gateway independently require the reviewed patch/guard hashes and a ready private registry. Stage the verified raw native package in the existing Mesh datapath's agentbuilds/legacy-1.2.6 cache. Do not substitute the separately signed/generated package, whose whole-file hash differs.

A configured-but-unverified hub does not issue a working install command. Until pairing is enabled, /connect explains that setup is unavailable and installer endpoints return DEVICE_PAIRING_UNAVAILABLE.

### Candidate verification

The final combined gate covering pairing, native admission, Mesh provisioning/client/launcher, private runtime/envelopes, service/browser workers, auth/Google integration, platform/configuration and dashboard UI passed **202 tests**, with **0 failures** and **1 POSIX-only skip** on Windows (203 total). Background receipt: 2026-12-15T15-28-39-744Z-8e84f94e. The separate Linux candidate-only resolver/staging checks passed 4/4, and actual Linux registry replacement fencing passed with isolated temporary databases and cleanup. These are source/fixture checks, not public Google or newly paired server acceptance.

The final gate includes a real auth-session pairing journey, stale-account approval rejection, one-use delivery across restart, durable key/revocation preservation, desktop/mobile onboarding layout and clipboard copy. Existing Linux live source stayed clean at 9a33df7; all four user services remained active with NRestarts=0, public health returned HTTP200 and DEV-02's existing Automatic service retained PID141536.

The Windows installer has nine verified scenarios: eight passed in its final full run; the remaining IEX invocation test passed in a focused rerun after its assertion was corrected to distinguish normal PowerShell CLIXML information from error output. Interactive `irm | iex` preserves the PowerShell host and reports its result; explicit `-File` invocation retains exit codes. The real official Node archive also passed pinned SHA256, extraction/private-runtime checks (23,398ms), Node v24.24.0, npm11.21.3 and repeat runtime reuse. Its isolated fixture was removed; the private receipt is .runtime/abit-remote-release/windows-connect-runtime-acceptance.json. No native agent installation or service mutation was performed by that archive test.

### JAM native installation and command acceptance - 2026-12-16

The user explicitly selected JAM for enrollment under jmkamran3@gmail.com. Ordinary browser approval created pairing 9fa3eef3-3f01-4e69-aae7-9171669b1e5b for that verified Google identity. Native admission accepted the bound identity at 09:46:51 UTC, and the reviewed post-install continuation reported connected at 09:46:55 UTC (13:46:55 UAE). The admission record, protected installation receipt and actual ABiT device ID agree.

JAM's native Windows service was observed Running, Automatic and LocalSystem. Recovery is configured for three restart actions delayed by five seconds, a 7,200-second failure-count reset and recovery after non-crash failures. This records the configured behavior; host reboot and induced-failure recovery remain separate tests.

The Devices page and actual ABiT connector listed DEV-02 and jam online under the same Google account. An actual CMD hostname job completed with exitCode 0 and output jam. The initial PowerShell job encountered Windows' Restricted execution policy. Code 51a6400 scopes the execution-policy option to the private generated PowerShell child process; Group Policy still takes precedence. The actual ABiT Remote PowerShell hostname job 37207469-c0b1-4fd5-910f-348764cf3b1a then completed with status OK, exitCode 0 and output jam at 09:59:13 UTC (13:59:13 UAE). The Windows test gate for that change recorded 24 tests: 23 passed, zero failed and one POSIX-only skip.

Running the same published installer again returned already-installed with exitCode 0. Its checks reported serviceRunning, automaticStart, recoveryVerified and identityPreserved; the ownership receipt hash remained unchanged. This verifies repeat-install idempotency for the enrolled JAM device.

This fresh native installation required a reviewed post-install continuation after installer defects. It does not constitute an uninterrupted clean run of the final one-command installer. Expired earlier pairing attempts were not reused as authorization.

### Remaining external acceptance

Google Web OAuth registration, the real Google callback, exact ChatGPT callback configuration, explicit consent and actual DEV-02 tool invocation completed on the approved hub. Google sign-in uses only openid/profile/email. Private provider credentials remain in protected runtime storage.

The public installation page/scripts and pinned native/Node assets were verified. DEV-02 already had a Mesh Agent, and the one-command installer correctly stopped with EXISTING_AGENT_REQUIRES_REVIEW. A reviewed native direct-device grant made that existing DEV-02 agent available to jmkamran3@gmail.com without replacing its service or granting access to the Linux device or entire pilot group. This was adoption of an existing agent, not a fresh installer acceptance test.

JAM's fresh native installation, correct Google ownership, online device visibility, actual CMD/PowerShell commands and repeat-install idempotency are accepted as recorded above. An uninterrupted run of the final one-command installer on a clean Windows target, controlled network recovery, host reboot, upgrade and full rollback remain pending. The earlier DEV-02 test adopted its existing agent; JAM was later explicitly selected by the user. JAM browser/native-session QA, application UAT and the remaining operational gates in section 11 remain separate.

## 18. AR branding and direct Windows AD transition - 2026-12-16

### Verified live branding

The public login, connection and approval pages use the AR mark, with the same public PNG available for connection metadata and favicons. The gateway MCP serverInfo advertises that icon. The website logo was visually verified in a real browser after deployment. A custom icon saved in ChatGPT's own app-management UI remains a separate setting and has not been verified changed.

The reviewed branding revision deployed on Linux is a69d279479e2cc6703b2986acb2f70d8096571e3. Its logo SHA256 is e98f4d8be54ac26a28e78f908825ab1eb64a6daab507bce14ac0cc4fb8a5454e. Public health, login, connection page and the exact PNG were verified. Both DEV-02 and JAM remained online under the existing Google account.

ADO pipeline 207 (ABiT-Remote) runs in the existing Linux checkout as jimran@abitcons.com. Run 11224 passed its focused tests (271 passed, one platform skip, zero failures) and restarted only the gateway. The pipeline subsequently reported failure because its service-definition fingerprint included changing ExecStart process metadata. Independent reconciliation verified the actual static unit, private configuration/key/native hashes, unchanged Mesh/tunnel/Linux-agent processes, changed gateway process and public postconditions. The run must not be represented as successful. The private reconciliation receipt is ar-branding-reconciliation-11224-a69d279479e2.json; static fingerprinting was corrected separately in 359a18c without a further deployment or restart.

### Company identity model

The requested provider is the existing on-premises Windows Active Directory. Microsoft 365 or Entra administrator access is not required by this path. Users enter their full company UPN (for example jam.kamran@abitcons.com or jamal.nasir@abitcons.com) and their Windows domain password on the HTTPS ABiT login page. Passwords are not accepted through chat and are not stored as connector credentials.

Each authenticated AD user has a native identity based on the verified directory domain SID and immutable user SID. Email/UPN is a display and sign-in value, never an automatic account-linking or server-permission key. New AD users receive no site-administrator or pre-existing server rights. An individual can enroll a server through the same browser-approved installer and then authorize the central ChatGPT connector under that individual AD identity. Device selection and existing group/device authorization remain enforced for each operation.

A new domain user does not need a separate MCP deployment. The one central connector serves separate user grants. Installed server certificates and Automatic Windows services remain independent of browser sessions and OAuth refresh tokens. Server operation still depends on machine, network and service availability; an interactive desktop additionally requires an appropriate OS session.

The AD candidate preserves the existing rotating persistent OAuth authorization policy. It adds no seven-day renewal fee or monthly tool-credit counter. Directory access checks and resource limits are separate from purchased usage credits.

### Authentication and revocation boundaries

The candidate pins the company realm, domain controller, search base, company UPN suffix, domain SID and permitted directory groups. Authentication uses a fresh Kerberos password exchange and sealed GSSAPI directory queries. Independent service-ticket verification against the host keytab establishes KDC trust. Plain LDAP password binds, cached PAM authentication and certificate-validation bypasses are not used.

The application continues to run as the existing unprivileged service user. A separately reviewed, root-owned local socket helper performs only fixed host-keytab verification and bounded directory status/UPN lookups. The keytab remains root-private. Helper/source/unit hashes, socket peer identity, process deadlines, private credential-cache cleanup and exact response framing are verified before AD login is enabled.

The existing domain locks an account after four incorrect credentials within its fifteen-minute observation window. The AD adapter therefore requires a shared durable per-SID budget before any password exchange: at most two attempts in a rolling fifteen-minute window, including concurrent attempts. Exact company UPN resolution prevents alternate names from multiplying the same account's budget. Normal authorized commands, cookie access and OAuth refresh do not consume password-attempt slots. This limit reduces attempts originating through ABiT; it cannot prevent unrelated clients from locking the same domain account.

Online directory authorization is positively cached for at most 300 seconds. Disabled, locked, expired or no-longer-authorized accounts lose access when a new check observes the change; a directory outage fails closed after the last positive proof expires. The gateway checks browser routes, authorization-code exchange, access/refresh tokens and individual tools. Console socket lifetimes are capped to that proof, and native sessions are closed on observed loss of authority. Commands already dispatched and purpose-bound in-progress transfers are separate outcomes and are not claimed cancelled automatically.

### Deliberate migration and remaining activation

Direct AD is a prepared source change, not an accepted live login. The user approved the protected helper installation and production AD activation on 2026-12-16. Enabling it still requires the protected helper installation, verification-only ADO evidence for the exact candidate, reviewed private configuration/native changes and an actual private AD sign-in. No Windows password has been tested through the new provider yet.

The connected Linux workspace reports jimran@abitcons.com with sudo:false. It provides no documented administrator installation route. Root installation must use an existing authorized administrator session or the VM/hosting console; do not change SSH, sudo, keytab ACLs or audit policy to obtain that access. Readable SSH configuration disables general password and keyboard-interactive login, so an AD-password SSH command is not a verified handoff route. The user has said they do not know this server's administrator login. The generated administrator command validates the exact reviewed installer bytes before executing them and must be regenerated after any candidate revision.

A temporary, explicit AD/Google transition option permits only already-existing Google identities. It does not provision new Google users or merge accounts by matching email. Keep the existing connection until the corresponding AD identity has authenticated and its specific device access has been verified.

The same temporary migration profile preserves the exact existing local administrator identity user/console/imran for recovery through the existing browser sign-in and native management console, with its existing password, mandatory second-factor policy and unchanged permissions. It does not enable other local users, grant new privileges or authorize a ChatGPT/OAuth connection for the recovery identity. The original password-verified second-factor enrollment flow is available only to a server-held pending enrollment belonging to that exact identity; completing enrollment still requires a fresh password-plus-verification-code sign-in. At this checkpoint imran has no enrolled second factor, and no real-user recovery sign-in has been accepted. Preparation records eligibility and a private credential/factor fingerprint without printing or changing secrets.

The intended first transition is the existing jmkamran3@gmail.com connection to the verified jam.kamran@abitcons.com SID. DEV-02 is currently visible through an individual device grant; JAM is in a separate private pairing group. Transfer only those reviewed rights through an authorized administrative operation after target identity verification, preserving device certificates and identifiers. Do not grant the entire pilot group or infer ownership from an email address. Any ownership update for an already-connected pairing must also preserve its admission/revocation state and the original audit history. No such ownership transfer has been performed at this checkpoint.

The Google transition flag should be retired only after the actual AD login, device visibility, a selected-device read-only command, the new ChatGPT authorization and an explicit administrative handover are accepted. Retiring it must not strand management of an existing server or its access grants. Public AD activation, that account/device migration, the actual ChatGPT icon setting and the remaining installer/reboot/upgrade acceptance in section 17 remain unfinished at this checkpoint.


## Scoped offline DEV-02 access recovery

The existing DEV-02 pilot agent has no receipt from the later one-command
installer. Its device identity, ownership and pilot membership must remain intact.
The reviewed one-time maintenance tool is `scripts/abit-device-access-recovery.mjs`.
It acts as the real local service operator; it never impersonates an account.

The fixed scope adds exactly two reciprocal direct-device links with rights
`131080` (remote control/relay and remote commands), between the existing DEV-02
node and the verified AD identity `jam.kamran@abitcons.com`. Conflicting/existing
grants, AD group grants, changed pilot membership and changed original grants
are refused. Passwords, MFA, site-administrator roles, group links, other nodes,
certificates, private keys and every other logical native field remain unchanged.

### Prepare and approve

Run pipeline 207 with `verifyCurrentAd=true` in current-AD verification-only mode.
Preparation requires exact successful CI commit/run evidence, this tool's tests,
`baseline.provider=ad-with-existing-google-migration`, read-only/non-activation
flags and current protected/native/driver hashes equal to the tested baseline.

Use `--inspect` or `--prepare` with `--expected-commit <commit> --run-id <run>`.
Inspection never constructs a live datastore. Preparation writes only an
exclusive owner-only plan in the existing runtime. Review its exact scope and
SHA-256 and obtain explicit authorization for the grant and brief interruption
of the gateway/native hub before applying it. Do not use password reset, master
cookie keys, global admin promotion, fabricated installer receipts or a new
agent identity as substitutes.

### Mandatory service isolation

The reviewed orchestration must hold an exclusive, nonblocking flock on the
existing `ar-ci.lock` throughout stop/mask/apply/verify/restore. Check that lock
file's private ownership, mode and inode and keep the locking descriptor open
while invoking Node. Preserve the existing lock file. This excludes concurrent
pipeline source promotion and activation.

The two live unit files are under
`/home/jimran@abitcons.com/.config/systemd/user`, ahead of the runtime unit path.
A simple runtime mask is insufficient. Preserve verified original unit bytes,
hashes, ownership, modes and enablement links; stop only
`abit-remote-gateway.service` and `abit-remote-mesh.service`; temporarily place
effective masks at their real unit paths; reload the manager; and verify both
units are masked, inactive/dead, with MainPID zero. Preserve the tunnel and
Linux-agent services. Restore original unit files explicitly afterward:
`unmask` alone does not recover displaced local unit definitions.

Use `XDG_CONFIG_HOME=/home/jimran@abitcons.com/.config`,
`XDG_RUNTIME_DIR=/run/user/722237112` and
`DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/722237112/bus`.
Do not repurpose `HOME` or alter ExecStart/launcher guards. The CLI never
controls services; the reviewed operator orchestration owns isolation and recovery.

### Apply and verify

After isolation, use `--apply` with the same commit/run plus
`--reviewed-plan-sha256 <hash> --approval-reference <approved-reference>`.
The CLI requires the real service operator, a verified active AD session,
no unfinished jobs other than the exact previously approved, fingerprint-bound
audited hold (if present), no known native writer, effective offline masks,
unchanged source/protected state and a fixed exclusive recovery lock across run IDs.
Do not replay, cancel or relabel the held job to pass maintenance.

It records private intent, saves original database bytes, stages a copy through
pinned NeDB 4.1.2, and proves the entire logical snapshot differs only in the two
link values. Unsupported/TTL indexes are rejected. It rechecks source, masks,
processes, original/candidate bytes, protected state and lock ownership before
atomic publication. Receipt output is bounded and never contains secrets.

After `committed_verified`, run `--verify` in a fresh process while services remain
isolated. Require `device_access_verified` against the original backup and receipt.
Then restore the exact original units, reload/start only those two services,
verify public health and unchanged other-service identities, refresh the real
AD dashboard and run one harmless device command under that account.

On uncertainty, do not replay or restore a whole database automatically.
`--reconcile` is read-only: it can prove unchanged original bytes even if failure
preceded receipt/backup creation, or prove candidate bytes using the full backup.
It always requires operator review and never upgrades uncertainty into success.
Keep the global nonce lock, receipts, backup and staging evidence private.
This operation changes direct access only; do not claim ownership was transferred.

### Verified acceptance checkpoint — 17 December 2026

The earlier pre-activation checkpoint above is historical. AD activation completed in ADO run 11242 at cbb2137b2abb471522988541f13197c8bc441340 (466 passed, zero failed, two expected skips). The real jam.kamran@abitcons.com browser login was accepted. JAM's native access and two gateway ownership records were handed over with preserved history; its AD-owned hostname job a4d0d38b-2806-4605-910e-3038c599a306 completed with exit code 0 and output jam.

DEV-02 remains online under its original native identity, with AD device access still pending. The scoped recovery implementation in this section has been statically reviewed; exact-commit CI and explicit live execution approval are required before applying it. The existing ChatGPT connector still uses its Google account; AD connector authorization and its displayed app icon remain to be accepted separately.

## Linux self-service onboarding candidate

The existing Windows installer and AD account model remain unchanged. The candidate adds a separate Linux x86_64 command to /connect and /install/linux.sh, served only when the pinned legacy-1.2.6 ELF is verified. Both platforms use the same browser-approved, short-lived device-code flow and exact certificate-bound native admission; the Linux package cannot redeem the Windows binary or vice versa.

Run the Linux command on an authorized Linux x86_64 systemd host as the intended non-root account, with Python 3, curl, procps and official Node.js >=22.13. The administrator must enable lingering for that account before onboarding. Linux shell/file permissions are those of the selected account; root and Linux graphical desktop are not part of this self-service candidate. No inbound port or separate MCP server is required. The agent is enabled as a user service after exact online identity proof. Existing/uncertain installations are held for review rather than overwritten; private state is retained. Verify-only CI and a fresh dedicated Linux acceptance host are required before claiming end-to-end support. Activation requires separate production approval.

Rollback: restore the previously reviewed gateway revision with the established protected release process. Do not delete existing native identities, grants or admission state; stop only the newly installed user unit if its own authorized enrollment is rolled back.

## Remembered browser sign-in (2027-01-01 candidate)

The company account field is intentionally blank (no sample username in the input). Browser-managed autofill remains available when the user has explicitly saved credentials. The unchecked setting preserves the normal bounded sign-in; the checked setting creates a revocable remembered browser session. This is not a device pairing, permission grant or new OAuth client.

For Windows directory users the gateway does not impose an absolute dashboard expiry on opted-in sessions. Browser cookie lifetime is bounded by the browser and renewed on normal use. A bounded background check revalidates the immutable AD identity and its existing MeshCentral session, and accepts replacement cookies only when the actual provider supplies them and confirms the same native identity. A provider refusal or directory revocation closes that session. No Windows password is retained or replayed.

For approved ERP password users, the ERP-issued SID is verified against the actual provider principal and enabled roster profile before each renewal of the gateway proof. Remembered records contain only the hash of the browser session key and authenticated-encrypted provider/CSRF state in the existing gateway auth database; a gateway restart requires fresh ERP verification before use. The timer renews before local proof expiry and stops on provider denial; transient errors never permit an unverified action. An expired or revoked **upstream** credential cannot be recreated without a legitimate provider authentication flow. No ERP password is stored or replayed. Attended support retains its own independent consent/expiry controls. Rollback uses the exact current live release and leaves all existing identities and private runtime state intact.

Acceptance must include native browser sign-in (blank field, unchecked default, checked login), automatic renewal against both actual providers and account-switch/logout/revocation, unchanged existing device access, and rollback/health. Synthetic fixtures do not substitute for actual provider acceptance.
