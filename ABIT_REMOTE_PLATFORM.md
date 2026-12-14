# ABiT Remote Platform — Product, Release and Acceptance Specification

Status: source candidate and private pilots; production publication is pending.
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

This candidate extends the existing repository on feature/abit-remote-platform.
The new gateway entry is src/abit-remote-platform.mjs; the existing src/server.js is not replaced.
Existing deployed connectors and unrelated working-tree changes remain outside the candidate.
Use private ports 3895 for the gateway, 3896 for the Mesh browser listener and 3897 for native agents.
Verify that these ports and the target hostname are available on the chosen release host.
Keep the existing connector available during an approved pilot and retain a documented rollback.
Private runtime state, enrollment settings, auth keys, test credentials and deployment environment files are not source artifacts.
A DNS record or an HTTP response alone does not prove that this candidate has been published.

## 3. Built versus verified

| Capability | Recorded evidence | Still required |
| --- | --- | --- |
| Gateway | src/abit-remote-platform.mjs; version0.1.0-preview; real OAuth-to-native-agent end-to-end pilot passed all ten phases | Public route and actual ChatGPT acceptance. |
| Account/OAuth | SDK provider, durable encrypted sessions/grants; loopback HTTP tests plus real Mesh account login, PKCE, consent and MCP exchange | Real ChatGPT registration/consent/refresh/revocation. |
| Dashboard | Devices/Jobs/Audit; 8 Playwright tests with mocked APIs; real delegated account dashboard and console HTTP200 passed | Public browser journeys and MFA enrollment. |
| Mesh foundation | MeshCentral1.3.2; strict-CA private Windows foreground-agent pilot | Persistent Windows/Linux installation and external TLS route. |
| Device rights/files | Three account logins, group separation, shell, list/read, binary and empty upload/readback passed | Full OS/version coverage and service identity checks. |
| Managed browser | Target Chromium fixtures passed through the native agent; scoped sessions and screenshots | Public connector acceptance and client application UAT. |
| Native desktop prototype | Console identity, permissions and native relay connected; zero image frames in foreground SYSTEM Session 0 | Service-mode capture and input verification; disabled by default. |
| Installer candidate | Config generation, private ACL/env/overwrite checks; Windows synthetic validation; both script syntax checks | Actual installer, reboot, upgrade and rollback tests. |
| Public platform | Not deployed | Production approval and all applicable gates below. |

The foreground-agent pilot cleaned up its processes and installed no service.
Native desktop screenshots/input, Session0 limitations and Linux native-agent behavior are separate gates.
Implementation, mock tests, private integration and production verification are distinct statuses.

## 4. Architecture and boundaries

Selected pilot foundation: Apache-2.0 MeshCentral plus ABiT MCP gateway, durable job store and Playwright/native adapters.
Retain upstream notices and review component licenses; adoption remains contingent on production acceptance.
Gateway owns dashboard sessions/OAuth and routes only devices authorized by Mesh for that authenticated account.
Mesh owns device transport, native agent identity, console sessions, group grants and native relay authentication.
A dedicated native listener separates agent traffic from signed-in browser console traffic.
Device requests carry explicit device IDs; no global last-selected device may redirect concurrent chats.
Full shell rights expose everything the selected OS identity can access; labels and path hints are not a sandbox.
Restricted roles require structured operations plus actual OS/process/network enforcement.
Device code pairing with expiring approval is not implemented by the present Mesh package-download flow.
A reviewed installer scoped to an approved device group is the current enrollment mechanism.

## 5. Generate an inactive release candidate

Requirements: locked dependencies installed, hub Node22.21.1+; Node24.15.0 is the observed Windows test runtime.
Installed candidate dependencies include SDK1.32.2, Zod4.6.7, Express5.2.1, ws8.23.2, MeshCentral1.3.2 and Playwright1.66.0.
The exact lock includes reviewed security overrides. The complete resolved-tree audit reports zero known vulnerabilities at the recorded candidate check.
Mesh startup is hash-verified and patched to refuse runtime dependency installation; its Windows helper is pinned to node-windows1.0.0-beta.8.
Install from the lock in the existing repository (use --omit=optional on Linux):

    npm ci --ignore-scripts
    node scripts/abit-mesh-security-patch.mjs --apply
    node scripts/abit-mesh-security-patch.mjs --check

Generate a private release plan:

    node scripts/abit-remote-configure.mjs --public-url https://mcp.abit.ai
    node scripts/abit-remote-configure.mjs --public-url https://mcp.abit.ai --write

The first command validates a plan; the second writes only ignored .runtime/abit-remote-release files.
It creates config.json, gateway.env, release-manifest.json and OPERATIONS.md with private permissions.
It never starts services, creates accounts, downloads agents, publishes a route or changes existing connectors.
It refuses nonempty output directories, path escapes, port collisions and wildcard/placeholder callbacks.
Without --oauth-redirect copied from the actual ChatGPT management page, OAuth registration remains deny-all.
Review the generated files under the intended service identity before any activation.
Do not print session keys, enrollment settings, token-bearing URLs, cookies or private configuration in tickets/logs.

## 6. Identities, accounts and MFA

Use dedicated service identities for gateway and Mesh; local administrator/root access is unnecessary for those server processes.
Generate private storage as the intended identity. Windows ACLs admit that identity, SYSTEM and Administrators; POSIX storage is owner-only.
Changing identity requires a deliberate ACL/ownership migration, never a broad Everyone/world grant.
Keep listeners loopback and the public route disabled during initial Mesh administrator bootstrap.
Temporarily enable console.newAccounts only for this private bootstrap; create the first administrator, then restore false.
Use the private Mesh UI to finish MFA enrollment before ABiT login; the first Mesh account is privileged.
The candidate requires MFA and has no skip2factor exception for the adapter/proxy loopback address.
Create named operator accounts, groups and device rights; avoid shared administrator credentials.
ABiT login verifies Mesh userinfo, displays the account and obtains explicit AI-client consent.
Dashboard sign-out, OAuth grant revocation and device revocation are separate operations; test each.
A valid ABiT refresh token cannot repair an expired/revoked upstream Mesh login session; reauthentication must be clear.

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
Only explicit -Install / --install invokes upstream -fullinstall --copy-msh=1; this has not been executed by these helper checks.
Helpers verify the public wss host/path, server/group fields, package hashes and Node22.13+; Linux checks ELF architecture.
Existing Mesh installations are refused. Use a separately reviewed migration/upgrade rather than overwriting device identity.
Native full-install creates a privileged SYSTEM/root device service; authorize the target and capability scope first.
Linux helper currently requires systemd. Other init systems and unsupported architectures remain separate procedures.
After installation verify dashboard hostname, group/account, actual service identity, Node service PATH and reconnect after reboot.
Managed browser/helper prerequisites and interactive-session availability are verified separately from an online agent.

## 8. Public TLS, tunnel and native routes

Candidate listeners: gateway127.0.0.1:3895, Mesh web127.0.0.1:3896, Mesh native127.0.0.1:3897.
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
AMT/APF/MQTT are outside this candidate. No blanket unauthenticated /console proxy is permitted.
Disable caching and browser-only login challenges on native/OAuth/MCP routes; proxy idle timeout must exceed keepalive.
Test 600-second-or-greater WebSocket idle settings on the actual edge; CDN certificate consistency is an explicit gate.
Dashboard CSP permits its inline stylesheet/self-hosted script; do not impose that policy indiscriminately on Mesh pages.

## 9. ChatGPT connector and callback policy

Connect the actual HTTPS /mcp resource after public/staging discovery and routing have passed verification.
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

## 10. Jobs, browser and native-session correctness

Persist central acceptance before dispatch and device receipts before effects; bind request ID, device, operation hash and deadline.
Actual states include queued, running, completed, failed, timed_out, cancel_requested, cancelled, rejected, expired and outcome_unknown.
Duplicate delivery must reuse the existing receipt; a lost response is an uncertain outcome requiring reconciliation.
Never retry uncertain SAP posts, deployments or service mutations automatically; retain request identity across disconnects.
Cancellation is a request until observed; record output limits, exit status, times and whether output was truncated.
Windows background services are separate from interactive user desktops; Session0 alone is not native UI availability.
Identify and serialize the authorized user/session/window; locked, UAC or disconnected states must be reported without retargeting.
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
Keep optional dependencies enabled on Windows; use npm ci --omit=optional --ignore-scripts on Linux. Apply the asserted security patch after every clean install.
The start:mesh launcher verifies the Node minimum, exact platform dependencies and approved upstream patch before startup. Runtime dependency installation fails closed.

## 15. Recorded private pilot evidence

The full Windows integration used a real verified Mesh native agent and ordinary operator account. Its ten phases passed: OAuth/PKCE, device grants, selected-host shell and duplicate-request idempotency, large-file creation/backup/replacement/stale-hash denial, observed child cancellation, cross-user job denial, browser installation/health, target-local browser fill/click/screenshot, authenticated native console HTTP200, and the real-account dashboard. Cleanup confirmed the pilot processes stopped.

That pilot does not verify native desktop image/input, persistent service installation, public TLS routing, a live ChatGPT connection, or production publication. The later ingress changes have separate HTTP regression coverage.

### Verification record

The focused run covered 136 tests: 120 non-envelope component checks passed, 13 of 14 command-envelope checks passed, and two opt-in native suites were skipped. The one failure exposed a real torn-heartbeat JSON race. A concurrent-reader test reproduced it; the shared inline/staged worker now publishes heartbeat files atomically. The complete affected envelope suite was then rerun: 14/14 passed, including 2,935 concurrent reads, terminal cancellation and confirmed child cleanup. This gives 134 verified component checks across the original run and the affected-suite rerun; the entire default command was not rerun after that narrow fix.

The real Windows OAuth-to-agent integration separately passed all ten phases. The final ingress HTTP regressions passed 8/8. The resolved dependency audit reported zero known vulnerabilities. Native desktop driver unit tests use fixtures; real desktop image/input remains explicitly unverified and disabled.
