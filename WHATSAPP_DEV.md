# ABiT Remote WhatsApp AI Agent · DEV review

Use a dedicated local development runtime and a synthetic fixture. No deployment or messaging step exists in pipeline 223. The packaged extension is an unpacked Manifest V3 build. Never use the QA manifest with a real account.

## Reproduce the isolated test

Queue Azure pipeline 223 on feature/whatsapp-ai-agent at the current clean commit of the existing checkout. Its job runs the Node test suite and publishes WhatsApp-DEV/ABiT-WhatsApp-DEV.zip only after success. The end-to-end test uses a temporary Chrome profile, a loopback chat fixture, the verified DEV-02 ChatGPT Handoff module, simulated automatic responses and a mock ERP transport. It substitutes a loopback host permission for the manual toolbar grant. It tests the actual extension worker, portal UI, API routes and receipt handling. It cannot prove the current WhatsApp Web DOM or remote provider credentials.

## Local DEV configuration

Use an independent local runtime with existing ABiT authentication and an authorized test device. Keep the default deployment disabled. Configure the following through the DEV process environment only. Do not commit secrets or place them in the browser.

| Setting | Required value |
| --- | --- |
| NODE_ENV, ABIT_WA_DEV | development, 1 |
| ABIT_BIND_HOST, ABIT_PORT | 127.0.0.1, 43895 |
| ABIT_PUBLIC_URL | http://127.0.0.1:43895 |
| ABIT_RUNTIME_DIR | Dedicated private DEV runtime outside the checkout |
| ABIT_WA_OWNER, ABIT_WA_DEVICE | Exact authorized user ID and device ID |
| ABIT_WA_ACCOUNT | Opaque identifier for one approved test profile |
| ABIT_WA_CHAT, ABIT_WA_SENDERS | One exact chat JID and comma-separated approved sender JIDs |
| ABIT_WA_EXTENSION | Installed unpacked extension ID from Chrome |
| ABIT_WA_HANDOFF_MODULE | Absolute path to DEV-02 ABIT_DEV_AGENT/src/chatgpt-handoff.js or the byte-identical CommonJS copy .runtime/wa-handoff.cjs on the Azure runner |
| ABIT_WA_CHATGPT_URL | Optional handoff metadata only. Automated reviews use independent ephemeral CLI sessions, without project history. |
| ABIT_WA_ERP_FILE | Owner-only DEV service configuration in .runtime/wa-erp-dev.json on ABIT-DEV-LINUX. Overrides the ERP environment fields below |
| ABIT_WA_ERP_DEV_ORIGIN | Loopback ERP sandbox or https://dev-<site>.abit.ai |
| ABIT_WA_ERP_DEV_TOKEN, ABIT_WA_PROJECT | DEV key:secret and allowed project ID |

ERPNext DEV needs a unique custom_abit_event_id field on Task and permission to read and create only the approved test tasks. Disable ERP notifications and external integrations in that sandbox. Keep all real provider settings unset during synthetic CI.

## Opera layout check before pairing

Load the unpacked Azure extension in Opera. Use the packaged manifest, never the test harness manifest. With no active or pending pairing, click the toolbar icon on WhatsApp Web. The tooltip shows aggregate counts for the mounted sidebar. WAIT means no sidebar, NOID means no exact usable group identifiers, and G followed by a number counts groups with supported unread badges. Counts include all compatible visible rows regardless of authorization. This check neither opens a chat nor grants a dashboard session. It never returns names, identifiers, previews or message text. Only the paired workflow below may submit approved text. Leave ERP credentials unset during Opera compatibility checks.

## Operator workflow

1. Unzip the Azure artifact and load it unpacked in a dedicated DEV Chrome profile. Record its ID in the DEV settings. Use the existing ABiT Remote entry point in the approved DEV runtime only.
2. Open Devices and select Pair selected tab. Within 90 seconds click the extension toolbar button on the authorized tab. The last visible message is the starting cursor. Earlier content is excluded.
3. Keep the portal and approved thread open. A lease lasts 30 minutes. Navigation or loss of the cursor requires pairing again. Pause ends capture. An already submitted provider request may still finish.
4. Each new allowed text is queued automatically. The DEV-02 provider builds the prompt. The Linux gateway uses the ChatGPT-authenticated Codex CLI to submit it over stdin and imports the matching structured response. No browser submit, clipboard, paste or JSON import is required. The pinned private ERP file enables automatic Task creation for actionable issues in the dedicated DEV project. The portal shows the returned receipt. Draft replies remain local. Sidebar review stays local.
5. Pause, close the dedicated DEV runtime and disable ABIT_WA_DEV to roll back. The in-memory inbox and decisions expire on process exit. ERP records persist in the sandbox.

Single-chat mode handles one selected open text thread. Only group review modes open unread chats. No mode sends WhatsApp replies. The account label scopes data and does not authenticate the WhatsApp identity. Use only a dedicated test profile until independent account and device attestation have been verified.

## Automatic review of unread groups

Choose **Auto-review groups** on the DEV dashboard and grant the toolbar access once on a dedicated test tab. This mode opens configured groups in rotation and may mark them read even if verification later fails. It does not send WhatsApp messages. The separate monitor-only flow remains passive.

Each poll checks a mounted sidebar snapshot. A single-use selection connects a verified group ID and count to the active dashboard session. Only incoming plain text from configured senders after an exact English unread divider is accepted. Each group is committed atomically before automatic ChatGPT Handoff. A failed group does not authorize partial submission. The open thread is checked for subsequent incoming text while its last verified message remains mounted. Deduplication uses the group and message ID within the current inbox. DEV task keys also survive repeat runs.

Limits are 30 configured groups, 100 messages per batch, 65,536 UTF-16 units per text, 250,000 per batch and 100 pending reviews. The dashboard shows the latest 30. Sensitive content is escalated locally. Pause ends the pairing. Keep the dashboard active for heartbeats. Re-pair after 30 minutes. A changed badge or fresh pairing allows another attempt. Off-screen unmounted rows, missing IDs, changed layouts, attachments, collapsed text, missing history and other locales are not guaranteed. There is no background WhatsApp API or guarantee of catching messages that arrive during navigation. Do not use for unattended production capture.

## Unopened groups

Use ABIT_WA_GROUPS with a JSON list of up to 30 unique group IDs and unique operator labels, for example
`[{"jid":"20@g.us","label":"Alpha"},{"jid":"21@g.us","label":"Beta"}]`.
Choose **Monitor unopened groups**, then click the extension on the dedicated WhatsApp Web tab. This separate pairing mode reads displayed unread badges only. It needs no active conversation, API keys or ERP token. Keep the DEV portal and selected tab open. The original single-chat settings remain required.

The list refreshes every 2.5 seconds while Chrome schedules the portal. A matching group ID takes precedence. Name-only matches are explicitly unverified. Ambiguous, unmounted, unsupported badges and rows without badges never imply zero unread. The monitor does not click, scroll, read previews, trigger AI reviews or create tasks. Change counts cover observed badge transitions within a pairing, not an exact message count. Pause or session expiry clears the view. A signed-in compatibility pass is still necessary for every supported WhatsApp Web layout and locale.

Azure parameter connectivity=true adds anonymous network observations. Check the individual log statuses. A successful pipeline alone does not prove authentication.

## Confirmed unread text review

The monitor remains passive. A separate **Open and review** button appears only for an exact configured group identity with an unread count between 1 and 100. It requires a fresh operator confirmation because opening a WhatsApp thread may mark messages read. Do not use this on unapproved groups. Name-only matches remain badges only.

The extension rechecks the visible row and count, then opens the confirmed thread and requires a matching English unread divider, the exact number of mounted messages and approved sender and group identities on every message. Ambiguous, unsupported, oversized or partially mounted batches are withheld. This covers plain text and does not retrieve files, audio, historical pages or hidden application data. Bodies are displayed transiently in the local dashboard only. Pause, session expiry, pairing again or Clear review removes the display. This flow has no provider call or reply action.


## Dependency and DEV receipt

The module comes from DEV-02 ABIT_DEV_AGENT revision 1d87596. Its SHA-256 is 4ce2a0240116d553e9cde8eb17f0a93ab2e8ffbed65ab20737f45a1cf7ba2ffd. Stage the unmodified file with its original bytes at the runtime location before using a different runner. The wrapper disables server clipboard and browser launches, verifies the local receipt and removes the transient prompt file immediately. No model API key is used.

The DEV runner requires /usr/local/bin/codex with an existing ChatGPT sign-in under its own user. Version 0.180.0 was used. The transport runs in a temporary working directory with read-only sandbox, disabled web search, shell, apps and plugins. It enforces a 90-second deadline, a strict response schema and the exact request ID. The queue processes up to 30 pending messages in order. Pause, session end or a missing heartbeat abort pending reviews. Failures are flagged and never trigger a blind task retry.

Set chatGPTCheck alone to verify a single synthetic review. Set both chatGPTCheck and erpDevCheck to exercise the extension, dashboard, actual ChatGPT model and a scoped DEV task using synthetic text. Stable event keys allow the same QA task to be used in repeat runs. The standard regression tests use simulated transports.

The optional erpDevCheck parameter verifies the private DEV account against loopback port 18089, checks cross-owner isolation and reuses the same synthetic QA event in PROJ-0001. The account has owner-scoped Task read/create. Its role grants no edit, delete, export or share. Never copy the token to a different site. To retire this integration, disable the DEV user, revoke its API access and disable the feature. Preserve QA evidence.
