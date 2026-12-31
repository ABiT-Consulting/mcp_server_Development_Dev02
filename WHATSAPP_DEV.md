# ABiT Remote WhatsApp AI Agent · DEV review

Use a dedicated local development runtime and a synthetic fixture. No deployment or messaging step exists in pipeline 223. The packaged extension is an unpacked Manifest V3 build. Never use the QA manifest with a real account.

## Reproduce the isolated test

Queue Azure pipeline 223 on feature/whatsapp-ai-agent at the current clean commit of the existing checkout. Its job runs the Node test suite and publishes WhatsApp-DEV/ABiT-WhatsApp-DEV.zip only after success. The end-to-end test uses a temporary Chrome profile, a loopback chat fixture and mock provider transports. It substitutes a loopback host permission for the manual toolbar grant. It tests the actual extension worker, portal UI, API routes and receipt handling. It cannot prove the current WhatsApp Web DOM or remote provider credentials.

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
| ABIT_WA_OPENAI_KEY, ABIT_WA_MODEL | Restricted DEV key and Responses model with structured outputs |
| ABIT_WA_ERP_DEV_ORIGIN | Loopback ERP sandbox or https://dev-<site>.abit.ai |
| ABIT_WA_ERP_DEV_TOKEN, ABIT_WA_PROJECT | DEV key:secret and allowed project ID |

ERPNext DEV needs a unique custom_abit_event_id field on Task and permission to read and create only the approved test tasks. Disable ERP notifications and external integrations in that sandbox. Keep all real provider settings unset during synthetic CI.

## Operator workflow

1. Unzip the Azure artifact and load it unpacked in a dedicated DEV Chrome profile. Record its ID in the DEV settings. Use the existing ABiT Remote entry point in the approved DEV runtime only.
2. Open Devices and select Pair selected tab. Within 90 seconds click the extension toolbar button on the authorized tab. The last visible message is the starting cursor. Earlier content is excluded.
3. Keep the portal and approved thread open. A lease lasts 30 minutes. Navigation or loss of the cursor requires pairing again. Pause ends capture. An already submitted provider request may still finish.
4. Review with OpenAI submits the selected text to the configured provider. Optional automatic review requires explicit confirmation for each pairing and only processes new arrivals. Treat drafts as suggestions. Create DEV task requires operator confirmation and a matching ERP receipt. An uncertain outcome should be reconciled by lookup. There is no send action.
5. Pause, close the dedicated DEV runtime and disable ABIT_WA_DEV to roll back. The in-memory inbox and decisions expire on process exit. ERP records persist in the sandbox.

This version handles one selected open text thread. It does not open unread chats, infer account ownership from a display name, run an unattended browser, or send messages. The account label scopes data and does not authenticate the WhatsApp identity. Use only a dedicated test profile until independent account and device attestation have been verified.

## Unopened groups

Use ABIT_WA_GROUPS with a JSON list of up to 30 unique group IDs and unique operator labels, for example
`[{"jid":"20@g.us","label":"Alpha"},{"jid":"21@g.us","label":"Beta"}]`.
Choose **Monitor unopened groups**, then click the extension on the dedicated WhatsApp Web tab. This separate pairing mode reads displayed unread badges only. It needs no active conversation, API keys or ERP token. Keep the DEV portal and selected tab open. The original single-chat settings remain required.

The list refreshes every 2.5 seconds while Chrome schedules the portal. A matching group ID takes precedence. Name-only matches are explicitly unverified. Ambiguous, unmounted, unsupported badges and rows without badges never imply zero unread. The monitor does not click, scroll, read previews, trigger AI reviews or create tasks. Change counts cover observed badge transitions within a pairing, not an exact message count. Pause or session expiry clears the view. A signed-in compatibility pass is still necessary for every supported WhatsApp Web layout and locale.

Azure parameter connectivity=true adds anonymous network observations. Check the individual log statuses. A successful pipeline alone does not prove authentication.

## Confirmed unread text review

The monitor remains passive. A separate **Open and review** button appears only for an exact configured group identity with an unread count between 1 and 100. It requires a fresh operator confirmation because opening a WhatsApp thread may mark messages read. Do not use this on unapproved groups. Name-only matches remain badges only.

The extension rechecks the visible row and count, then opens the confirmed thread and requires a matching English unread divider, the exact number of mounted messages and approved sender and group identities on every message. Ambiguous, unsupported, oversized or partially mounted batches are withheld. This covers plain text and does not retrieve files, audio, historical pages or hidden application data. Bodies are displayed transiently in the local dashboard only. Pause, session expiry, pairing again or Clear review removes the display. This flow has no provider call or reply action.
