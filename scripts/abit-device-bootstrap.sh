#!/usr/bin/env bash
# Default: validate only. --install explicitly invokes the upstream native installer.
# Source: https://github.com/Ylianst/MeshCentral/blob/master/agents/meshinstall-linux.sh
# Authenticated exports: /console/meshagents?id=<architecture-id>
#                       /console/meshsettings?id=<device-group-id>
# Obtain both SHA-384 records independently from the approved administrator package.
# No cookies, passwords or enrollment identifiers are printed or sent as CLI arguments.
set -euo pipefail
umask 077
agent_path=''
settings_path=''
agent_hash=''
settings_hash=''
public_url=''
activate=0
usage() {
  printf '%s\n' 'Usage: bash scripts/abit-device-bootstrap.sh --agent RAW_NATIVE_BINARY --settings GROUP_MSH --sha384 TRUSTED_BINARY_SHA384 --settings-sha384 TRUSTED_SETTINGS_SHA384 --public-url https://mcp.abit.ai [--install]'
  printf '%s\n' 'Default mode validates only. Installation requires an authorized root session and a device with no existing Mesh agent.'
}
fail() { printf '%s\n' "$1" >&2; exit 1; }
while [ "$#" -gt 0 ]; do
  case "$1" in
    --agent|--settings|--sha384|--settings-sha384|--public-url)
      [ "$#" -ge 2 ] || fail 'Missing option value.'
      case "$1" in
        --agent) agent_path="$2" ;;
        --settings) settings_path="$2" ;;
        --sha384) agent_hash="$2" ;;
        --settings-sha384) settings_hash="$2" ;;
        --public-url) public_url="$2" ;;
      esac
      shift 2 ;;
    --install) activate=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) fail 'Unknown bootstrap option.' ;;
  esac
done
[ -n "$agent_path" ] && [ -n "$settings_path" ] && [ -n "$agent_hash" ] && [ -n "$settings_hash" ] && [ -n "$public_url" ] || { usage >&2; exit 1; }
[ "$(uname -s)" = Linux ] || fail 'Use this helper only on a Linux device.'
for executable in node realpath sha384sum install cp od uname; do
  command -v "$executable" >/dev/null || fail 'A required local prerequisite is unavailable.'
done
[[ "$agent_hash" =~ ^[0-9A-Fa-f]{96}$ ]] && [[ "$settings_hash" =~ ^[0-9A-Fa-f]{96}$ ]] || fail 'Both approved SHA-384 records are required.'
[ -f "$agent_path" ] && [ ! -L "$agent_path" ] && [ -f "$settings_path" ] && [ ! -L "$settings_path" ] || fail 'Package inputs must be regular local files, not symbolic links.'
agent_path="$(realpath -e -- "$agent_path")"
settings_path="$(realpath -e -- "$settings_path")"
agent_hash="$(printf '%s' "$agent_hash" | tr 'A-F' 'a-f')"
settings_hash="$(printf '%s' "$settings_hash" | tr 'A-F' 'a-f')"
verify_hash() {
  local actual
  actual="$(sha384sum -- "$1" | cut -d ' ' -f 1)"
  [ "$actual" = "$2" ] || fail 'The package hash does not match the approved record.'
}
verify_hash "$agent_path" "$agent_hash"
verify_hash "$settings_path" "$settings_hash"
node_path="$(command -v node)"
service_name="$("$node_path" --input-type=module - "$public_url" "$settings_path" "$agent_path" <<'NODE'
import { readFileSync, openSync, readSync, closeSync, statSync } from 'node:fs';
function stop(message) { console.error(message); process.exit(1); }
const [major, minor] = process.versions.node.split('.').map(Number);
if (major < 22 || (major === 22 && minor < 13)) stop('Install official Node22.13+ (tested Node24 family) before enabling ABiT device tools.');
const [originValue, settingsPath, agentPath] = process.argv.slice(2);
let origin; try { origin = new URL(originValue); } catch { stop('Public URL is invalid.'); }
if (origin.protocol !== 'https:' || origin.username || origin.password || origin.pathname !== '/' || origin.search || origin.hash) stop('Public URL must be the approved bare HTTPS origin.');
if (statSync(settingsPath).size > 131072) stop('Enrollment settings exceed the accepted size.');
const settings = new Map();
for (const line of readFileSync(settingsPath, 'utf8').split(/\r?\n/)) {
  const i = line.indexOf('=');
  if (i <= 0) continue;
  const key = line.slice(0, i).trim().toLowerCase();
  if (settings.has(key)) stop('Duplicate enrollment settings are not accepted.');
  settings.set(key, line.slice(i + 1).trim());
}
if (!/^0x[0-9a-f]{96}$/i.test(settings.get('meshid') || '') || !/^[0-9a-f]{96}$/i.test(settings.get('serverid') || '')) stop('Enrollment settings are missing valid Mesh group or server identity fields.');
let target; try { target = new URL(settings.get('meshserver')); } catch { stop('The native agent connection URL is invalid.'); }
if (target.protocol !== 'wss:' || target.hostname !== origin.hostname || target.port !== origin.port || target.pathname !== '/console/agent.ashx' || target.username || target.password || target.search || target.hash) stop('Enrollment settings do not match the approved public native agent route.');
const header = Buffer.alloc(20), fd = openSync(agentPath, 'r');
try { readSync(fd, header, 0, 20, 0); } finally { closeSync(fd); }
if (header.subarray(0, 4).toString('hex') !== '7f454c46' || header[5] !== 1) stop('Choose the supported Linux ELF native agent binary.');
const expectedMachine = { x64: 62, arm64: 183, arm: 40, ia32: 3 }[process.arch];
if (!expectedMachine || header.readUInt16LE(18) !== expectedMachine) stop('The native binary architecture does not match the installed Node architecture.');
const service = settings.get('meshservicename') || 'meshagent';
if (!/^[A-Za-z0-9_-]{1,80}$/.test(service)) stop('Unsupported native service name.');
process.stdout.write(service);
NODE
)" || fail 'Local enrollment validation failed.'
for existing in "/etc/systemd/system/$service_name.service" "/lib/systemd/system/$service_name.service" "/usr/lib/systemd/system/$service_name.service" "/etc/init.d/$service_name" /usr/local/mesh_services; do
  [ ! -e "$existing" ] || fail 'An existing Mesh agent installation was found. Use a reviewed migration or upgrade.'
done
if [ "$activate" -eq 0 ]; then
  printf '%s\n' 'Validated local agent and enrollment hashes, target route, architecture and Node prerequisite.'
  printf '%s\n' 'Activation: not performed. Review permissions and use --install explicitly.'
  exit 0
fi
[ "$(id -u)" -eq 0 ] || fail 'Installation requires an authorized root session.'
command -v systemctl >/dev/null || fail 'This candidate installer requires systemd; other init systems need a separate verified procedure.'
stage=/var/lib/abit-remote-bootstrap
[ ! -e "$stage" ] || fail 'Private staging already exists. Review its previous outcome before another installation.'
install -d -m 700 -o root -g root -- "$stage"
cp -- "$agent_path" "$stage/meshagent"
cp -- "$settings_path" "$stage/meshagent.msh"
chmod 700 "$stage/meshagent"
chmod 600 "$stage/meshagent.msh"
verify_hash "$stage/meshagent" "$agent_hash"
verify_hash "$stage/meshagent.msh" "$settings_hash"
if ! (cd "$stage" && ./meshagent -fullinstall --copy-msh=1 >install.log 2>&1); then
  fail 'The native installer failed. Inspect the private installation log; do not retry an uncertain installation automatically.'
fi
systemctl is-active --quiet "$service_name" || fail 'Installer returned, but its running systemd service was not confirmed. Inspect before retrying.'
printf '%s\n' 'Native service installed and running. Dashboard account/group/hostname and Node service PATH verification remain pending.'
printf '%s\n' 'Private installation log: /var/lib/abit-remote-bootstrap/install.log'
