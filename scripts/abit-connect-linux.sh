#!/usr/bin/env bash
# Interactive, browser-approved ABiT Remote Linux x86_64 user-service installer.
set -eu
umask 077
command -v python3 >/dev/null || { echo 'Install Python 3 first.' >&2; exit 1; }
exec python3 - "$@" <<'PYTHON'
import base64
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import urllib.error

PUBLIC_ORIGIN = 'https://mcp.abit.ai'
AGENT_SHA384 = '1bf04d9ced5c4be006d1ed714da04048d26e8f3ffdd02f39b69a73b6d73da98682dda7401ef33f04c621549aff6c3a28'
AGENT_SIZE = 3757520
UNIT = 'abit-remote-agent.service'
ORIGIN = urllib.parse.urlsplit(PUBLIC_ORIGIN)
class InstallError(Exception): pass
def require(ok, message):
    if not ok: raise InstallError(message)
def run(args, timeout=15, cwd=None, check=True):
    out = subprocess.run(args, cwd=cwd, timeout=timeout, capture_output=True, text=True)
    if check: require(out.returncode == 0, 'Local prerequisite or service command failed: ' + pathlib.Path(args[0]).name)
    return out
def digest(data):
    return hashlib.sha384(data).hexdigest()
def mesh_id(hex_value, kind):
    return kind + '/console/' + base64.b64encode(bytes.fromhex(hex_value)).decode().replace('+','@').replace('/','$')
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise InstallError('Unexpected redirect from pairing server.')
opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
def request(route, payload=None, token=None, limit=65536):
    require(route.startswith('/pair/device/'), 'Invalid pairing route.')
    headers = {'Accept':'application/json'}
    if token: headers['Authorization'] = 'Bearer ' + token
    if payload is not None:
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(PUBLIC_ORIGIN+route, data=None if payload is None else json.dumps(payload).encode(), headers=headers)
    try:
        with opener.open(req, timeout=20) as response:
            b = response.read(limit+1)
            require(len(b)<=limit, 'Pairing response exceeds its size limit.')
            return b if route.startswith('/pair/device/agent?') else json.loads(b)
    except urllib.error.HTTPError as error:
        raise InstallError('Pairing server refused the request (HTTP %s); review before retrying.' % error.code) from None
def private_dir(p):
    require(p.is_dir() and not p.is_symlink() and p.resolve()==p and p.stat().st_uid==os.getuid() and not p.stat().st_mode & 0o022, 'Unsafe directory: '+str(p))
def write_new(path, data, mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as f: f.write(data)
def verify_settings(package):
    raw=base64.b64decode(package['settingsBase64'],validate=True)
    require(100<=len(raw)<=131072 and digest(raw)==package['settingsSha384'], 'Enrollment settings hash mismatch.')
    fields={}
    for line in raw.decode().splitlines():
        if not line: continue
        key, sep, value = line.partition('=')
        require(sep and key not in fields and key in {'MeshName','MeshType','MeshID','ServerID','MeshServer','ignoreProxyFile','webSocketMaskOverride','translation'},'Unexpected enrollment settings.')
        fields[key]=value
    require(fields.get('MeshType')=='2' and re.fullmatch(r'0x[0-9a-fA-F]{96}',fields.get('MeshID','')) and re.fullmatch(r'[0-9a-fA-F]{96}',fields.get('ServerID','')), 'Invalid native enrollment settings.')
    require(mesh_id(fields['MeshID'][2:],'mesh')==package['groupId'], 'Enrollment group mismatch.')
    require(fields.get('MeshServer')=='wss://'+ORIGIN.netloc+'/console/agent.ashx', 'Enrollment destination mismatch.')
    return raw
def identity(binary, directory):
    result=run([str(binary),'-nodeid'],timeout=10,cwd=directory,check=False)
    value=result.stdout.strip()
    return value.lower() if result.returncode==0 and not result.stderr.strip() and re.fullmatch(r'[0-9a-fA-F]{96}',value) else None
def main():
    if sys.argv[1:]==['--help']:
        print('ABiT Remote Linux x86_64: run as a non-root user with Python 3, Node.js 22.13+, systemd user manager and lingering enabled. Browser approval required.'); return
    require(len(sys.argv)==1,'Unknown installer option.')
    require(platform.system()=='Linux' and platform.machine()=='x86_64', 'This release supports Linux x86_64 only.')
    require(os.geteuid()!=0,'Run as the intended non-root Linux user, not sudo/root.')
    require(ORIGIN.scheme=='https' and not ORIGIN.username and not ORIGIN.password and not ORIGIN.path and not ORIGIN.query and not ORIGIN.fragment,'Invalid HTTPS origin.')
    node=shutil.which('node')
    require(node and shutil.which('systemctl') and shutil.which('loginctl') and shutil.which('pgrep'), 'Install official Node.js 22.13+, systemd and procps first.')
    node_dir=str(pathlib.Path(node).resolve().parent)
    version=run([node,'--version']).stdout.strip()
    match=re.fullmatch(r'v(\d+)\.(\d+)\.\d+',version)
    require(match and (int(match[1]),int(match[2]))>=(22,13),'Node.js 22.13+ required.')
    home=pathlib.Path.home()
    private_dir(home)
    require(re.fullmatch(r'[A-Za-z0-9_./@-]+',str(home)) and re.fullmatch(r'[A-Za-z0-9_./@-]+',node_dir),'Unsupported home or runtime path.')
    require(run(['loginctl','show-user',str(os.getuid()),'-p','Linger','--value']).stdout.strip()=='yes',
            'Ask the Linux administrator to enable lingering for this user (loginctl enable-linger USER), then sign in again.')
    run(['systemctl','--user','show-environment'])
    state=home/'.abit-remote-linux'
    config=home/'.config'
    config.mkdir(mode=0o700,exist_ok=True); private_dir(config)
    systemd=config/'systemd'; systemd.mkdir(mode=0o700,exist_ok=True); private_dir(systemd)
    user_units=systemd/'user'; user_units.mkdir(mode=0o700,exist_ok=True); private_dir(user_units)
    unit=user_units/UNIT
    binary=state/'meshagent'; settings=state/'meshagent.msh'
    receipt=state/'installation.json'
    if state.exists() or state.is_symlink():
        private_dir(state)
        require(receipt.is_file() and not receipt.is_symlink(),'Previous installation is incomplete. Review it; do not create a duplicate.')
        saved=json.loads(receipt.read_text())
        require(saved.get('origin')==PUBLIC_ORIGIN and saved.get('status')=='connected' and
                binary.is_file() and not binary.is_symlink() and digest(binary.read_bytes())==AGENT_SHA384 and
                settings.is_file() and not settings.is_symlink() and digest(settings.read_bytes())==saved.get('settingsSha384') and
                unit.is_file() and not unit.is_symlink() and hashlib.sha256(unit.read_bytes()).hexdigest()==saved.get('unitSha256') and
                run(['systemctl','--user','is-active',UNIT],check=False).returncode==0 and
                run(['systemctl','--user','is-enabled',UNIT],check=False).returncode==0 and
                identity(binary,state)==saved.get('nodeHex'),'Existing installation requires review; no changes made.')
        print('Already installed and locally running. Check the same device in ABiT Remote.'); return
    require(not unit.exists() and not unit.is_symlink() and
            run(['systemctl','--user','show',UNIT,'-p','LoadState','--value'],check=False).stdout.strip()=='not-found' and
            run(['pgrep','-x','meshagent'],check=False).returncode==1 and not pathlib.Path('/usr/local/mesh_services').exists(),
            'An existing agent or service was found; request a reviewed migration.')
    hostname=platform.node()
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}',hostname),'Invalid hostname.')
    state.mkdir(mode=0o700)
    challenge=request('/pair/device/start',{'hostname':hostname,'platform':'linux','architecture':'x64'})
    pid=challenge['pairingId']; token=challenge['deviceToken']; expiry=challenge['expiresAt']
    require(re.fullmatch(r'[0-9a-f-]{36}',pid) and re.fullmatch(r'[A-Za-z0-9_-]{43}',token) and
            re.fullmatch(r'[A-Z2-9]{4}-[A-Z2-9]{4}',challenge['userCode']) and isinstance(expiry,int) and time.time()<expiry<=time.time()+1800,'Invalid pairing challenge.')
    print('Open '+PUBLIC_ORIGIN+'/pair/approve in your browser. Sign in, confirm the Linux server and code: '+challenge['userCode'],flush=True)
    args={'pairingId':pid}
    def poll():
        time.sleep(5.2)
        require(time.time()<expiry,'Approval expired; review pending installation.')
        result=request('/pair/device/poll',args,token)
        require(result.get('pairingId')==pid and result.get('expiresAt')==expiry and result.get('platform')=='linux' and result.get('architecture')=='x64','Unexpected pairing status.')
        return result
    while True:
        status=poll()
        if status['state']=='approved': break
        require(status['state'] in ('pending','provisioning'),'Pairing did not receive approval.')
    pack=request('/pair/device/package',args,token,limit=262144)
    require(pack.get('pairingId')==pid and pack.get('protocolVersion')==1 and pack.get('publicOrigin')==PUBLIC_ORIGIN and pack.get('platform')=='linux' and pack.get('architecture')=='x64' and pack.get('expiresAt')==expiry and pack.get('groupId')==status.get('groupId') and pack.get('ownerUserId')==status.get('ownerUserId') and re.fullmatch(r'mesh/console/[A-Za-z0-9@$]{64}',pack['groupId']) and re.fullmatch(r'user/console/[^/\s]{1,256}',pack['ownerUserId']),'Package binding mismatch.')
    route='/pair/device/agent?pairingId='+pid
    require(pack['nativeAgent']=={'url':PUBLIC_ORIGIN+route,'sha384':AGENT_SHA384,'size':AGENT_SIZE},'Native artifact pin mismatch.')
    raw=request(route,token=token,limit=AGENT_SIZE)
    require(len(raw)==AGENT_SIZE and digest(raw)==AGENT_SHA384 and raw[:6]==b'\x7fELF\x02\x01' and raw[18:20]==b'\x3e\x00','Invalid Linux native binary.')
    write_new(binary,raw,0o700); write_new(settings,verify_settings(pack))
    service=('[Unit]\nDescription=ABiT Remote Linux Agent\nStartLimitIntervalSec=60\nStartLimitBurst=10\n\n[Service]\nType=simple\nWorkingDirectory='+str(state)+'\nExecStart='+str(binary)+' run\nEnvironment=PATH='+node_dir+':/usr/local/bin:/usr/bin:/bin\nUMask=0077\nNoNewPrivileges=yes\nRestart=always\nRestartSec=5\nTimeoutStopSec=15\nStandardInput=null\n\n[Install]\nWantedBy=default.target\n').encode()
    require(time.time()<expiry,'Approval expired before service installation.')
    write_new(unit,service)
    run(['systemctl','--user','daemon-reload'])
    try:
        run(['systemctl','--user','start',UNIT])
        hex_id=None
        for attempt in range(10):
            require(time.time()<expiry,'Approval expired before binding.')
            hex_id=identity(binary,state)
            if hex_id: break
            time.sleep(3)
        require(hex_id,'Native certificate identity missing.')
        bound=request('/pair/device/bind',{**args,'nodeIdHex':hex_id},token)
        nodeid=mesh_id(hex_id,'node')
        require(bound.get('pairingId')==pid and bound.get('state')=='bound' and bound.get('nodeId')==nodeid and bound.get('groupId')==pack['groupId'] and bound.get('ownerUserId')==pack['ownerUserId'],'Native identity binding was not confirmed.')
        while True:
            status=poll()
            require(status.get('nodeId')==nodeid and status.get('groupId')==pack['groupId'] and status.get('ownerUserId')==pack['ownerUserId'] and status['state'] in ('bound','connected'),'Native device identity changed or admission refused.')
            if status['state']=='connected' and status.get('online') is True: break
        run(['systemctl','--user','enable',UNIT])
        run(['systemctl','--user','is-enabled',UNIT]); run(['systemctl','--user','is-active',UNIT])
        write_new(receipt,json.dumps({'status':'connected','origin':PUBLIC_ORIGIN,'pairingId':pid,'nodeHex':hex_id,'nodeId':nodeid,'ownerUserId':pack['ownerUserId'],'groupId':pack['groupId'],'settingsSha384':pack['settingsSha384'],'unitSha256':hashlib.sha256(service).hexdigest()}).encode())
    except BaseException:
        run(['systemctl','--user','disable','--now',UNIT],check=False)
        print('Installation not verified. The owned service was asked to stop; private state retained for review.',file=sys.stderr)
        raise
    print('Connected. Open ABiT Remote with the same approved account. The Linux user service is enabled.')
try:
    main()
except (InstallError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
    print(str(error) if isinstance(error,InstallError) else 'Installation interrupted or invalid response; review private state before retrying.',file=sys.stderr)
    sys.exit(1)
PYTHON
