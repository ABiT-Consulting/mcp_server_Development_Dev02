"""CI-only native MeshCentral maintenance for the approved DEV-02 TLS trust patch."""
import base64, fcntl, hashlib, json, os, pathlib, re, signal, stat, subprocess, sys, time

REPO=pathlib.Path('/srv/abit-dev-linux/mcp_server_Development_Dev02')
RUNTIME=REPO/'.runtime/abit-remote-release'
MESH=REPO/'node_modules/meshcentral'
TARGETS=('apprelays.js','rdp/core/layer.js','rdp/protocol/rdp.js','rdp/protocol/x224.js','abit-rdp-trust.cjs')
GATEWAY='abit-remote-gateway.service'
MESHUNIT='abit-remote-mesh.service'
OTHERS=('abit-remote-tunnel.service','abit-linux-agent.service')
APPROVAL='chat-20261223-dev02-rdp-private-ca-mesh-restart-approved'
PRIOR='4ae61ef80ad99e2f068b5169732d58d5ab72b10b'
NODE='/usr/local/bin/node'
os.umask(0o077)
os.environ['XDG_RUNTIME_DIR']='/run/user/'+str(os.getuid())
os.environ['DBUS_SESSION_BUS_ADDRESS']='unix:path='+os.environ['XDG_RUNTIME_DIR']+'/bus'
def need(v,code):
    if not v: raise RuntimeError(code)
def run(args,timeout=60):
    r=subprocess.run(args,cwd=REPO,timeout=timeout,capture_output=True,text=True)
    need(r.returncode==0,'COMMAND_FAILED_'+pathlib.Path(args[0]).name.upper().replace('-','_'))
    return r.stdout.strip()
def sc(*args): return run(['systemctl','--user',*args])
def states():
    return {u:dict(x.split('=',1) for x in sc('show',u,'--property=Id,MainPID,ActiveState,SubState').splitlines()) for u in (GATEWAY,MESHUNIT)+OTHERS}
def digest(b):return hashlib.sha256(b).hexdigest()
def snapshot(p):
    st=p.lstat()
    need(stat.S_ISREG(st.st_mode) and not p.is_symlink() and st.st_uid==os.getuid() and st.st_mode&0o077==0,'PRIVATE_NATIVE_FILE_REQUIRED')
    return p.read_bytes()
def write_new(p,b):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def replace(p,b,runid):
    tmp=p.with_name(p.name+'.ar-rdp-'+runid+'.tmp')
    write_new(tmp,b)
    os.replace(tmp,p)
def jobcheck():
    return run([NODE,'--input-type=module','-e',"import {assertNoJobs} from './scripts/abit-device-access-recovery.mjs';const v=assertNoJobs();console.log(JSON.stringify(v));"])
def baseline(commit):
    return json.loads(run([NODE,'--input-type=module','-e',"import {captureCurrentAdCIBaseline as c} from './scripts/abit-remote-activate.mjs'; console.log(JSON.stringify(c(process.argv[1])));",commit]))
def health():
    for _ in range(12):
        try:
            r=json.loads(run(['curl','--silent','--show-error','--fail','--connect-timeout','3','--max-time','8','https://mcp.abit.ai/health'],timeout=12))
            if r.get('status')=='ok' and r.get('service')=='abit-remote':return
        except Exception:pass
        time.sleep(2)
    raise RuntimeError('PUBLIC_HEALTH_NOT_VERIFIED')
def verify_patch():
    run([NODE,'--input-type=module','-e',"import {verifyInstalledRdpTrust} from './scripts/abit-mesh-rdp-trust-patch.mjs';verifyInstalledRdpTrust('./node_modules/meshcentral');"])
def interrupt(*_):raise RuntimeError('MAINTENANCE_INTERRUPTED')
def main():
    need(len(sys.argv)==5,'EXACT_ARGUMENTS_REQUIRED')
    commit,runid,approval,fdtext=sys.argv[1:]
    need(re.fullmatch('[a-f0-9]{40}',commit) and re.fullmatch('[0-9]{1,16}',runid) and approval==APPROVAL,'SCOPED_APPROVAL_REQUIRED')
    fd=int(fdtext);st=os.fstat(fd);lk=(RUNTIME/'ar-ci.lock').lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_mode&0o077==0 and (st.st_dev,st.st_ino)==(lk.st_dev,lk.st_ino),'CI_LOCK_REQUIRED')
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    need(run(['id','-un'])=='jimran@abitcons.com' and run(['hostname'])=='abit-dev-linux' and run(['git','rev-parse','HEAD'])==commit and run(['git','branch','--show-current'])=='feature/abit-remote-platform','SOURCE_OR_IDENTITY_MISMATCH')
    ci=json.loads(snapshot(RUNTIME/('ar-ci-'+runid+'-'+commit[:12]+'.json')))
    need(ci.get('phase')=='verified' and ci.get('commit')==commit and ci.get('sourceBefore')==PRIOR and ci.get('testExitCode')==0 and ci.get('testSummary',{}).get('fail')==0 and ci.get('verifyCurrentAdRequested') is True and 'tests/abit-mesh-rdp-trust.test.mjs' in ci.get('testFiles',[]),'VERIFIED_CI_REQUIRED')
    before=baseline(commit)
    need(ci.get('baseline')==before,'CI_BASELINE_CHANGED')
    retained=jobcheck()
    health()
    initial=states()
    need(all(s['ActiveState']=='active' and int(s['MainPID'])>0 for s in initial.values()),'SERVICE_NOT_HEALTHY')
    data=json.loads(run([NODE,'--input-type=module','-e',"import {prepareRdpTrustPatch as p,sources} from './scripts/abit-mesh-rdp-trust-patch.mjs'; console.log(JSON.stringify({sources,outputs:Object.fromEntries(Object.entries(p()).map(([k,v])=>[k,v.toString('base64')]))}));"]))
    need(set(data['outputs'])==set(TARGETS) and set(data['sources'])==set(TARGETS[:-1]),'PATCH_SCOPE_MISMATCH')
    outputs={k:base64.b64decode(v,validate=True) for k,v in data['outputs'].items()}
    originals={}
    for k in TARGETS[:-1]:
        p=MESH/k;need(p.resolve()==p,'NATIVE_PATH_MISMATCH');b=snapshot(p)
        need(digest(b)==data['sources'][k],'ORIGINAL_HASH_MISMATCH')
        originals[k]=b
    marker=RUNTIME/'rdp-dev02-trust.active.json'
    need(not os.path.lexists(marker) and not os.path.lexists(MESH/TARGETS[-1]),'EXISTING_ACTIVATION_RECONCILE')
    receipt=RUNTIME/('ar-dev02-rdp-trust-'+runid+'.json')
    rec={'phase':'prepared','scope':'DEV-02','candidate':commit,'prior':PRIOR,'runId':runid,'approval':approval,'before':initial,'patches':{k:{'old':digest(originals[k]) if k in originals else None,'new':digest(outputs[k])} for k in TARGETS}}
    def persist():
        tmp=receipt.with_suffix('.next')
        write_new(tmp,(json.dumps(rec,indent=2)+'\n').encode());os.replace(tmp,receipt)
    need(not receipt.exists(),'EXISTING_RECEIPT')
    for k,b in originals.items():
        backup=RUNTIME/('ar-dev02-rdp-trust-'+runid+'-'+k.replace('/','_')+'.bak')
        write_new(backup,b);need(snapshot(backup)==b,'BACKUP_NOT_VERIFIED')
    persist()
    signal.signal(signal.SIGTERM,interrupt);signal.signal(signal.SIGINT,interrupt)
    stopped=False;changed=[];marker_owned=False
    try:
        need(jobcheck()==retained and states()==initial,'STATE_CHANGED_BEFORE_MAINTENANCE')
        stopped=True
        sc('stop',GATEWAY,MESHUNIT)
        need(all(states()[u]['MainPID']=='0' for u in (GATEWAY,MESHUNIT)),'SERVICES_NOT_STOPPED')
        need(jobcheck()==retained,'JOB_STATE_CHANGED')
        rec['phase']='stopped';persist()
        for k in TARGETS:
            p=MESH/k
            if k in originals:need(snapshot(p)==originals[k],'NATIVE_FILE_CHANGED')
            else:need(not os.path.lexists(p),'NATIVE_HELPER_EXISTS')
            replace(p,outputs[k],runid);changed.append(k)
            need(snapshot(p)==outputs[k],'PATCH_WRITE_MISMATCH')
        verify_patch()
        write_new(marker,(json.dumps({'schema':1,'scope':'DEV-02','caSha256':'2641F44094BC7723ECFD6CCFB1AEE34EBC209CA226E1F103919DB0C898E901AD','candidate':commit,'runId':runid})+'\n').encode());marker_owned=True
        rec['phase']='patch_installed';persist()
        sc('start',MESHUNIT)
        for _ in range(15):
            if states()[MESHUNIT]['ActiveState']=='active' and int(states()[MESHUNIT]['MainPID'])>0:break
            time.sleep(2)
        else:raise RuntimeError('MESH_START_NOT_VERIFIED')
        sc('start',GATEWAY)
        health();verify_patch()
        after=baseline(commit)
        need(all(after[k]==before[k] for k in ('protectedHashes','nativeHashes','recoveryDriverHashes','gatewayUnitSHA256','meshUnitSHA256','managerEnvironmentSHA256','packageLockSHA256')),'PROTECTED_BASELINE_CHANGED')
        observed=states()
        need(all(observed[u]['MainPID']==initial[u]['MainPID'] for u in OTHERS),'UNRELATED_SERVICE_CHANGED')
        need(all(observed[u]['ActiveState']=='active' and observed[u]['MainPID']!=initial[u]['MainPID'] for u in (GATEWAY,MESHUNIT)),'RESTART_NOT_VERIFIED')
        rec['phase']='verified';rec['after']=observed;persist()
        print(json.dumps({'phase':'verified','candidate':commit,'scope':'DEV-02','nativePatchVerified':True,'servicesRestored':True,'unrelatedServicesUnchanged':True,'publicHealth':'ok','receipt':str(receipt)}))
    except BaseException as e:
        rec['phase']='activation_failed';rec['failure']=str(e) if re.fullmatch('[A-Z0-9_]+',str(e)) else type(e).__name__;persist()
        if stopped:
            # Never replay work or restore DB/config. Native files only; a newly admitted job blocks rollback for review.
            need(jobcheck()==retained,'ROLLBACK_BLOCKED_BY_JOB_CHANGE')
            sc('stop',GATEWAY,MESHUNIT)
            for k in reversed(changed):
                p=MESH/k;need(snapshot(p)==outputs[k],'ROLLBACK_FILE_CHANGED')
                if k in originals:replace(p,originals[k],runid)
                else:p.unlink()
            if marker_owned:marker.unlink()
            sc('start',MESHUNIT);sc('start',GATEWAY);health()
            rec['phase']='native_rollback_verified';rec['after']=states();persist()
        raise
if __name__=='__main__':
    try:main()
    except BaseException as e:
        print(json.dumps({'phase':'not_verified','code':str(e) if re.fullmatch('[A-Z0-9_]+',str(e)) else 'RDP_MAINTENANCE_'+type(e).__name__.upper()}),file=sys.stderr);sys.exit(1)
