"""CI-only controlled service isolation for exact approved Linux direct grant."""
import fcntl, hashlib, json, os, pathlib, re, signal, stat, subprocess, sys, time

REPO=pathlib.Path('/srv/abit-dev-linux/mcp_server_Development_Dev02')
RUNTIME=REPO/'.runtime/abit-remote-release'
UNITS=('abit-remote-gateway.service','abit-remote-mesh.service')
OTHER=('abit-remote-tunnel.service','abit-linux-agent.service')
APPROVAL='chat-20261221-linux-ad-grant-restart-approved'
UNIT_ROOT=pathlib.Path('/home/jimran@abitcons.com/.config/systemd/user')
NODE='/usr/local/bin/node'
os.umask(0o077)
os.environ['XDG_RUNTIME_DIR']='/run/user/'+str(os.getuid())
os.environ['DBUS_SESSION_BUS_ADDRESS']='unix:path='+os.environ['XDG_RUNTIME_DIR']+'/bus'
os.environ['XDG_CONFIG_HOME']=str(UNIT_ROOT.parent.parent)
def need(v,code):
    if not v: raise RuntimeError(code)
def run(args,timeout=40):
    r=subprocess.run(args,cwd=REPO,timeout=timeout,capture_output=True,text=True)
    need(r.returncode==0,'COMMAND_FAILED_'+pathlib.Path(args[0]).name.upper().replace('-','_'))
    return r.stdout.strip()
def sc(*args): return run(['systemctl','--user',*args])
def props(unit):
    return dict(line.split('=',1) for line in sc('show',unit,'--property=Id,MainPID,ActiveState,SubState,LoadState,UnitFileState,FragmentPath').splitlines())
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def job_check():
    run([NODE,'--input-type=module','-e',"import {assertNoJobs} from './scripts/abit-linux-access-recovery.mjs';assertNoJobs();"])
def halted(*_): raise RuntimeError('MAINTENANCE_INTERRUPTED')
def main():
    need(len(sys.argv)==5,'EXACT_ARGUMENTS_REQUIRED')
    commit,runid,approval,fdraw=sys.argv[1:]
    need(re.fullmatch('[a-f0-9]{40}',commit) and re.fullmatch('[0-9]{1,16}',runid) and approval==APPROVAL,'APPROVAL_REQUIRED')
    fd=int(fdraw); info=os.fstat(fd); actual=(RUNTIME/'ar-ci.lock').lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_mode&0o077==0 and (info.st_dev,info.st_ino)==(actual.st_dev,actual.st_ino),'CI_LOCK_REQUIRED')
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    need(UNIT_ROOT.resolve()==UNIT_ROOT,'UNIT_ROOT_MISMATCH')
    need(run(['id','-un'])=='jimran@abitcons.com' and run(['git','rev-parse','HEAD'])==commit,'IDENTITY_OR_SOURCE_MISMATCH')
    cmd=[NODE,'scripts/abit-linux-access-recovery.mjs']
    args=['--expected-commit',commit,'--run-id',runid]
    job_check()
    plan=json.loads(run(cmd+['--prepare']+args))
    need(plan['phase']=='prepared' and plan['scope']['hostname']=='abit-dev-linux' and plan['scope']['email']=='jam.kamran@abitcons.com' and plan['scope']['rights']==131080 and re.fullmatch('[a-f0-9]{64}',plan['planSHA256']),'PLAN_SCOPE_MISMATCH')
    reviewed=['--reviewed-plan-sha256',plan['planSHA256']]
    print(json.dumps({'stage':'reviewed_plan','planSHA256':plan['planSHA256'],'scope':plan['scope'],'approval':approval}),flush=True)
    before={u:props(u) for u in UNITS+OTHER}
    need(all(p['ActiveState']=='active' and int(p['MainPID'])>0 for p in before.values()),'SERVICES_NOT_HEALTHY')
    saved={}
    for u in UNITS:
        p=UNIT_ROOT/u; b=UNIT_ROOT/(u+'.linux-grant-'+runid+'.bak')
        need(before[u]['FragmentPath']==str(p) and p.is_file() and not p.is_symlink() and not os.path.lexists(b),'UNIT_PATH_MISMATCH')
        st=p.lstat();need(st.st_uid==os.getuid() and stat.S_ISREG(st.st_mode),'UNIT_OWNERSHIP_MISMATCH')
        saved[u]=(p,b,digest(p),st.st_mode&0o777)
    marker=RUNTIME/('ar-linux-access-service-'+runid+'.json')
    record={'stage':'prepared','planSHA256':plan['planSHA256'],'before':before,'units':{u:{'path':str(p),'backup':str(b),'sha256':h,'mode':m} for u,(p,b,h,m) in saved.items()}}
    def persist():
        tmp=marker.with_suffix('.next')
        with tmp.open('x') as f:
            json.dump(record,f);f.flush();os.fsync(f.fileno())
        os.replace(tmp,marker)
    need(not marker.exists(),'EXISTING_SERVICE_MAINTENANCE')
    persist(); signal.signal(signal.SIGTERM,halted);signal.signal(signal.SIGINT,halted)
    stopped=False; failure=None; verified=None
    try:
        job_check()
        stopped=True
        sc('stop',*UNITS)
        for u,(p,b,h,m) in saved.items():
            need(digest(p)==h and not os.path.lexists(b),'UNIT_CHANGED')
            os.rename(p,b);os.symlink('/dev/null',p)
        sc('daemon-reload')
        record['stage']='isolated';persist()
        applied=json.loads(run(cmd+['--apply']+args+reviewed+['--approval-reference',approval],timeout=120))
        need(applied.get('phase')=='committed_verified','GRANT_NOT_COMMITTED_VERIFIED')
        verified=json.loads(run(cmd+['--verify']+args+reviewed,timeout=90))
        need(verified.get('phase')=='device_access_verified' and verified.get('proof',{}).get('changedRecords')==2 and verified['proof']['allOtherLogicalDataPreserved'] is True,'GRANT_NOT_VERIFIED')
        record['grant']=verified;record['stage']='grant_verified_offline';persist()
    except BaseException as e:
        failure=str(e);record['failure']=failure;persist()
    finally:
        if stopped:
            # Restore both exact original service files even on failure.
            restored=[]; restore_errors=[]
            for u,(p,b,h,m) in saved.items():
                try:
                    if b.exists():
                        need(digest(b)==h and (b.stat().st_mode&0o777)==m,'UNIT_BACKUP_CHANGED')
                        if p.is_symlink() and os.readlink(p)=='/dev/null': p.unlink()
                        need(not os.path.lexists(p),'UNIT_RESTORE_CONFLICT')
                        os.rename(b,p)
                    need(p.is_file() and not p.is_symlink() and digest(p)==h,'UNIT_RESTORE_FAILED')
                    restored.append(u)
                except BaseException: restore_errors.append(u)
            sc('daemon-reload')
            for u in reversed(UNITS):
                if u in restored:
                    try: sc('start',u)
                    except BaseException: restore_errors.append(u)
            need(not restore_errors,'UNIT_RESTORE_FAILED')
    after={u:props(u) for u in UNITS+OTHER}
    need(all(p['ActiveState']=='active' and int(p['MainPID'])>0 for p in after.values()),'SERVICE_RESTORE_NOT_HEALTHY')
    need(all(after[u]['MainPID']==before[u]['MainPID'] for u in OTHER),'UNRELATED_SERVICE_CHANGED')
    need(all(after[u]['FragmentPath']==before[u]['FragmentPath'] and after[u]['UnitFileState']==before[u]['UnitFileState'] for u in UNITS),'UNIT_RESTORE_MISMATCH')
    job_check()
    record['after']=after;record['stage']='restored' if failure else 'verified';persist()
    if failure: raise RuntimeError(failure)
    print(json.dumps({'phase':'verified','scope':verified['scope'],'proof':verified['proof'],'planSHA256':plan['planSHA256'],'servicesRestored':True,'unrelatedServicesUnchanged':True,'retainedJobPreserved':True}),flush=True)
if __name__=='__main__':
    try: main()
    except BaseException as exc:
        print(json.dumps({'phase':'not_verified','code':str(exc) if re.fullmatch('[A-Z0-9_]+',str(exc)) else 'LINUX_MAINTENANCE_'+type(exc).__name__.upper()}),file=sys.stderr);sys.exit(1)
