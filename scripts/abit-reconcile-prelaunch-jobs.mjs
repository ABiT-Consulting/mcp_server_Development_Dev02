import {DatabaseSync, backup} from 'node:sqlite';
import {readFileSync, openSync, closeSync, lstatSync} from 'node:fs';
import {createHash} from 'node:crypto';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {RemoteJobStore} from '../src/abit-remote-jobs.mjs';
import {buildCommandEnvelope} from '../src/abit-command-envelope.mjs';
import {releaseGuards as g} from './abit-remote-activate.mjs';

const owner='user/console/~ad:S-1-5-21-2761477701-903393555-3608614079-34117';
const legacyApproval='chat-20261223-reconcile-two-verified-prelaunch-jobs';
// Explicitly observed Windows LocalSystem target receipt root for the two approved jobs.
const windowsReceiptRoot=String.raw`C:\Windows\system32\config\systemprofile\.abit-remote\jobs`;
const jamApproval='chat-20270101-jam-6f6e0a77';
const jamId='6f6e0a77-2299-4115-96c9-f2426360a661';
const jamTarget={id:jamId,device:'node/console/dQlsbtGaBD$Ir6coAAtiJ8mHQ4p78jHC071cLAUZTSf3dja$KNkw2NWevh6lkq42',kind:'shell',
 requestId:'jam-chrome-281226-b81-7',requestHash:'0d3542b4adb4ffe65e2bf5b35bf71890563e01005c8951984cfe9b597a0839e6',
 receiptPath:path.win32.join(windowsReceiptRoot.replace('Windows','WINDOWS'),jamId+'.json')};
const legacyTargets=[
 {id:'10b3dcbc-5dbe-40a2-a1a7-ec2cb0eec656',receiptPath:path.win32.join(windowsReceiptRoot,'10b3dcbc-5dbe-40a2-a1a7-ec2cb0eec656.json'),device:'node/console/krQgLLD8SfINQx439mBI5zi4uWL$cExuQwGFYqx466PcjL@1hwG3jqfyfwCXNHgn',kind:'file_write',requestId:'intermarket-gl-sid-20261218-bundle-001-v1',requestHash:'6ff826dd45ee5255e5446935e39dbec4050994949e2e5b3a7c03b12431177756'},
 {id:'b44a9fec-2533-45bc-9c68-7b6b67e9ff21',receiptPath:path.win32.join(windowsReceiptRoot,'b44a9fec-2533-45bc-9c68-7b6b67e9ff21.json'),device:'node/console/mkuXKXSggqQa1G0zZq9yW3NzFWVPfQQM4ULd@23@284gYvbNdkp1wRbN5g3aiiu1',kind:'shell',requestId:'interwood-pra-session-readonly-20261223-01',requestHash:'84f6364e9c786b90c86e2785c52e974a95c5c8b75bb9fc732924e40016f6eefd'}
];
const check=(ok,code)=>{if(!ok)throw Object.assign(new Error(code),{code});};
const hash=x=>createHash('sha256').update(x).digest('hex');
export function validatePrelaunchReceipt({row,result,expected,expectedOwner,parameters,now=Date.now()}) {
 check(row.id===expected.id && row.owner_id===expectedOwner && row.device_id===expected.device &&
 row.kind===expected.kind && row.request_id===expected.requestId && row.request_hash===expected.requestHash &&
 row.state==='outcome_unknown' && row.finished_at===null && row.expires_at<now && row.updated_at<=now &&
 now-row.updated_at<=15*60*1000 && parameters.platform==='win32','PRELAUNCH_SCOPE_OR_FRESHNESS_INVALID');
 const envelope=buildCommandEnvelope({jobId:row.id,command:parameters.command,shell:parameters.shell,platform:parameters.platform,
 journalDirectory:parameters.journalDirectory,timeoutMs:parameters.timeoutMs,maxOutputBytes:parameters.maxOutputBytes,staged:true});
 check(result?.schema===1 && result.jobId===row.id && result.requestHash===envelope.requestHash &&
 result.status==='outcome_unknown' && result.code==='NOT_FOUND' && result.phase==='status' &&
 result.originalCommandDispatchAttempted===false && result.replayed===false && result.exitCode===null &&
 result.startedAt===null && result.finishedAt===null && result.output==='' &&
 result.receiptPath===(expected.receiptPath??envelope.receiptPath),
 'PRELAUNCH_RECEIPT_UNVERIFIED');
 return true;
}
export function reconcileVerifiedJobs(store,scope,expectedOwner,now=Date.now()) {
 const jam=scope.length===1&&scope[0]===jamTarget&&expectedOwner===owner;
 const approval=jam?jamApproval:legacyApproval;
 const db=store.db;
 db.exec('BEGIN IMMEDIATE');
 try{
  // The JAM repair tolerates only historical unknowns on unrelated devices.
  const unfinished=db.prepare("SELECT id FROM remote_jobs WHERE (device_id=? OR state!='outcome_unknown' OR ?=0) AND state NOT IN ('completed','failed','timed_out','cancelled','rejected','expired') ORDER BY id").all(jamTarget.device,Number(jam)).map(r=>r.id);
  check(JSON.stringify(unfinished)===JSON.stringify(scope.map(t=>t.id).sort()),'OTHER_UNFINISHED_JOBS_OR_CHANGED_SCOPE');
  const checked=scope.map(expected=>{
   const row=store.row(expectedOwner,expected.id), result=store.unseal(row.result), parameters=store.parameters(expectedOwner,expected.id);
   validatePrelaunchReceipt({row,result,expected,expectedOwner,parameters,now});
   return {row,result};
  });
  const result=checked.map(({row,result})=>{
   const rejected=store.transition(expectedOwner,row.id,'rejected',{...result,status:'rejected',code:'VERIFIED_NEVER_DISPATCHED',
      receiptInspectionCode:'NOT_FOUND',message:'Original command was never dispatched and target confirmed no receipt. No replay.'});
   store.audit(expectedOwner,row.device_id,row.id,'job.prelaunch_reconciled',{priorState:row.state,priorEncryptedResultSHA256:hash(row.result),
      targetStatus:'NOT_FOUND',originalCommandDispatchAttempted:false,approval});
   check(rejected.terminal && rejected.result.code==='VERIFIED_NEVER_DISPATCHED','CLOSURE_NOT_VERIFIED');
   return {jobId:row.id,state:rejected.state,code:rejected.result.code};
  });
  db.exec('COMMIT');return result;
 }catch(e){db.exec('ROLLBACK');throw e;}
}
async function main(){
 const [provided,run]=process.argv.slice(2);
 const approval=provided===jamApproval?jamApproval:legacyApproval;
 const targets=approval===jamApproval?[jamTarget]:legacyTargets;
 check(provided===approval && /^[0-9]{1,16}$/.test(run) && process.argv.length===4,'EXACT_JOB_RECONCILIATION_APPROVAL_REQUIRED');
 check(process.cwd()===g.repository,'EXACT_REPOSITORY_REQUIRED');
 const dbPath=path.join(g.runtime,'gateway/jobs.sqlite'), keyFile=path.join(g.runtime,'gateway/jobs.key');
 for(const f of [dbPath,keyFile]){g.noLinks(f);g.regularFile(f,{privateFile:true});check(lstatSync(f).uid===process.getuid(),'PRIVATE_JOB_FILE_OWNER_MISMATCH');}
 const receipt=path.join(g.runtime,'ar-job-prelaunch-reconcile-'+run+'.json');
 const target=path.join(g.runtime,'ar-job-prelaunch-reconcile-'+run+'.sqlite');
 const key=readFileSync(keyFile);let db;
 try{
  check(key.length===32,'INVALID_JOB_KEY');
  // No constructor: it performs restart recovery affecting unrelated jobs.
  db=new DatabaseSync(dbPath);db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL');
  const store=Object.assign(Object.create(RemoteJobStore.prototype),{db,key,now:Date.now,maxResultBytes:8*1024*1024});
  const before=g.servicesState();g.assertActive(before);
  const fd=openSync(target,'wx',0o600);closeSync(fd);
  const source=new DatabaseSync(dbPath,{readOnly:true});
  try{await backup(source,target);}finally{source.close();}
  const snapshot=new DatabaseSync(target,{readOnly:true});
  try{check(snapshot.prepare('PRAGMA quick_check').get().quick_check==='ok','JOB_BACKUP_INVALID');}finally{snapshot.close();}
  g.writeRecord(receipt,{phase:'backup_verified',approval,run,backupSHA256:g.hashFile(target,{privateFile:true}),jobIds:targets.map(t=>t.id)},true);
  const closed=reconcileVerifiedJobs(store,targets,owner);
  const after=g.servicesState();check(JSON.stringify(before)===JSON.stringify(after),'SERVICES_CHANGED_RECONCILE_STATE');
  const out={phase:'verified',approval,run,closed,backupSHA256:g.hashFile(target,{privateFile:true}),servicesUnchanged:true};
  g.writeRecord(receipt,out);console.log(JSON.stringify(out));
 }finally{db?.close();key.fill(0);}
}
if(process.argv[1] && path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 try{await main();}catch(e){console.error(JSON.stringify({status:'not_verified',code:e.code||'RECONCILIATION_FAILED'}));process.exitCode=1;}
}
