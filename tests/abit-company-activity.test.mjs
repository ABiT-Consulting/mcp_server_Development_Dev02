import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {RemoteJobStore} from '../src/abit-remote-jobs.mjs';
import {prepareDevicePairingRegistry} from '../src/abit-device-pairing.mjs';
import admission from '../src/abit-device-admission.cjs';
import activity from '../src/abit-company-activity.cjs';
const admin={userId:'user/console/~ad:S-1-5-21-2761477701-903393555-3608614079-37112',scope:'dashboard',email:'jimran@abitcons.com'};
const other={...admin,userId:'user/console/test',email:'operator@example.test'};
const id='node/console/'+'Z'.repeat(64), group='mesh/console/'+'G'.repeat(64);
const device={_id:id,meshid:group,name:'test-only'},confirm='REMOVE ZZZZZZZZ';
function fixture(t,paired){
 const dir=mkdtempSync(path.join(tmpdir(),'ar-activity-')),dbPath=path.join(dir,'auth.sqlite');
 const db=new DatabaseSync(dbPath);chmodSync(dbPath,0o600);prepareDevicePairingRegistry(db);
 const jobs=new RemoteJobStore({dbPath:path.join(dir,'jobs.sqlite'),keyFile:path.join(dir,'jobs.key')});
 const guard=admission.createDeviceAdmissionGuard({databasePath:dbPath});
 if(paired)db.prepare("INSERT INTO abit_device_admissions VALUES (?,?,?,?, 'accepted',1,1000,NULL)").run(group,'test',other.userId,id);
 const log=activity.open(dir,{gateway:true});
 t.after(()=>{log.close();guard.close();jobs.close();db.close();rmSync(dir,{recursive:true,force:true});});
 return {log,db,jobs,guard};
}
for(const paired of [false,true])test('confirmed removal revokes one device and keeps audit history paired='+paired,t=>{
 const {log,guard,db,jobs}=fixture(t,paired);
 const sync=()=>log.sync([other,admin].map(u=>({_id:u.userId,domain:'console',email:u.email})),[{deviceId:id,name:device.name}]);
 sync();sync();
 for(const context of [other,{...other,email:admin.email},{...admin,scope:'grant'}])assert.throws(()=>log.remove(context,device,confirm),/administrator/);
 assert.throws(()=>log.remove(admin,device,'wrong'),/Confirm/);
 assert.equal(guard.check({nodeId:id,groupId:group}).allowed,true);
 const e={domain:'console',userid:other.userId,nodeid:id,action:'relaylog',msgArgs:['secret',0,0,23]};
 log.record({...e,msgid:15});log.record({...e,msgid:11});log.record({...e,action:'runcommands',cmds:'secret'});
 jobs.audit(other.userId,id,null,'job.completed',{private:'secret'});
 assert.equal(log.list(admin,100,0,'operator').length,paired?5:4);
 assert.deepEqual(log.remove(admin,device,confirm),{removed:true,deviceId:id});
 assert.equal(guard.check({nodeId:id,groupId:group}).allowed,false);
 assert.throws(()=>log.remove(admin,device,confirm),/already/);
 assert.equal(log.list(admin,100,0,'device.removed').length,1);
 assert.equal(log.list(other,100,0,'device.removed').length,0);
 assert.equal(log.list(admin,100,0,'desktop.end')[0].detail.message,'23 s');
 assert.equal(log.list(admin,100,0,'test-only').length,paired?6:5);
 assert.doesNotMatch(JSON.stringify(log.list(admin)),/secret/);
 if(paired)assert.equal(db.prepare('SELECT state FROM abit_device_admissions').get().state,'revoked');
});
test('busy device and audit insertion failure both prevent removal',t=>{
 const {log,jobs,db}=fixture(t,true);
 const job=jobs.create({ownerId:other.userId,deviceId:id,requestId:'task-test',kind:'shell',parameters:{}});
 assert.throws(()=>log.remove(admin,device,confirm),/finish/);
 jobs.db.prepare("UPDATE remote_jobs SET state='completed'").run();
 db.exec("CREATE TRIGGER simulate_error BEFORE INSERT ON ar_activity BEGIN SELECT RAISE(ABORT,'fixture'); END");
 assert.throws(()=>log.remove(admin,device,confirm),/fixture/);
 assert.equal(log.blocked(id),false);
 assert.equal(db.prepare('SELECT state FROM abit_device_admissions').get().state,'accepted');
});
test('Kamran and Jimran share admin audit and removal only as matching dashboard identities',t=>{
 const {log,jobs}=fixture(t,true);
 const kamran={...admin,userId:admin.userId.replace(/37112$/,'34117'),email:'Jam.Kamran@abitcons.com'};
 for(const bad of [{...kamran,email:admin.email},{...admin,email:kamran.email},{...kamran,scope:'grant'},{scope:'dashboard'}]){
   assert.equal(activity.isAdmin(bad),false);
   assert.throws(()=>log.remove(bad,device,confirm),/administrator/);
 }
 jobs.audit(other.userId,id,null,'job.completed',{});
 assert.equal(log.list(kamran)[0].event,'job.completed');
 assert.throws(()=>log.remove(kamran,device,'wrong'),/Confirm/);
 assert.equal(log.remove(kamran,device,confirm).removed,true);
 assert.equal(log.list(admin,100,0,'device.removed')[0].actor,kamran.userId);
});
