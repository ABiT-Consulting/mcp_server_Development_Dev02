'use strict';
const {DatabaseSync}=require('node:sqlite');
const path=require('node:path');
const admins=new Map([
  ['user/console/~ad:S-1-5-21-2761477701-903393555-3608614079-37112','jimran@abitcons.com'],
  ['user/console/~ad:S-1-5-21-2761477701-903393555-3608614079-34117','jam.kamran@abitcons.com']
]);
const isAdmin=ctx=>ctx?.scope==='dashboard' && admins.has(ctx.userId) &&
  typeof ctx.email==='string' && admins.get(ctx.userId)===ctx.email.toLowerCase();
const nodePattern=/^node\/console\/[A-Za-z0-9@$]{64}$/;
const fault=(status,message)=>Object.assign(new Error(message),{status,code:'DEVICE_REMOVAL_DENIED'});
const relay={9:'relay.end',10:'terminal.end',11:'desktop.end',12:'files.end',13:'relay.start',14:'terminal.start',15:'desktop.start',16:'files.start',120:'local.start',121:'local.end'};
const safeName=s=>typeof s==='string'?s.replace(/[\x00-\x1f\x7f]/g,'').slice(0,180):'';
function open(directory,{gateway=false}={}){
  const db=new DatabaseSync(path.join(directory,'auth.sqlite'));
  db.exec(`PRAGMA busy_timeout=2000;
    CREATE TABLE IF NOT EXISTS ar_removed_nodes(node_id TEXT PRIMARY KEY,actor TEXT NOT NULL,name TEXT NOT NULL,at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS ar_activity(seq INTEGER PRIMARY KEY,at INTEGER NOT NULL,actor TEXT NOT NULL,node TEXT NOT NULL,event TEXT NOT NULL,name TEXT NOT NULL,duration INTEGER);
    CREATE TABLE IF NOT EXISTS ar_actor_names(id TEXT PRIMARY KEY,name TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS ar_node_names(id TEXT PRIMARY KEY,name TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS ar_activity_time ON ar_activity(at DESC);
    CREATE INDEX IF NOT EXISTS ar_activity_actor ON ar_activity(actor,at DESC);
    CREATE UNIQUE INDEX IF NOT EXISTS ar_first_added ON ar_activity(node) WHERE event='device.added';`);
  if(gateway)db.prepare('ATTACH DATABASE ? AS history').run(path.join(directory,'jobs.sqlite'));
  const removed=db.prepare('SELECT 1 FROM ar_removed_nodes WHERE node_id=?');
  // A native group grant alone does not prove permanent pairing ownership.
  const paired=db.prepare(`SELECT node_id FROM abit_device_admissions
    WHERE group_id=? AND owner_user_id=? AND state='accepted' AND revoked_at IS NULL`);
  function owns(userId,groupId,nodeId){
    if(!userId||!groupId)return false;
    const row=paired.get(groupId,userId);
    return !!row?.node_id && (nodeId===undefined||row.node_id===nodeId) && !blocked(row.node_id);
  }
  const blocked=id=>!!removed.get(id);
  const insert=db.prepare('INSERT INTO ar_activity(at,actor,node,event,name,duration) VALUES(?,?,?,?,?,?) ON CONFLICT DO NOTHING');
  const actorName=db.prepare('INSERT INTO ar_actor_names VALUES(?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name WHERE name!=excluded.name');
  const nodeName=db.prepare('INSERT INTO ar_node_names VALUES(?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name WHERE name!=excluded.name');
  const admissions=db.prepare('SELECT owner_user_id,node_id,accepted_at FROM abit_device_admissions WHERE accepted_at IS NOT NULL');
  function sync(users,nodes){
    for(const u of Object.values(users))if(u.domain==='console' && u._id?.startsWith('user/console/'))actorName.run(u._id,safeName(u.email||u.name)||u._id);
    for(const d of nodes)nodeName.run(d.deviceId,safeName(d.name));
    for(const a of admissions.all())if(nodePattern.test(a.node_id))insert.run(a.accepted_at*1000,a.owner_user_id,a.node_id,'device.added','',null);
  }
  function record(e){
    if(!e || e.domain!=='console' || e.nolog || !nodePattern.test(e.nodeid) || !e.userid?.startsWith('user/console/'))return;
    const action=e.action==='relaylog'?relay[Number(e.msgid)]:({runcommands:'command.sent',removenode:'device.removed_native',changenode:'device.changed',addnode:'device.added'})[e.action];
    if(typeof action!=='string')return;
    const secs=action.endsWith('.end') && Number.isSafeInteger(e.msgArgs?.[3])?e.msgArgs[3]:null;
    // Never store command text, cookies, relay identifiers, screen frames or client addresses.
    insert.run(Date.now(),e.userid,e.nodeid,action,e.action==='removenode'?safeName(e.msgArgs?.[0]):'',secs);
  }
  function remove(ctx,device,confirmation){
    if(!isAdmin(ctx))throw fault(403,'Central administrator access required.');
    const id=device?._id;
    if(!nodePattern.test(id)||!device.meshid?.startsWith('mesh/console/')||confirmation!=='REMOVE '+id.slice(-8))throw fault(400,'Confirm the selected device ID.');
    db.exec('BEGIN IMMEDIATE');
    try{
      if(blocked(id))throw fault(409,'Device already removed.');
      if(db.prepare("SELECT 1 FROM history.remote_jobs WHERE device_id=? AND state IN ('queued','running','cancel_requested') LIMIT 1").get(id))throw fault(409,'Wait for the current job to finish.');
      const at=Date.now(), name=safeName(device.name);
      const row=db.prepare('SELECT group_id,pairing_id FROM abit_device_admissions WHERE node_id=?').get(id);
      if(row && row.group_id!==device.meshid)throw fault(409,'Device assignment changed. Refresh first.');
      if(row){
        const seconds=Math.floor(at/1000);
        db.prepare("UPDATE abit_device_pairings SET state='revoked',revoked_at=?,package_enc=NULL WHERE id=?").run(seconds,row.pairing_id);
        db.prepare("UPDATE abit_device_admissions SET state='revoked',revoked_at=? WHERE node_id=?").run(seconds,id);
      }
      db.prepare('INSERT INTO ar_removed_nodes VALUES(?,?,?,?)').run(id,ctx.userId,name,at);
      insert.run(at,ctx.userId,id,'device.removed',name,null);
      db.exec('COMMIT');
      return {removed:true,deviceId:id};
    }catch(error){db.exec('ROLLBACK');throw error;}
  }
  function list(ctx,limit=100,offset=0,search='',{ownOnly=false}={}){
    const filter=!ownOnly&&isAdmin(ctx)?'':' AND actor=?';
    const queryText=String(search).trim().toLowerCase().slice(0,120);
    const query=`WITH all_events AS (
      SELECT 'A'||seq AS ref,at,actor,node,event,name,duration,NULL AS job FROM ar_activity
      UNION ALL SELECT 'J'||seq,at,owner_id,device_id,event,'',NULL,job_id FROM history.remote_audit
    ) SELECT ref,at,actor,node,event,job,duration,COALESCE(NULLIF(e.name,''),n.name) AS device,
       COALESCE(a.name,actor) AS account FROM all_events e
       LEFT JOIN ar_actor_names a ON a.id=e.actor LEFT JOIN ar_node_names n ON n.id=e.node
       WHERE instr(lower(event||' '||coalesce(a.name,actor)||' '||coalesce(n.name,'')||' '||e.name||' '||coalesce(node,'')||' '||coalesce(job,'')),?)>0 ${filter} ORDER BY at DESC,ref DESC LIMIT ? OFFSET ?`;
    return db.prepare(query).all(queryText,...(filter?[ctx.userId]:[]),Math.min(200,Math.max(1,Math.trunc(+limit)||100)),Math.max(0,Math.trunc(+offset)||0))
      .map(r=>({seq:r.ref,at:new Date(r.at).toISOString(),event:r.event,actor:r.account,deviceId:r.node,deviceName:r.device,jobId:r.job,
        detail:{message:r.duration==null?'':r.duration+' s'}}));
  }
  return {owns,blocked,sync,record,remove,list,close:()=>db.close()};
}
module.exports={open,isAdmin};
