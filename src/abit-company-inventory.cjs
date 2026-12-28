'use strict';
// A dashboard-only projection. No credentials, command rights or account links
// are copied. Mesh remains the authority for every command and console action.
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const filename = 'company-inventory.json';
const nodeId = /^node\/console\/[A-Za-z0-9@$]{64}$/;
const meshId = /^mesh\/console\/[A-Za-z0-9@$]{64}$/;
const clean = value => typeof value === 'string' ? value.replace(/[\x00-\x1f\x7f]/g,'').slice(0,160) : '';
function project(nodes, meshes, admissions, online) {
  const result = [];
  for (const node of nodes) {
    const group = meshes[node.meshid];
    if (!nodeId.test(node._id) || !meshId.test(node.meshid) || node.domain !== 'console' ||
        node.deleted || !group || group.domain !== 'console' || group.deleted || group.mtype !== 2) continue;
    const entry = admissions.get(node.meshid);
    if (entry ? (entry.state !== 'accepted' || entry.node_id !== node._id || entry.revoked_at != null)
              : String(group.desc || '').startsWith('ABIT-PAIRING/v1:')) continue;
    result.push({deviceId:node._id, name:clean(node.name) || 'Unnamed device', online:!!online(node._id)});
  }
  return result;
}
function publish(directory, devices) {
  const target = path.join(directory, filename), tmp = target + '.' + randomUUID();
  try {
    fs.writeFileSync(tmp, JSON.stringify({at:Date.now(), devices}), {mode:0o600, flag:'wx'});
    fs.renameSync(tmp,target);
  } finally { fs.rmSync(tmp,{force:true}); }
}
function merge(directory, own) {
  const file = path.join(directory, filename);
  let fd;
  try {
    fd = fs.openSync(file,fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.uid !== process.getuid() || stat.mode & 0o077 || stat.size > 4194304) return own;
    const {at, devices} = JSON.parse(fs.readFileSync(fd,'utf8'));
    if (!Number.isSafeInteger(at) || at > Date.now() || Date.now()-at > 30000 || !Array.isArray(devices)) return own;
    const seen = new Set(own.map(d=>d.deviceId)), result = [...own];
    for (const d of devices) {
      if (!nodeId.test(d.deviceId) || seen.has(d.deviceId)) continue;
      seen.add(d.deviceId);
      result.push({deviceId:d.deviceId,name:clean(d.name),online:d.online===true,inventoryOnly:true,
        capabilities:{commands:false, files:false, nativeDesktop:false, browser:false}});
    }
    return result;
  } catch { return own; } finally { if (fd !== undefined) fs.closeSync(fd); }
}
function observe(parent, db, web, directory) {
  const registry = new DatabaseSync(path.join(directory,'auth.sqlite'),{readOnly:true});
  const activity = require('./abit-company-activity.cjs').open(directory);
  parent.AddEventDispatch(['*'],{HandleEvent(_source,event){
    try { activity.record(event); } catch { console.error('Company activity write failed'); }
  }});
  const admitted = registry.prepare('SELECT group_id,node_id,state,revoked_at FROM abit_device_admissions');
  let busy = false, failed = false;
  const warn = () => {
    if (!failed) console.error('Company device inventory temporarily unavailable');
    failed = true; busy = false;
  };
  function refresh() {
    if (busy || !web.meshes) return;
    busy = true;
    try {
      db.GetAllTypeNoTypeField('node','console',(err,nodes)=>{
        try {
          if (err || !Array.isArray(nodes)) return warn();
          const entries = new Map(admitted.all().map(a=>[a.group_id,a]));
          const devices = project(nodes,web.meshes,entries,id=>(parent.GetConnectivityState(id)?.connectivity & 1)!==0);
          const visible=devices.filter(d=>!activity.blocked(d.deviceId));
          activity.sync(web.users,visible);
          for(const id of Object.keys(web.wsagents||{})){
            if(activity.blocked(id))web.wsagents[id]?.close(1);
          }
          publish(directory,visible);
          failed = false; busy = false;
        } catch { warn(); }
      });
    } catch { warn(); }
  }
  setInterval(refresh,5000).unref();
}
module.exports = {project,publish,merge};
if (require.main === module) {
  // The pinned launcher calls this entry only for the company deployment.
  // Observe the server factory's result without altering native authentication,
  // permissions, queries, device admission or request handling.
  const directory = path.join(process.cwd(),'gateway');
  const server = require('meshcentral/webserver.js');
  const create = server.CreateWebServer;
  server.CreateWebServer = function(parent,db,...args) {
    const web = create.call(this,parent,db,...args);
    try { observe(parent,db,web,directory); } catch { console.error('Company inventory initialization failed'); }
    return web;
  };
  require('meshcentral/meshcentral.js').mainStart();
}
