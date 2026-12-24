import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,existsSync,readFileSync,writeFileSync,rmSync,statSync,symlinkSync,readdirSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {buildReleasePlan,writeReleasePlan} from '../scripts/abit-remote-configure.mjs';
import {preparePairingState} from '../scripts/abit-device-pairing-prepare.mjs';
import {renderWindowsInstaller,renderLinuxInstaller,LINUX_AGENT_PIN,WINDOWS_NODE_ARCHIVE,WINDOWS_NODE_PIN,readWindowsNodeArchive} from '../src/abit-device-pairing-release.mjs';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
test('registry preparation previews without writes and preserves original key and durable revocations',t=>{
  const folder=mkdtempSync(path.join(root,'.runtime','abit-pairing-prepare-test-'));
  t.after(()=>rmSync(folder,{recursive:true,force:true}));
  const plan=buildReleasePlan({output:folder,googleOidc:true,devicePairing:true},{
    ABIT_GOOGLE_CLIENT_ID:'123456789012-pairingfixture.apps.googleusercontent.com',
    ABIT_GOOGLE_CLIENT_SECRET:'SyntheticOnly-NoProviderRequest'
  });
  writeReleasePlan(plan);
  const configPath=path.join(folder,'config.json'),keyPath=path.join(folder,'gateway','auth.key'),dbPath=path.join(folder,'gateway','auth.sqlite');
  const preview=preparePairingState({configPath});
  assert.equal(preview.writesPerformed,false);assert.equal(existsSync(dbPath),false);assert.equal(existsSync(keyPath),false);
  const prepared=preparePairingState({configPath,write:true});
  assert.equal(prepared.writesPerformed,true);assert.equal(prepared.activation,'not-performed');
  const key=readFileSync(keyPath);assert.equal(key.length,32);
  const db=new DatabaseSync(dbPath);
  db.prepare('INSERT INTO abit_device_admissions(group_id,pairing_id,owner_user_id,state,first_admit_until,revoked_at) VALUES(?,?,?,?,?,?)')
    .run('mesh/console/fixture','fixture-id','user/console/fixture','revoked',1,1);
  db.close();
  preparePairingState({configPath,write:true});
  assert.deepEqual(readFileSync(keyPath),key,'existing encryption key must never rotate during registry setup');
  const check=new DatabaseSync(dbPath,{readOnly:true});
  try{assert.equal(check.prepare('SELECT state FROM abit_device_admissions WHERE pairing_id=?').get('fixture-id').state,'revoked');}
  finally{check.close();}
  assert.equal(JSON.parse(readFileSync(configPath,'utf8')).settings.abitDeviceAdmissionDatabase,dbPath);
});
test('public installer origin substitution rejects alternate source markers and unsafe origins',()=>{
  const marker="$script:AbitPublicOrigin='https://mcp.abit.ai'";
  assert.equal(renderWindowsInstaller(marker,'https://mcp.example.test'),"$script:AbitPublicOrigin='https://mcp.example.test'");
  for(const source of ['',marker+'\n'+marker])assert.throws(()=>renderWindowsInstaller(source,'https://mcp.example.test'));
  for(const origin of ['http://mcp.example.test','https://user:pass@mcp.example.test','https://mcp.example.test/path','https://mcp.example.test/?query=1'])
    assert.throws(()=>renderWindowsInstaller(marker,origin));
});


test('Node mirror artifact validation rejects missing, truncated and altered bytes',t=>{
  const folder=mkdtempSync(path.join(root,'.runtime','abit-node-mirror-test-'));
  t.after(()=>rmSync(folder,{recursive:true,force:true}));
  assert.equal(WINDOWS_NODE_ARCHIVE.filename,'node-v24.24.0-win-x64.zip');
  assert.equal(WINDOWS_NODE_ARCHIVE.route,'/install/node-v24.24.0-win-x64.zip');
  assert.equal(WINDOWS_NODE_ARCHIVE.size,37858374);
  assert.equal(WINDOWS_NODE_PIN.url,'https://nodejs.org/dist/v24.24.0/node-v24.24.0-win-x64.zip');
  const archive=path.join(folder,WINDOWS_NODE_ARCHIVE.filename);
  assert.throws(()=>readWindowsNodeArchive(archive));
  assert.throws(()=>readWindowsNodeArchive(folder));
  writeFileSync(archive,Buffer.from('truncated'),{mode:0o600});
  assert.throws(()=>readWindowsNodeArchive(archive));
  writeFileSync(archive,Buffer.alloc(WINDOWS_NODE_ARCHIVE.size));
  assert.throws(()=>readWindowsNodeArchive(archive),'correct size with the wrong digest must not be served');
});
test('Node mirror rejects symbolic-link artifact paths',{skip:process.platform==='win32'},t=>{
  const folder=mkdtempSync(path.join(root,'.runtime','abit-node-mirror-link-test-'));
  t.after(()=>rmSync(folder,{recursive:true,force:true}));
  const target=path.join(folder,'source.zip'),link=path.join(folder,WINDOWS_NODE_ARCHIVE.filename);
  writeFileSync(target,Buffer.from('untrusted'),{mode:0o600});symlinkSync(target,link);
  assert.throws(()=>readWindowsNodeArchive(link));
});
test('Node archive preparation rejects URL inputs and invalid artifacts before writing state',t=>{
  const folder=mkdtempSync(path.join(root,'.runtime','abit-node-mirror-prepare-test-'));
  t.after(()=>rmSync(folder,{recursive:true,force:true}));
  writeReleasePlan(buildReleasePlan({output:folder,googleOidc:true,devicePairing:true},{
    ABIT_GOOGLE_CLIENT_ID:'123456789012-pairingfixture.apps.googleusercontent.com',
    ABIT_GOOGLE_CLIENT_SECRET:'SyntheticOnly-NoProviderRequest'
  }));
  const configPath=path.join(folder,'config.json'),archive=path.join(folder,'invalid.zip');
  writeFileSync(archive,Buffer.from('invalid'),{mode:0o600});
  for(const source of ['https://nodejs.org/another.zip','relative.zip',archive])
    assert.throws(()=>preparePairingState({configPath,write:true,nodeArchive:source}));
  assert.equal(existsSync(path.join(folder,WINDOWS_NODE_ARCHIVE.filename)),false);
  assert.equal(existsSync(path.join(folder,'gateway','auth.sqlite')),false);
  assert.equal(existsSync(path.join(folder,'gateway','auth.key')),false);
});
test('official pinned Node cache preparation previews and preserves an established artifact',
  {skip:!process.env.ABIT_TEST_NODE_ARCHIVE},t=>{
  const input=path.resolve(process.env.ABIT_TEST_NODE_ARCHIVE);
  const source=readWindowsNodeArchive(input);
  assert.equal(source.length,WINDOWS_NODE_ARCHIVE.size);
  const folder=mkdtempSync(path.join(root,'.runtime','abit-node-cache-copy-test-'));
  t.after(()=>rmSync(folder,{recursive:true,force:true}));
  writeReleasePlan(buildReleasePlan({output:folder,googleOidc:true,devicePairing:true},{
    ABIT_GOOGLE_CLIENT_ID:'123456789012-pairingfixture.apps.googleusercontent.com',
    ABIT_GOOGLE_CLIENT_SECRET:'SyntheticOnly-NoProviderRequest'
  }));
  const configPath=path.join(folder,'config.json'),destination=path.join(folder,WINDOWS_NODE_ARCHIVE.filename);
  const preview=preparePairingState({configPath,nodeArchive:input});
  assert.equal(preview.writesPerformed,false);assert.equal(preview.nodeArchive.available,false);
  assert.equal(existsSync(destination),false);
  const written=preparePairingState({configPath,nodeArchive:input,write:true});
  assert.equal(written.nodeArchive.written,true);assert.equal(written.nodeArchive.available,true);
  assert.equal(createHash('sha256').update(readWindowsNodeArchive(destination)).digest('hex'),WINDOWS_NODE_PIN.sha256);
  const before=statSync(destination),again=preparePairingState({configPath,nodeArchive:input,write:true});
  assert.equal(again.nodeArchive.written,false);assert.equal(again.nodeArchive.available,true);
  assert.equal(statSync(destination).mtimeMs,before.mtimeMs);
  assert.equal(readdirSync(folder).some(name=>name.startsWith('.node-archive-')),false);
  if(process.platform!=='win32')assert.equal(statSync(destination).mode&0o777,0o600);
});

test('Linux installer uses pinned native ELF and only the reviewed HTTPS origin',()=>{
  const script=readFileSync(path.join(root,'scripts','abit-connect-linux.sh'),'utf8');
  assert.match(script,new RegExp(LINUX_AGENT_PIN.sha384));
  assert.match(renderLinuxInstaller(script,'https://mcp.example.test'),/PUBLIC_ORIGIN = 'https:\/\/mcp.example.test'/);
  assert.throws(()=>renderLinuxInstaller(script,'http://mcp.example.test'));
  assert.throws(()=>renderLinuxInstaller(script,'https://mcp.example.test/path'));
  assert.throws(()=>renderLinuxInstaller(script+script,'https://mcp.example.test'));
});

test('Linux installer help runs without enrollment or mutation', {skip:process.platform!== 'linux'},()=>{
  const result=spawnSync('bash',[path.join(root,'scripts','abit-connect-linux.sh'),'--help'],{encoding:'utf8',timeout:10000});
  assert.equal(result.status,0,result.stderr);
  assert.match(result.stdout,/non-root user/);
  assert.match(result.stdout,/Browser approval required/);
});
