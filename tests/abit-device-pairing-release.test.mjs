import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,existsSync,readFileSync,rmSync} from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {buildReleasePlan,writeReleasePlan} from '../scripts/abit-remote-configure.mjs';
import {preparePairingState} from '../scripts/abit-device-pairing-prepare.mjs';
import {renderWindowsInstaller} from '../src/abit-device-pairing-release.mjs';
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
