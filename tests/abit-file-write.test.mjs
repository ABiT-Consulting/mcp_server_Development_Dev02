import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,writeFileSync,rmSync,chmodSync,statSync,symlinkSync,existsSync,mkdirSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {execFileSync,spawnSync} from 'node:child_process';
import {createFileWriteScript} from '../src/abit-file-write.mjs';

const sha=value=>createHash('sha256').update(value).digest('hex');
function fixture(){const root=mkdtempSync(path.join(os.tmpdir(),'abit-edit-'));return {root,file:path.join(root,'source.txt'),script:path.join(root,'action.cjs'),close(){rmSync(root,{force:true,recursive:true});}};}
function execute(f,content,expected){
  writeFileSync(f.script,createFileWriteScript({target:f.file,content,expected}));
  return spawnSync(process.execPath,[f.script],{encoding:'utf8',timeout:120000,windowsHide:true});
}
function winSecurity(filename,restrict=false){
  const encoded=Buffer.from(filename).toString('base64');
  const script="$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; $p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+encoded+"')); "+
    (restrict?"$a=New-Object Security.AccessControl.FileSecurity; $a.SetAccessRuleProtection($true,$false); $a.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')); $r=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-18'),'FullControl','Allow'); $a.AddAccessRule($r); Set-Acl -LiteralPath $p -AclObject $a; ":"")+
    "(Get-Acl -LiteralPath $p -Audit).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::All)";
  return execFileSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(script,'utf16le').toString('base64')],{encoding:'utf8',windowsHide:true,timeout:30000,stdio:'pipe'}).trim();
}
function winAclDetails(filename){
  const encoded=Buffer.from(filename).toString('base64');
  const source="$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+encoded+"'));$acl=Get-Acl -LiteralPath $p -Audit;$rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|ForEach-Object{@{sid=$_.IdentityReference.Value;rights=[int]$_.FileSystemRights;type=[string]$_.AccessControlType;inheritance=[string]$_.InheritanceFlags;propagation=[string]$_.PropagationFlags}});@{owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value;group=$acl.GetGroup([Security.Principal.SecurityIdentifier]).Value;protected=$acl.AreAccessRulesProtected;auditProtected=$acl.AreAuditRulesProtected;inherited=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object{$_.IsInherited}).Count;rules=$rules}|ConvertTo-Json -Depth 5 -Compress";
  const value=JSON.parse(execFileSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(source,'utf16le').toString('base64')],{encoding:'utf8',windowsHide:true,timeout:30000,stdio:'pipe'}));
  value.rules=value.rules.map(rule=>({sid:rule.sid,rights:rule.rights,type:rule.type,inheritance:rule.inheritance,propagation:rule.propagation})).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
  return value;
}
test('existing file replacement preserves permissions/owner and protected backup',()=>{
  const f=fixture();try{
    writeFileSync(f.file,'old content');let before;
    if(process.platform==='win32')before=winSecurity(f.file,true);else{chmodSync(f.file,0o640);before=statSync(f.file);}
    const result=execute(f,'new content',sha('old content'));assert.equal(result.status,0,result.stderr);
    const details=JSON.parse(result.stdout.trim());assert.equal(readFileSync(f.file,'utf8'),'new content');assert.equal(readFileSync(details.backup,'utf8'),'old content');assert.equal(details.metadataPreserved,true);
    if(process.platform==='win32'){
      assert.equal(winSecurity(f.file),before);
      const target=winAclDetails(f.file),backup=winAclDetails(details.backup);
      assert.equal(backup.owner,target.owner);assert.equal(backup.group,target.group);assert.deepEqual(backup.rules,target.rules);
      assert.equal(backup.protected,true);assert.equal(backup.auditProtected,true);assert.equal(backup.inherited,0);
    }
    else for(const name of ['uid','gid']){assert.equal(statSync(f.file)[name],before[name]);assert.equal(statSync(details.backup)[name],before[name]);}
    if(process.platform!=='win32'){assert.equal(statSync(f.file).mode&0o7777,before.mode&0o7777);assert.equal(statSync(details.backup).mode&0o7777,before.mode&0o7777);}
  }finally{f.close();}
});

test('Windows inherited ACL stays inheritable on replacement and becomes an equivalent protected backup across parents',{skip:process.platform!=='win32'},()=>{
  const f=fixture();try{
    const sourceDirectory=path.join(f.root,'source'),privateDirectory=path.join(f.root,'private-job');
    mkdirSync(sourceDirectory);mkdirSync(privateDirectory);
    const encoded=Buffer.from(JSON.stringify({sourceDirectory,privateDirectory})).toString('base64');
    const script=String.raw`$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$p=([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PAYLOAD__'))|ConvertFrom-Json)
foreach($directory in @($p.sourceDirectory,$p.privateDirectory)){
 $acl=New-Object Security.AccessControl.DirectorySecurity
 $acl.SetAccessRuleProtection($true,$false)
 $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-18'))
 $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-18'),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
 if($directory -eq $p.sourceDirectory){
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-546'),'ReadAndExecute','ContainerInherit,ObjectInherit','None','Deny'))
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'),'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'),'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))
 }
 Set-Acl -LiteralPath $directory -AclObject $acl
}
`;
    execFileSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(script.replace('__PAYLOAD__',encoded),'utf16le').toString('base64')],{encoding:'utf8',windowsHide:true,timeout:30000,stdio:'pipe'});
    f.file=path.join(sourceDirectory,'inherited.txt');f.script=path.join(privateDirectory,'action.cjs');
    writeFileSync(f.file,'inherited old content');
    const ownerScript="$ErrorActionPreference='Stop';$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+Buffer.from(f.file).toString('base64')+"'));$acl=Get-Acl -LiteralPath $p;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $p -AclObject $acl";
    execFileSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(ownerScript,'utf16le').toString('base64')],{encoding:'utf8',windowsHide:true,timeout:30000,stdio:'pipe'});
    const originalSddl=winSecurity(f.file),original=winAclDetails(f.file);
    assert.equal(original.protected,false);assert.ok(original.inherited>0);assert.equal(original.owner,'S-1-5-32-544');
    const result=execute(f,'inherited new content',sha('inherited old content'));
    assert.equal(result.status,0,result.stderr);
    const details=JSON.parse(result.stdout.trim());
    assert.equal(path.dirname(details.backup),privateDirectory);
    assert.equal(readFileSync(f.file,'utf8'),'inherited new content');assert.equal(readFileSync(details.backup,'utf8'),'inherited old content');
    assert.equal(winSecurity(f.file),originalSddl,'Replacement must preserve exact owner, DACL and inheritance state');
    const backup=winAclDetails(details.backup);
    assert.equal(backup.protected,true);assert.equal(backup.auditProtected,true);assert.equal(backup.inherited,0);
    assert.equal(backup.owner,original.owner);assert.equal(backup.group,original.group);assert.deepEqual(backup.rules,original.rules);
    assert.ok(backup.rules.some(rule=>rule.sid==='S-1-5-32-545'&&rule.type==='Allow'),'Original inherited Users read permission must survive the private backup parent');
    assert.ok(backup.rules.some(rule=>rule.sid==='S-1-5-32-546'&&rule.type==='Deny'),'Original inherited Guest deny permission must remain effective');
  }finally{f.close();}
});
test('stale content cannot overwrite an existing file; new create is exclusive',()=>{
  const f=fixture();try{
    let result=execute(f,'first','new');assert.equal(result.status,0,result.stderr);
    result=execute(f,'second','new');assert.notEqual(result.status,0);assert.equal(readFileSync(f.file,'utf8'),'first');
    result=execute(f,'third',sha('stale'));assert.notEqual(result.status,0);assert.equal(readFileSync(f.file,'utf8'),'first');
  }finally{f.close();}
});
test('symbolic links and relative targets fail without changing their destination',()=>{
  const f=fixture();try{
    const actual=path.join(f.root,'actual.txt');writeFileSync(actual,'untouched');symlinkSync(actual,f.file,'file');
    const result=execute(f,'bad',sha('untouched'));assert.notEqual(result.status,0);assert.equal(readFileSync(actual,'utf8'),'untouched');
    writeFileSync(f.script,createFileWriteScript({target:'relative.txt',content:'bad',expected:'new'}));
    const relative=spawnSync(process.execPath,[f.script],{cwd:f.root,encoding:'utf8',timeout:30000});assert.notEqual(relative.status,0);assert.equal(existsSync(path.join(f.root,'relative.txt')),false);
  }finally{f.close();}
});

test('hard-linked files are rejected without breaking their relationship',()=>{
  const f=fixture();try{
    writeFileSync(f.file,'shared');
    const shared=path.join(f.root,'shared.txt');
    const result=spawnSync(process.execPath,['-e',"require('fs').linkSync(process.argv[1],process.argv[2])",f.file,shared],{encoding:'utf8'});assert.equal(result.status,0,result.stderr);
    const write=execute(f,'changed',sha('shared'));assert.notEqual(write.status,0);assert.equal(readFileSync(f.file,'utf8'),'shared');assert.equal(readFileSync(shared,'utf8'),'shared');assert.equal(statSync(f.file).nlink,2);
  }finally{f.close();}
});
test('Windows named streams cause a fail-closed edit and remain intact',{skip:process.platform!=='win32'},()=>{
  const f=fixture();try{
    writeFileSync(f.file,'main');writeFileSync(f.file+':Zone.Identifier','[ZoneTransfer]\nZoneId=3');
    const result=execute(f,'changed',sha('main'));assert.notEqual(result.status,0);
    assert.equal(readFileSync(f.file,'utf8'),'main');assert.equal(readFileSync(f.file+':Zone.Identifier','utf8'),'[ZoneTransfer]\nZoneId=3');
  }finally{f.close();}
});
