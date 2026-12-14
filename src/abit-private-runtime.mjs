import {mkdirSync,readdirSync,lstatSync,chmodSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import path from 'node:path';

// Only use this for this application's own private runtime, never a project or shared directory.
export function ensurePrivateDirectory(directory){
  const root=path.resolve(directory);
  mkdirSync(root,{recursive:true,mode:0o700});
  const rootInfo=lstatSync(root);
  if(!rootInfo.isDirectory()||rootInfo.isSymbolicLink())throw new Error('Private runtime must be a real directory');
  if(process.platform==='win32'){
    const encoded=Buffer.from(root,'utf8').toString('base64');
    const script=String.raw`$ErrorActionPreference='Stop'
$root=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PATH__'))
$identity=[Security.Principal.WindowsIdentity]::GetCurrent().User
$sids=@($identity.Value,'S-1-5-18','S-1-5-32-544')|Select-Object -Unique
$items=@(Get-Item -LiteralPath $root)+@(Get-ChildItem -LiteralPath $root -Recurse -Force)
foreach($item in $items){
 if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Private runtime contains a reparse point'}
 if($item.PSIsContainer){$acl=New-Object Security.AccessControl.DirectorySecurity}else{$acl=New-Object Security.AccessControl.FileSecurity}
 $acl.SetAccessRuleProtection($true,$false)
 $acl.SetOwner($identity)
 foreach($sid in $sids){
  $principal=New-Object Security.Principal.SecurityIdentifier($sid)
  if($item.PSIsContainer){$rule=New-Object Security.AccessControl.FileSystemAccessRule($principal,'FullControl','ContainerInherit,ObjectInherit','None','Allow')}
  else{$rule=New-Object Security.AccessControl.FileSystemAccessRule($principal,'FullControl','Allow')}
  $acl.AddAccessRule($rule)
 }
 Set-Acl -LiteralPath $item.FullName -AclObject $acl
 $actual=Get-Acl -LiteralPath $item.FullName
 foreach($rule in $actual.Access){if($rule.AccessControlType -eq 'Allow' -and $sids -notcontains $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value){throw 'Private runtime ACL verification failed'}}
}
`;
    try{execFileSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(script.replace('__PATH__',encoded),'utf16le').toString('base64')],{windowsHide:true,timeout:30000,stdio:'pipe'});}
    catch{throw new Error('Cannot protect the private runtime ACL for this service identity');}
  }else{
    const visit=target=>{
      const stat=lstatSync(target);
      if(stat.isSymbolicLink()||(!stat.isFile()&&!stat.isDirectory()))throw new Error('Unexpected entry in private runtime');
      if(typeof process.getuid==='function'&&stat.uid!==process.getuid())throw new Error('Private runtime belongs to a different service identity');
      chmodSync(target,stat.isDirectory()?0o700:0o600);
      if(stat.isDirectory())for(const item of readdirSync(target))visit(path.join(target,item));
    };
    visit(root);
  }
  return root;
}
