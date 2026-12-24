// Serialized CommonJS program executed only inside the selected device's private job.
function targetWrite(a){
  const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),cp=require('node:child_process');
  const fail=(code)=>{throw new Error(code);};
  if(!path.isAbsolute(a.target))fail('ABSOLUTE_PATH_REQUIRED');
  const target=path.resolve(a.target),data=Buffer.from(a.content,'base64');
  const hash=file=>crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  const exists=fs.existsSync(target),initial=exists?fs.lstatSync(target):null;
  for(let current=exists?target:path.dirname(target);;current=path.dirname(current)){
    const stat=fs.lstatSync(current);if(stat.isSymbolicLink())fail('FILE_LINK_UNSUPPORTED');
    if(current===path.dirname(current))break;
  }
  if(initial&&initial.nlink>1)fail('FILE_HARDLINK_UNSUPPORTED');
  if(initial&&!initial.isFile())fail('REGULAR_FILE_REQUIRED');
  if(a.expected==='new'&&exists)fail('FILE_CONFLICT: target already exists');
  if(a.expected!=='new'&&(!exists||hash(target)!==a.expected))fail('FILE_CONFLICT: target changed');
  function powershell(options){
    const payload=Buffer.from(JSON.stringify(options),'utf8').toString('base64');
    const source=String.raw`$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$a=([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PAYLOAD__'))|ConvertFrom-Json)
$sections=[Security.AccessControl.AccessControlSections]::All
function NormalizedAces($list){
 $records=@(foreach($ace in $list){
  $bytes=New-Object byte[] $ace.BinaryLength
  $ace.GetBinaryForm($bytes,0)
  $copy=[Security.AccessControl.GenericAce]::CreateFromBinaryForm($bytes,0)
  $copy.AceFlags=[Security.AccessControl.AceFlags]([int]$copy.AceFlags -band (-bnot [int][Security.AccessControl.AceFlags]::Inherited))
  $copy.GetBinaryForm($bytes,0)
  [Convert]::ToBase64String($bytes)
 })
 [Array]::Sort($records,[StringComparer]::Ordinal)
 $records
}
function EffectiveSecurity($sddl){
 $raw=[Security.AccessControl.RawSecurityDescriptor]::new($sddl)
 $access=@(NormalizedAces $raw.DiscretionaryAcl)
 $audit=@(NormalizedAces $raw.SystemAcl)
 @([string]$raw.Owner,[string]$raw.Group,($null -eq $raw.DiscretionaryAcl),($access -join ';'),($null -eq $raw.SystemAcl),($audit -join ';'))|ConvertTo-Json -Compress
}
function AssertBackupOrder($sddl){
 $raw=[Security.AccessControl.RawSecurityDescriptor]::new($sddl);$allowed=$false
 foreach($ace in $raw.DiscretionaryAcl){
  if(([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly) -ne 0){continue}
  if($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed){$allowed=$true}
  elseif($ace.AceType -eq [Security.AccessControl.AceType]::AccessDenied){if($allowed){throw 'FILE_BACKUP_ACL_ORDER_UNSUPPORTED'}}
  else{throw 'FILE_BACKUP_ACL_UNSUPPORTED'}
 }
}
function HasInheritedAce($list){
 foreach($ace in $list){if(([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::Inherited) -ne 0){return $true}}
 return $false
}
function Metadata($file){
 $item=Get-Item -LiteralPath $file -Force
 if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'FILE_LINK_UNSUPPORTED'}
 $streams=@(Get-Item -LiteralPath $file -Stream * | Where-Object {$_.Stream -ne ':$DATA'})
 if($streams.Count -gt 0){throw 'FILE_STREAMS_UNSUPPORTED'}
 $acl=Get-Acl -LiteralPath $file -Audit
 @{sddl=$acl.GetSecurityDescriptorSddlForm($sections);attributes=[int]$item.Attributes;created=$item.CreationTimeUtc.ToString('o');written=$item.LastWriteTimeUtc.ToString('o');accessed=$item.LastAccessTimeUtc.ToString('o')}
}
if($a.mode -eq 'capture'){
 Metadata $a.target |ConvertTo-Json -Compress
}else{
 foreach($entry in $a.files){
  $acl=New-Object Security.AccessControl.FileSecurity
  $acl.SetSecurityDescriptorSddlForm($a.metadata.sddl,$sections)
  if($entry.backup){
   # A different parent cannot reproduce inherited entries. Freeze the complete
   # source permission/audit rules as explicit entries before writing any data.
   AssertBackupOrder $a.metadata.sddl
   $acl.SetAccessRuleProtection($true,$true)
   $acl.SetAuditRuleProtection($true,$true)
  }
  Set-Acl -LiteralPath $entry.path -AclObject $acl
  $actual=Metadata $entry.path
  if($entry.backup){
   $saved=Get-Acl -LiteralPath $entry.path -Audit
   $raw=[Security.AccessControl.RawSecurityDescriptor]::new($actual.sddl)
   if(-not $saved.AreAccessRulesProtected -or -not $saved.AreAuditRulesProtected -or (HasInheritedAce $raw.DiscretionaryAcl) -or (HasInheritedAce $raw.SystemAcl)){throw 'FILE_BACKUP_METADATA_VERIFY_FAILED'}
   AssertBackupOrder $actual.sddl
   if((EffectiveSecurity $actual.sddl) -ne (EffectiveSecurity $a.metadata.sddl)){throw 'FILE_BACKUP_METADATA_VERIFY_FAILED'}
  }elseif($actual.sddl -ne $a.metadata.sddl){throw 'FILE_METADATA_VERIFY_FAILED'}
  if($a.mode -eq 'restore'){
   [IO.File]::SetCreationTimeUtc($entry.path,[DateTime]::Parse($a.metadata.created).ToUniversalTime())
   if($entry.backup){
    [IO.File]::SetLastWriteTimeUtc($entry.path,[DateTime]::Parse($a.metadata.written).ToUniversalTime())
    [IO.File]::SetLastAccessTimeUtc($entry.path,[DateTime]::Parse($a.metadata.accessed).ToUniversalTime())
   }
   [IO.File]::SetAttributes($entry.path,[IO.FileAttributes]$a.metadata.attributes)
  }
 }
}
`;
    const result=cp.spawnSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(source.replace('__PAYLOAD__',payload),'utf16le').toString('base64')],{encoding:'utf8',windowsHide:true,timeout:20000,maxBuffer:1024*1024});
    if(result.error||result.status!==0)fail('FILE_METADATA_UNAVAILABLE: permission metadata could not be preserved');
    return options.mode==='capture'?JSON.parse(result.stdout.trim()):null;
  }
  const meta=exists?(process.platform==='win32'?powershell({mode:'capture',target}):{uid:initial.uid,gid:initial.gid,mode:initial.mode&0o7777}):null;
  function protect(files,restore=false){
    if(!exists)return;
    if(process.platform==='win32')powershell({mode:restore?'restore':'protect',metadata:meta,files});
    else for(const file of files){
      const attributes=['mode','ownership','xattr'];
      if(file.backup&&restore)attributes.push('timestamps');
      if(fs.existsSync('/sys/fs/selinux/enforce'))attributes.push('context');
      const result=cp.spawnSync('cp',['--attributes-only','--preserve='+attributes.join(','),'--no-target-directory','--',target,file.path],{encoding:'utf8',timeout:15000,windowsHide:true});
      if(result.error||result.status!==0)fail('FILE_METADATA_UNAVAILABLE: required GNU cp metadata preservation failed');
      const actual=fs.statSync(file.path);
      if(actual.uid!==meta.uid||actual.gid!==meta.gid||(actual.mode&0o7777)!==meta.mode)fail('FILE_METADATA_VERIFY_FAILED');
    }
  }
  const stamp=crypto.randomUUID(),temporary=path.join(path.dirname(target),'.abit-edit-'+stamp+'.tmp');
  const backup=exists?path.join(__dirname,'backup-'+stamp+path.extname(target)):null;
  const files=[{path:temporary,backup:false},...(backup?[{path:backup,backup:true}]:[])];
  let committed=false,backupComplete=false;
  try{
    for(const file of files){const fd=fs.openSync(file.path,'wx',0o600);fs.closeSync(fd);}
    // Apply restrictive original metadata before placing any data in temporary files.
    protect(files);
    const fd=fs.openSync(temporary,'r+');try{fs.writeFileSync(fd,data);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
    if(backup){
      const original=fs.readFileSync(target);
      if(crypto.createHash('sha256').update(original).digest('hex')!==a.expected)fail('FILE_CONFLICT: target changed during backup');
      const out=fs.openSync(backup,'r+');try{fs.writeFileSync(out,original);fs.fsyncSync(out);}finally{fs.closeSync(out);}
      protect(files,true);backupComplete=true;
      const current=fs.lstatSync(target);
      if(current.isSymbolicLink()||current.dev!==initial.dev||current.ino!==initial.ino||hash(target)!==a.expected)fail('FILE_CONFLICT: target changed during write');
      if(process.platform==='win32'){
        if(powershell({mode:'capture',target}).sddl!==meta.sddl)fail('FILE_CONFLICT: target security changed');
      }else if(current.uid!==meta.uid||current.gid!==meta.gid||(current.mode&0o7777)!==meta.mode)fail('FILE_CONFLICT: target permissions changed');
      fs.renameSync(temporary,target);
    }else{fs.linkSync(temporary,target);fs.unlinkSync(temporary);}
    committed=true;
    if(hash(target)!==crypto.createHash('sha256').update(data).digest('hex'))fail('POST_WRITE_VERIFY_FAILED');
    console.log(JSON.stringify({path:target,bytes:data.length,sha256:hash(target),backup,metadataPreserved:Boolean(meta),conflictCheck:'optimistic-sha256'}));
  }finally{
    try{fs.unlinkSync(temporary);}catch(error){if(error.code!=='ENOENT'&&committed)throw error;}
    if(backup&&!backupComplete)try{fs.unlinkSync(backup);}catch{}
  }
}
export function createFileWriteScript({target,content,expected}){
  return '('+targetWrite.toString()+')('+JSON.stringify({target,content:Buffer.from(content,'utf8').toString('base64'),expected})+');';
}
