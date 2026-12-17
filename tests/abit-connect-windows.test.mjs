import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { ensurePrivateDirectory } from '../src/abit-private-runtime.mjs';
import { WINDOWS_AGENT_PIN, WINDOWS_NODE_PIN, renderWindowsInstaller } from '../src/abit-device-pairing-release.mjs';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const filename=path.join(root,'scripts','abit-connect-windows.ps1');
const source=readFileSync(filename,'utf8');
const windows={skip:process.platform!=='win32'};
function quoted(value){return "'"+value.replaceAll("'","''")+"'";}
function run(t,body){
  const fixture=ensurePrivateDirectory(mkdtempSync(path.join(root,'.runtime','abit-connect-test-')));
  t.after(()=>rmSync(fixture,{recursive:true,force:true}));
  const script=path.join(fixture,'case.ps1');
  const content="$ErrorActionPreference='Stop'\n. "+quoted(filename)+"\n$Fixture="+quoted(fixture)+"\n"+common+"\n"+body+"\nWrite-Output 'ABIT_TEST_PASS'\n";
  writeFileSync(script,content);
  const result=spawnSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',script],{cwd:root,encoding:'utf8',windowsHide:true,timeout:90000,maxBuffer:1048576});
  assert.equal(result.status,0,String(result.error||'')+result.stdout+result.stderr);
  assert.match(result.stdout,/ABIT_TEST_PASS/);
}

const common = String.raw`
function Assert-True([bool]$Value,[string]$Message) { if (-not $Value) { throw $Message } }
function Assert-Code([string]$Expected,[scriptblock]$Action) {
  try { $null=& $Action; throw ('Expected '+$Expected) }
  catch { if ($_.Exception.Data['AbitCode'] -cne $Expected) { throw ('Expected '+$Expected+'; received '+$_.Exception.Data['AbitCode']) } }
}
function Hash-Bytes([byte[]]$Bytes,[string]$Name='SHA384') {
  $algorithm=[Security.Cryptography.HashAlgorithm]::Create($Name)
  try { return ([BitConverter]::ToString($algorithm.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() } finally { $algorithm.Dispose() }
}
function New-TestPair {
  $hex='ab'*48
  $bytes=New-Object byte[] 48
  for($i=0;$i -lt 48;$i++){$bytes[$i]=0xab}
  $group='mesh/console/'+[Convert]::ToBase64String($bytes).Replace('+','@').Replace('/','$')
  $settings=[Text.Encoding]::UTF8.GetBytes(('MeshName=Fixture','MeshType=2',('MeshID=0x'+$hex),('ServerID='+('cd'*48)),'MeshServer=wss://mcp.abit.ai:443/console/agent.ashx','webSocketMaskOverride=1','translation={"en":{"label":"Synthetic"}}') -join [Environment]::NewLine)
  $start=[pscustomobject]@{protocolVersion=1;pairingId='0b6c0aa8-a692-4d5a-9d03-ce6c6dd414ad';userCode='ABCD-EFGH';deviceToken=('t'*43);verificationUri=$script:AbitPublicOrigin+'/pair/approve';expiresAt=(Get-AbitNow)+600;intervalSeconds=5}
  $package=[pscustomobject]@{
    protocolVersion=1;pairingId=$start.pairingId;publicOrigin=$script:AbitPublicOrigin;expiresAt=$start.expiresAt;platform='win32';architecture='x64'
    ownerUserId='user/console/~oidc:synthetic-subject';groupId=$group
    nativeAgent=[pscustomobject]@{url=($script:AbitPublicOrigin+'/pair/device/agent?pairingId='+$start.pairingId);sha384=$script:AbitAgentSHA384;size=$script:AbitAgentBytes}
    settingsBase64=[Convert]::ToBase64String($settings);settingsSha384=(Hash-Bytes $settings)
    bootstrap=[pscustomobject]@{url=($script:AbitPublicOrigin+'/install/windows-bootstrap.ps1');sha256=('a'*64)}
    nodeRuntime=[pscustomobject]@{version=$script:AbitNodeVersion;url=$script:AbitNodeUrl;sha256=$script:AbitNodeSHA256}
  }
  return [pscustomobject]@{Start=$start;Package=$package;Settings=$settings}
}
`;

const manifest = String.raw`
$pair=New-TestPair
$received=Assert-AbitManifest $pair.Package $pair.Start
Assert-True ([Convert]::ToBase64String($received) -ceq $pair.Package.settingsBase64) 'Valid settings bytes were changed'
$pair.Package.publicOrigin='https://another.invalid'
Assert-Code 'PACKAGE_IDENTITY_INVALID' {Assert-AbitManifest $pair.Package $pair.Start}
$pair=New-TestPair;$pair.Package.nodeRuntime.sha256='0'*64
Assert-Code 'NODE_PACKAGE_NOT_APPROVED' {Assert-AbitManifest $pair.Package $pair.Start}
$pair=New-TestPair;$pair.Package.nativeAgent.url='https://another.invalid/agent'
Assert-Code 'NATIVE_PACKAGE_NOT_APPROVED' {Assert-AbitManifest $pair.Package $pair.Start}
$pair=New-TestPair;$pair.Package.groupId='mesh/console/'+('A'*64)
Assert-Code 'SETTINGS_GROUP_MISMATCH' {Assert-AbitManifest $pair.Package $pair.Start}
$pair=New-TestPair;$pair.Package.settingsSha384='f'*96
Assert-Code 'SETTINGS_HASH_MISMATCH' {Assert-AbitManifest $pair.Package $pair.Start}
$pair=New-TestPair;$pair.Start.expiresAt=(Get-AbitNow)-1;$pair.Package.expiresAt=$pair.Start.expiresAt
Assert-Code 'PAIRING_EXPIRED' {Assert-AbitManifest $pair.Package $pair.Start}
$pair=New-TestPair
foreach($suffix in @('meshServiceName=Other service','fileName=..\another.exe',('MeshID=0x'+('aa'*48)))){
  $bytes=[Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($pair.Settings)+[Environment]::NewLine+$suffix)
  Assert-Code 'SETTINGS_OVERRIDE_DENIED' {Read-AbitSettings $bytes}
}
$bytes=[Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($pair.Settings).Replace('MeshName=Fixture',('MeshName=Fixture'+[char]0)))
Assert-Code 'SETTINGS_CONTROL_DENIED' {Read-AbitSettings $bytes}
$pair=New-TestPair
$poll=[pscustomobject]@{pairingId=$pair.Start.pairingId;expiresAt=$pair.Start.expiresAt;state='approved';intervalSeconds=5;ownerUserId=$pair.Package.ownerUserId;groupId=$pair.Package.groupId}
Assert-AbitPoll $poll $pair.Start
$poll.state='revoked';Assert-Code 'PAIRING_REVOKED' {Assert-AbitPoll $poll $pair.Start}
$poll.state='approved';$poll.intervalSeconds=1;Assert-Code 'POLL_INTERVAL_INVALID' {Assert-AbitPoll $poll $pair.Start}
$proxyBytes=[Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($pair.Settings)+[Environment]::NewLine+'ignoreProxyFile=1')
$null=Read-AbitSettings $proxyBytes
$proxyBytes=[Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($pair.Settings)+[Environment]::NewLine+'ignoreProxyFile=0')
Assert-Code 'SETTINGS_OVERRIDE_DENIED' {Read-AbitSettings $proxyBytes}
Assert-Code 'ARTIFACT_ORIGIN_DENIED' {Assert-AbitHubUri 'https://mcp.abit.ai.evil.invalid/install/windows.ps1'}
Assert-Code 'NODE_ORIGIN_DENIED' {Invoke-AbitHttp -Uri 'https://nodejs.org/dist/another.zip' -OfficialNode}
`;

const privacy = String.raw`
$private=Join-Path $Fixture 'private'
New-AbitPrivateDirectory $private
$file=Join-Path $private 'receipt.json'
Write-AbitPrivateJson $file @{phase='first';value='synthetic-private'}
Write-AbitPrivateJson $file @{phase='second';value='synthetic-private'}
Assert-True ((Read-AbitPrivateJson $file).phase -ceq 'second') 'Atomic private receipt replacement failed'
Assert-AbitPrivatePath $file
$acl=Get-Acl -LiteralPath $file
$users=New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')
$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($users,'Read','Allow')))
Set-Acl -LiteralPath $file -AclObject $acl
Assert-Code 'PRIVATE_ACL_REQUIRED' {Read-AbitPrivateJson $file}
$unsafe=Join-Path $Fixture 'unsafe'
$null=New-Item -ItemType Directory -Path $unsafe
$acl=Get-Acl -LiteralPath $unsafe
$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($users,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')))
Set-Acl -LiteralPath $unsafe -AclObject $acl
$newFile=Join-Path $unsafe 'must-not-write.json'
Assert-Code 'PRIVATE_ACL_REQUIRED' {Write-AbitPrivateBytes $newFile ([Text.Encoding]::UTF8.GetBytes('never-written'))}
Assert-True (-not (Test-Path -LiteralPath $newFile)) 'Private bytes were written to unsafe directory'
$nullDacl=Join-Path $Fixture 'null-dacl.txt'
Write-AbitPrivateBytes $nullDacl ([Text.Encoding]::UTF8.GetBytes('synthetic'))
$before=(Get-Acl -LiteralPath $nullDacl).Sddl
try {
  $acl=Get-Acl -LiteralPath $nullDacl
  $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:NO_ACCESS_CONTROL',[Security.AccessControl.AccessControlSections]::Access)
  Set-Acl -LiteralPath $nullDacl -AclObject $acl
  Assert-Code 'PRIVATE_ACL_REQUIRED' {Read-AbitPrivateJson $nullDacl}
} finally {
  $restore=Get-Acl -LiteralPath $nullDacl
  $restore.SetSecurityDescriptorSddlForm($before)
  Set-Acl -LiteralPath $nullDacl -AclObject $restore
}
`;

const archive = String.raw`
$programFiles=Join-Path $Fixture 'Program Files'
New-AbitPrivateDirectory $programFiles
function Get-AbitNativeProgramFiles {return $programFiles}
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
function New-Zip([string]$Name,[string[]]$Entries){
  $archive=Join-Path $Fixture $Name
  $zip=[IO.Compression.ZipFile]::Open($archive,[IO.Compression.ZipArchiveMode]::Create)
  try {
    foreach($entryName in $Entries){
      $entry=$zip.CreateEntry($entryName)
      $stream=$entry.Open();$bytes=[Text.Encoding]::UTF8.GetBytes('synthetic')
      try{$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
    }
  }finally{$zip.Dispose()}
  return $archive
}
$prefix='node-v24.24.0-win-x64/'
$archive=New-Zip 'wrong-root.zip' @('untrusted/node.exe','untrusted/a','untrusted/b')
$script:AbitNodeSHA256=(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
Assert-Code 'NODE_ARCHIVE_LAYOUT_INVALID' {Install-AbitNodeRuntime $archive}
$archive=New-Zip 'traversal.zip' @(($prefix+'node.exe'),($prefix+'../outside'),($prefix+'a'))
$script:AbitNodeSHA256=(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
Assert-Code 'NODE_ARCHIVE_PATH_INVALID' {Install-AbitNodeRuntime $archive}
$archive=New-Zip 'case-collision.zip' @(($prefix+'node.exe'),($prefix+'NODE.EXE'),($prefix+'a'))
$script:AbitNodeSHA256=(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
Assert-Code 'NODE_ARCHIVE_DUPLICATE' {Install-AbitNodeRuntime $archive}
Assert-True (-not (Test-Path -LiteralPath (Join-Path $programFiles 'ABiT Remote\runtime'))) 'Rejected archive was installed'
Assert-True (@(Get-ChildItem -LiteralPath (Join-Path $programFiles 'ABiT Remote') -Force).Count -eq 0) 'Owned archive staging leaked'
`;

const flow = String.raw`
$programData=Join-Path $Fixture 'ProgramData'
$programFiles=Join-Path $Fixture 'Program Files'
New-AbitPrivateDirectory $programData;New-AbitPrivateDirectory $programFiles
$env:ProgramData=$programData
$script:Installed=$false;$script:PackageCalls=0;$script:BootstrapCalls=0;$script:BindCalls=0;$script:HttpCalls=0
$script:PackageUncertain=$false;$script:WrongConnectedId=$false
$nativeBytes=New-Object byte[] $script:AbitAgentBytes
$script:AbitAgentSHA384=Hash-Bytes $nativeBytes
$script:AbitNodeSHA256=Hash-Bytes ([Text.Encoding]::UTF8.GetBytes('synthetic-zip')) 'SHA256'
$script:Pair=New-TestPair
$script:Pair.Package.bootstrap.sha256=Hash-Bytes ([Text.Encoding]::UTF8.GetBytes('synthetic-bootstrap')) 'SHA256'
$script:Native=[pscustomobject]@{Hex=('11'*48);NodeId=('node/console/'+[Convert]::ToBase64String((New-Object byte[] 48)).Replace('+','@').Replace('/','$'))}
$runtime=Join-Path $programFiles 'ABiT Remote\runtime'
$binary=Join-Path $programFiles 'Mesh Agent\MeshAgent.exe'
$node=Join-Path $runtime 'node.exe'
$script:FakeService=[pscustomobject]@{Name='Mesh Agent';State='Running';StartMode='Auto';StartName='LocalSystem';PathName=('"'+$binary+'"')}
function Get-AbitNativeProgramFiles {return $programFiles}
function Get-AbitMeshServices {if($script:Installed){return @($script:FakeService)};return @()}
function Get-CimInstance {param($ClassName,$Filter) if($ClassName -eq 'Win32_Processor'){return [pscustomobject]@{Architecture=9}};if($ClassName -eq 'Win32_Service'){return $script:FakeService};throw 'Unexpected CIM call'}
function Start-Process {param($FilePath) if($FilePath -cne $script:Pair.Start.verificationUri){throw 'Unexpected browser launch'}}
function Start-Sleep {param($Seconds) Assert-True ($Seconds -ge 5) 'Polling too fast'}
function Install-AbitNodeRuntime {
  param($Archive)
  New-AbitPrivateDirectory (Join-Path $programFiles 'ABiT Remote');New-AbitPrivateDirectory $runtime
  Write-AbitPrivateBytes $node ([Text.Encoding]::UTF8.GetBytes('synthetic-node'))
  return $node
}
function Assert-AbitNodeRuntime {param($Directory) Assert-True ($Directory -ceq $runtime) 'Unexpected runtime path';return $node}
function Get-AbitServiceExecutable {param($Service) Assert-True ($Service.Name -ceq 'Mesh Agent') 'Wrong service';return $binary}
function Get-AbitNodeIdentity {param($Binary) Assert-True ($Binary -ceq $binary) 'Wrong binary identity query';return $script:Native}
function Get-AbitRecoveryPolicy {param($ServiceName) return [pscustomobject]@{ResetSeconds=7200;Types=@(1,1,1);Delays=@(5000,5000,5000);NonCrashFailures=$true}}
function Set-AbitNewServiceRecovery {param($Service) return $script:FakeService}
function Invoke-AbitProcess {
  param($Executable,$Arguments,$Directory,$TimeoutSeconds)
  Assert-True ($Executable.EndsWith('powershell.exe')) 'Unexpected executable'
  Assert-True ($Arguments -contains '-Install') 'Bootstrap not explicitly activated'
  $script:BootstrapCalls++
  New-AbitPrivateDirectory (Join-Path $programFiles 'Mesh Agent')
  Write-AbitPrivateBytes $binary $nativeBytes
  Write-AbitPrivateBytes ([IO.Path]::ChangeExtension($binary,'.msh')) $script:Pair.Settings
  $script:Installed=$true
  return [pscustomobject]@{ExitCode=0;Stdout='';Stderr=''}
}
function Invoke-AbitHttp {
  param($Uri,$Method='GET',$Body,$Token,$Destination,$MaximumBytes,[switch]$OfficialNode)
  $script:HttpCalls++
  if($Uri.EndsWith('/pair/device/start')){return $script:Pair.Start}
  if($Uri.EndsWith('/pair/device/poll')){
    $state=if($script:BindCalls){'connected'}else{'approved'}
    $value=[ordered]@{pairingId=$script:Pair.Start.pairingId;expiresAt=$script:Pair.Start.expiresAt;intervalSeconds=5;state=$state;ownerUserId=$script:Pair.Package.ownerUserId;groupId=$script:Pair.Package.groupId}
    if($script:BindCalls){$value.nodeId=if($script:WrongConnectedId){'node/console/'+('B'*64)}else{$script:Native.NodeId};$value.online=$true}
    return [pscustomobject]$value
  }
  if($Uri.EndsWith('/pair/device/package')){
    $script:PackageCalls++
    if($script:PackageUncertain){throw 'Synthetic uncertain network result'}
    return $script:Pair.Package
  }
  if($Uri.EndsWith('/pair/device/bind')){
    $script:BindCalls++
    Assert-True ($Body.nodeIdHex -ceq $script:Native.Hex) 'Wrong bind field/value'
    return [pscustomobject]@{pairingId=$script:Pair.Start.pairingId;state='bound';nodeId=$script:Native.NodeId}
  }
  if($Destination){
    if($Uri -ceq $script:Pair.Package.nativeAgent.url){Assert-True ($Token -ceq $script:Pair.Start.deviceToken) 'Missing artifact token';Write-AbitPrivateBytes $Destination $nativeBytes;return}
    if($Uri -ceq $script:Pair.Package.bootstrap.url){Write-AbitPrivateBytes $Destination ([Text.Encoding]::UTF8.GetBytes('synthetic-bootstrap'));return}
    if($Uri -ceq $script:AbitNodeUrl -and $OfficialNode){Assert-True (-not $Token) 'Device token sent to Node';Write-AbitPrivateBytes $Destination ([Text.Encoding]::UTF8.GetBytes('synthetic-zip'));return}
  }
  throw 'Unexpected network operation'
}
`;

const success = String.raw`
$result=Invoke-AbitConnect
Assert-True ($result.status -ceq 'connected') 'Successful identity proof not returned'
Assert-True ($script:PackageCalls -eq 1 -and $script:BootstrapCalls -eq 1 -and $script:BindCalls -eq 1) 'Mutation duplicated'
$receiptPath=Join-Path $programData 'ABiT Remote\installation.json'
$receipt=Read-AbitPrivateJson $receiptPath
Assert-True ($receipt.ownerUserId -ceq $script:Pair.Package.ownerUserId -and $receipt.groupId -ceq $script:Pair.Package.groupId -and $receipt.nodeId -ceq $script:Native.NodeId) 'Receipt identity mismatch'
$receiptBytes=[IO.File]::ReadAllText($receiptPath)
Assert-True (-not $receiptBytes.Contains($script:Pair.Start.deviceToken) -and -not $receiptBytes.Contains($script:Pair.Package.settingsBase64)) 'Transient secret retained in ownership receipt'
Assert-True (-not (Test-Path -LiteralPath (Join-Path $programData 'ABiT Remote\pending-installation.json'))) 'Transient package journal retained'
$beforeCalls=$script:HttpCalls
$again=Invoke-AbitConnect
Assert-True ($again.status -ceq 'already-installed' -and $script:HttpCalls -eq $beforeCalls -and $script:BootstrapCalls -eq 1) 'Repeat install changed identity or reapproved'
Assert-True ([IO.File]::ReadAllText($receiptPath) -ceq $receiptBytes) 'Repeat install rewrote ownership receipt'
`;

const uncertain = String.raw`
$script:PackageUncertain=$true
try{$null=Invoke-AbitConnect;throw 'Expected uncertain package failure'}catch{if($_.Exception.Message -eq 'Expected uncertain package failure'){throw}}
$pending=Read-AbitPrivateJson (Join-Path $programData 'ABiT Remote\pending-installation.json')
Assert-True ($pending.phase -ceq 'package-requesting' -and $pending.reviewRequired) 'Uncertain one-use boundary not retained'
Assert-True ($script:PackageCalls -eq 1 -and $script:BootstrapCalls -eq 0) 'Unknown redemption was replayed/installed'
Assert-Code 'PREVIOUS_INSTALLATION_REQUIRES_REVIEW' {Invoke-AbitConnect}
Assert-True ($script:PackageCalls -eq 1) 'Retry redeemed an uncertain package'
Assert-True (-not (Test-Path -LiteralPath (Join-Path $programData 'ABiT Remote\installation.json'))) 'Uncertain result claimed success'
`;

const wrongNode = String.raw`
$script:WrongConnectedId=$true
Assert-Code 'NATIVE_IDENTITY_CHANGED' {Invoke-AbitConnect}
Assert-True ($script:BootstrapCalls -eq 1 -and $script:BindCalls -eq 1) 'Expected isolated install/bind not exercised'
Assert-True (-not (Test-Path -LiteralPath (Join-Path $programData 'ABiT Remote\installation.json'))) 'Wrong native device claimed connected'
$pending=Read-AbitPrivateJson (Join-Path $programData 'ABiT Remote\pending-installation.json')
Assert-True ($pending.phase -ceq 'bound-awaiting-connection' -and $pending.reviewRequired) 'Installed-but-unconfirmed state was lost'
`;

const foreign = String.raw`
$script:Installed=$true
Assert-Code 'EXISTING_AGENT_REQUIRES_REVIEW' {Invoke-AbitConnect}
Assert-True ($script:HttpCalls -eq 0 -and $script:BootstrapCalls -eq 0) 'Existing unowned agent was changed or paired'
`;


test('public Windows script and gateway release pins agree, with one fixed-origin marker',()=>{
  assert.equal(source.split("$script:AbitPublicOrigin='https://mcp.abit.ai'").length,2);
  for(const value of [WINDOWS_AGENT_PIN.sha384,WINDOWS_NODE_PIN.version,WINDOWS_NODE_PIN.url,WINDOWS_NODE_PIN.sha256]) assert.ok(source.includes(value));
  const rendered=renderWindowsInstaller(source,'https://fixture.example.invalid');
  assert.ok(rendered.includes("$script:AbitPublicOrigin='https://fixture.example.invalid'"));
  assert.equal(rendered.includes('https://mcp.abit.ai'),false);
});


const expiredApprovalPolicy=String.raw`
. ./scripts/abit-connect-windows.ps1
function Check([bool]$Ok,[string]$Message) { if (-not $Ok) { throw $Message } }
function Get-Record {
  [pscustomobject]@{schema='abit-windows-agent-pending/v1';phase='awaiting-approval';publicOrigin=$script:AbitPublicOrigin;hostname='HOST-ONE';pairingId='0b6c0aa8-a692-4d5a-9d03-ce6c6dd414ad';expiresAt=999;reviewRequired=$true;lastErrorCode='INSTALLATION_IO_FAILED';lastFailure=@{stage='awaiting-approval';category='network'}}
}
Check (Test-AbitExpiredApprovalRecord (Get-Record) 'host-one' 1000) 'Expired pre-package network failure should be recoverable'
$timeoutRecord=Get-Record
$timeoutRecord.lastErrorCode='PAIRING_EXPIRED'
$timeoutRecord.lastFailure.category='checked-error'
Check (Test-AbitExpiredApprovalRecord $timeoutRecord 'HOST-ONE' 1000) 'Ordinary pre-package expiry should be recoverable'
$timeoutRecord.phase='package-requesting'
Check (-not (Test-AbitExpiredApprovalRecord $timeoutRecord 'HOST-ONE' 1000)) 'Unknown package redemption must never restart'

foreach($change in @(
  @{phase='package-requesting'},@{phase='native-install-started'},@{phase='bound-awaiting-connection'},
  @{schema='wrong'},@{expiresAt=1001},@{expiresAt='999'},@{expiresAt=0},@{hostname='another'},
  @{publicOrigin='https://wrong.invalid'},@{pairingId='..\wrong'},@{reviewRequired='true'},
  @{lastErrorCode='PAIRING_REVOKED'},@{lastFailure=@{stage='awaiting-approval';category='operation'}},@{lastFailure=@{stage='native-installation';category='network'}}
)) {
  $record=Get-Record
  foreach($key in $change.Keys) { $record.$key=$change[$key] }
  Check (-not (Test-AbitExpiredApprovalRecord $record 'HOST-ONE' 1000)) ('Unexpected recovery: '+($change.Keys -join ','))
}
foreach($property in @('package','nodeId','stage')) {
  $record=Get-Record
  $record | Add-Member -NotePropertyName $property -NotePropertyValue $null
  Check (-not (Test-AbitExpiredApprovalRecord $record 'HOST-ONE' 1000)) ('Unexpected pending field: '+$property)
}
'ABIT_TEST_PASS'
`;

const approvalShell=process.platform==='win32'?'powershell.exe':'pwsh';
const approvalShellAvailable=spawnSync(approvalShell,['-NoProfile','-NonInteractive','-Command','exit 0'],{stdio:'ignore'}).status===0;
test('expired interrupted approval is recoverable only before package redemption', {skip:!approvalShellAvailable},()=>{
  const body="$ErrorActionPreference='Stop'\n"+expiredApprovalPolicy;
  const result=spawnSync(approvalShell,['-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(body,'utf16le').toString('base64')],{cwd:root,encoding:'utf8',timeout:15000});
  assert.equal(result.status,0,String(result.error||'')+result.stdout+result.stderr);
  assert.match(result.stdout,/ABIT_TEST_PASS/);
});
const expiredApprovalArchive = String.raw`
$state=Join-Path $Fixture 'state'
New-AbitPrivateDirectory $state
$script:AbitFixtureProgramFiles=Join-Path $Fixture 'program'
$script:AbitFixtureService=$false
function Get-AbitNativeProgramFiles { return $script:AbitFixtureProgramFiles }
function Get-AbitMeshServices {
  if ($script:AbitFixtureService) { return [pscustomobject]@{Name='Synthetic fixture'} }
}
$originalProgramData=$env:ProgramData
$env:ProgramData=Join-Path $Fixture 'program-data'
try {
  $pending=Join-Path $state 'pending-installation.json'
  $receipt=Join-Path $state 'receipt.json'
  $lockPath=Join-Path $state 'installation.lock'
  $record=@{
    schema='abit-windows-agent-pending/v1'; phase='awaiting-approval'
    publicOrigin=$script:AbitPublicOrigin; hostname=$env:COMPUTERNAME
    pairingId='0b6c0aa8-a692-4d5a-9d03-ce6c6dd414ad'; deviceToken=('t'*43)
    expiresAt=(Get-AbitNow)-120; lastErrorCode='INSTALLATION_IO_FAILED'; reviewRequired=$true
    lastFailure=@{category='network';stage='awaiting-approval'}
  }
  Write-AbitPrivateJson $pending $record
  $digest=(Get-FileHash -LiteralPath $pending -Algorithm SHA256).Hash
  $acl=(Get-Acl -LiteralPath $pending).Sddl
  $archive=Join-Path $state ('expired-approval-'+$record.pairingId+'.json')
  $lock=New-AbitPrivateFile $lockPath
  try {
    $script:AbitFixtureService=$true
    Assert-Code 'PREVIOUS_INSTALLATION_REQUIRES_REVIEW' { Move-AbitExpiredApprovalAside $state $pending $receipt }
    $script:AbitFixtureService=$false
    $package=Join-Path $state 'package-fixture'
    New-AbitPrivateDirectory $package
    Assert-Code 'PREVIOUS_INSTALLATION_REQUIRES_REVIEW' { Move-AbitExpiredApprovalAside $state $pending $receipt }
    [IO.Directory]::Delete($package)
    Assert-True (Test-Path -LiteralPath $pending) 'Blocked recovery changed the original record'
    Assert-True (-not (Test-Path -LiteralPath $archive)) 'Blocked recovery created an archive'
    Move-AbitExpiredApprovalAside $state $pending $receipt
    Assert-True (-not (Test-Path -LiteralPath $pending)) 'Expired record was not moved'
    Assert-True ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ceq $digest) 'Archive bytes changed'
    Assert-True ((Get-Acl -LiteralPath $archive).Sddl -ceq $acl) 'Archive ACL changed'
    Assert-True (-not (Test-Path -LiteralPath $receipt)) 'Recovery created an install receipt'
    Write-AbitPrivateJson $pending $record
    Assert-Code 'PREVIOUS_INSTALLATION_REQUIRES_REVIEW' { Move-AbitExpiredApprovalAside $state $pending $receipt }
    Assert-True ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ceq $digest) 'Existing archive overwritten'
  } finally { $lock.Dispose() }
} finally { $env:ProgramData=$originalProgramData }
`;

test('Windows expired approval archives exact private bytes and refuses active install evidence',windows,t=>run(t,expiredApprovalArchive));
test('Windows manifest binds origin, owner group, exact packages, expiry and safe settings',windows,t=>run(t,manifest));
test('Windows private records reject unsafe read/write ACLs and replace only owned records',windows,t=>run(t,privacy));
test('Windows Node extraction rejects wrong roots, traversal and case collisions before runtime commit',windows,t=>run(t,archive));
test('Windows orchestrator records only exact online identity and repeats as a read-only no-op',windows,t=>run(t,flow+success));
test('Windows orchestrator retains uncertain package redemption and never replays it',windows,t=>run(t,flow+uncertain));
test('Windows orchestrator refuses a different final native node and preserves waiting state',windows,t=>run(t,flow+wrongNode));
test('Windows orchestrator refuses unowned existing agents before any pairing or installation',windows,t=>run(t,flow+foreign));


test('Windows IEX preserves the interactive host while file invocation returns sanitized status codes',windows,t=>{
  const fixture=ensurePrivateDirectory(mkdtempSync(path.join(root,'.runtime','abit-connect-entrypoint-')));
  t.after(()=>rmSync(fixture,{recursive:true,force:true}));
  const anchor='$result=Invoke-AbitConnect';
  assert.equal(source.split(anchor).length,2);
  for(const [label,replacement,expected] of [
    ['failure',"Stop-AbitInstall 'SYNTHETIC_FAILURE'; $result=$null",1],
    ['existing-agent',"Stop-AbitInstall 'EXISTING_AGENT_REQUIRES_REVIEW'; $result=$null",1],
    ['stopped',"$result=[pscustomobject]@{status='already-installed';serviceRunning=$false}",2],
    ['connected',"$result=[pscustomobject]@{status='connected';serviceRunning=$true}",0]
  ]){
    const script=path.join(fixture,label+'.ps1');
    writeFileSync(script,source.replace(anchor,replacement));
    const file=spawnSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',script],{encoding:'utf8',windowsHide:true,timeout:15000,maxBuffer:1048576});
    assert.equal(file.status,expected,file.stdout+file.stderr);
    if(label==='existing-agent') {
      assert.match(file.stdout,/grant your authorized account access to this existing device/);
      assert.match(file.stdout,/Do not uninstall the agent/);
    }
    const command="$ErrorActionPreference='Stop'; $global:LASTEXITCODE=123; Invoke-Expression ([IO.File]::ReadAllText("+quoted(script)+")); if($global:LASTEXITCODE -ne "+expected+"){throw 'Exit status was lost'}; Write-Output 'INTERACTIVE_HOST_REMAINED_OPEN'";
    const inline=spawnSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(command,'utf16le').toString('base64')],{encoding:'utf8',windowsHide:true,timeout:15000,maxBuffer:1048576});
    assert.equal(inline.status,0,inline.stdout+inline.stderr);
    assert.match(inline.stdout,/INTERACTIVE_HOST_REMAINED_OPEN/);
    if(inline.stderr){
      // EncodedCommand serializes normal host/progress messages on stderr as CLIXML.
      assert.match(inline.stderr,/^#< CLIXML/);
      const streams=[...inline.stderr.matchAll(/\bS="([^"]+)"/g)].map(match=>match[1].toLowerCase());
      assert.ok(streams.length>0&&streams.every(stream=>['information','progress'].includes(stream)),inline.stderr);
    }
  }
});


test('Windows Node extraction installs a valid private runtime and preserves repeat identity',windows,t=>run(t,String.raw`
$programFiles=Join-Path $Fixture 'Program Files'
New-AbitPrivateDirectory $programFiles
function Get-AbitNativeProgramFiles {return $programFiles}
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=Join-Path $Fixture 'valid-runtime.zip'
$prefix='node-v24.24.0-win-x64/'
$files=[ordered]@{
  'node.exe'='synthetic-node-executable'
  'node_modules/npm/bin/npm-cli.js'='synthetic-npm-cli'
  'LICENSE'='synthetic-license'
}
$zip=[IO.Compression.ZipFile]::Open($archive,[IO.Compression.ZipArchiveMode]::Create)
try {
  $null=$zip.CreateEntry($prefix)
  foreach($name in $files.Keys){
    $entry=$zip.CreateEntry($prefix+$name)
    $stream=$entry.Open()
    $bytes=[Text.Encoding]::UTF8.GetBytes($files[$name])
    try{$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
  }
}finally{$zip.Dispose()}
$script:AbitNodeSHA256=(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
function Invoke-AbitProcess {
  param($Executable,$Arguments,$Directory,$TimeoutSeconds)
  Assert-True ($Executable -ceq (Join-Path $Directory 'node.exe')) 'Runtime version probe used a different executable'
  Assert-True ($Arguments.Count -eq 1 -and $Arguments[0] -ceq '--version') 'Unexpected runtime invocation'
  Assert-True ([IO.File]::ReadAllText($Executable) -ceq 'synthetic-node-executable') 'Version probe ran before verified bytes were extracted'
  return [pscustomobject]@{ExitCode=0;Stdout=('v'+$script:AbitNodeVersion+[Environment]::NewLine);Stderr=''}
}
try {$node=Install-AbitNodeRuntime $archive}
catch {
  Write-Output ('REAL_EXTRACTION_FAILURE type='+$_.Exception.GetType().FullName+' stack='+$_.ScriptStackTrace)
  throw
}
$runtime=Join-Path $programFiles 'ABiT Remote\runtime'
Assert-True ($node -ceq (Join-Path $runtime 'node.exe')) 'Runtime did not commit to the intended path'
Assert-AbitPrivatePath $runtime -Directory
foreach($name in $files.Keys){
  $target=Join-Path $runtime $name.Replace('/','\')
  Assert-AbitPrivatePath $target
  Assert-True ([IO.File]::ReadAllText($target) -ceq $files[$name]) 'Extracted bytes differed from the validated archive'
}
$recordPath=Join-Path $runtime 'abit-runtime.json'
$record=Read-AbitPrivateJson $recordPath
Assert-True ($record.archiveSHA256 -ceq $script:AbitNodeSHA256 -and $record.version -ceq $script:AbitNodeVersion) 'Runtime receipt did not retain the pinned artifact identity'
Assert-True ($record.nodeSHA256 -ceq (Get-FileHash -LiteralPath $node -Algorithm SHA256).Hash.ToLowerInvariant()) 'Node digest in runtime receipt differed'
Assert-True ($record.npmSHA256 -ceq (Get-FileHash -LiteralPath (Join-Path $runtime 'node_modules\npm\bin\npm-cli.js') -Algorithm SHA256).Hash.ToLowerInvariant()) 'Npm digest in runtime receipt differed'
$before=[IO.File]::ReadAllText($recordPath)
$again=Install-AbitNodeRuntime $archive
Assert-True ($again -ceq $node -and [IO.File]::ReadAllText($recordPath) -ceq $before) 'Repeated runtime install rewrote the established identity'
$children=@(Get-ChildItem -LiteralPath (Join-Path $programFiles 'ABiT Remote') -Force)
Assert-True ($children.Count -eq 1 -and $children[0].Name -ceq 'runtime') 'Completed runtime install left a staging tree'
`));


test('Windows Node download retries only one exact public mirror and preserves hash and privacy gates',windows,t=>run(t,String.raw`
$download=Join-Path $Fixture 'download'
New-AbitPrivateDirectory $download
$script:ExpectedArchive=[Text.Encoding]::UTF8.GetBytes('verified-synthetic-node-archive')
$script:AbitNodeSHA256=Hash-Bytes $script:ExpectedArchive 'SHA256'
$script:Mode='network';$script:MirrorMode='good';$script:HttpCalls=@()
function Throw-TestTransfer([string]$Stage,[bool]$Official) {
  try {throw (New-Object IO.IOException('synthetic-private-message-token-do-not-record'))}
  catch {Add-AbitHttpFailureData $_ $Stage $Official;throw}
}
function Invoke-AbitHttp {
  param($Uri,$Method='GET',$Body,$Token,$Destination,$MaximumBytes,[switch]$OfficialNode)
  $script:HttpCalls+=([pscustomobject]@{Uri=$Uri;Official=[bool]$OfficialNode;HasToken=[bool]$Token})
  Assert-True ($Method -ceq 'GET' -and -not $Token -and -not $Body) 'Node download forwarded credentials or a request body'
  Assert-True ($MaximumBytes -eq 134217728) 'Node download lost its byte limit'
  if($Uri -ceq $script:AbitNodeUrl){
    Assert-True ([bool]$OfficialNode) 'Primary download lost its exact official URL gate'
    if($script:Mode -ceq 'network'){Throw-TestTransfer 'network-read' $true}
    if($script:Mode -ceq 'partial'){Write-AbitPrivateBytes $Destination ([Text.Encoding]::UTF8.GetBytes('partial'));Throw-TestTransfer 'network-read' $true}
    if($script:Mode -ceq 'file'){Throw-TestTransfer 'write-destination' $true}
    if($script:Mode -ceq 'http'){Stop-AbitInstall 'HTTP_503'}
    $bytes=if($script:Mode -ceq 'hash'){[Text.Encoding]::UTF8.GetBytes('wrong-archive')}else{$script:ExpectedArchive}
    Write-AbitPrivateBytes $Destination $bytes
    return
  }
  Assert-True ($Uri -ceq ($script:AbitPublicOrigin+'/install/node-v24.24.0-win-x64.zip') -and -not $OfficialNode) 'Fallback used an unapproved URL or transport'
  if($script:MirrorMode -ceq 'network'){Throw-TestTransfer 'network-read' $false}
  $bytes=if($script:MirrorMode -ceq 'hash'){[Text.Encoding]::UTF8.GetBytes('wrong-mirror-archive')}else{$script:ExpectedArchive}
  Write-AbitPrivateBytes $Destination $bytes
}
$destination=Join-Path $download 'fallback.zip'
Invoke-AbitNodeArchiveDownload $destination
Assert-True ($script:HttpCalls.Count -eq 2) 'A transport failure did not make exactly one fallback'
Assert-AbitHash $destination $script:AbitNodeSHA256 SHA256
Assert-AbitPrivatePath $destination
foreach($case in @(
  @('good','good',1,$null),
  @('http','good',1,'HTTP_503'),
  @('file','good',1,'NODE_DOWNLOAD_FAILED'),
  @('hash','good',1,'PACKAGE_HASH_MISMATCH'),
  @('partial','good',1,'NODE_PARTIAL_REQUIRES_REVIEW'),
  @('network','network',2,'NODE_DOWNLOAD_FAILED'),
  @('network','hash',2,'PACKAGE_HASH_MISMATCH')
)){
  $script:Mode=$case[0];$script:MirrorMode=$case[1];$script:HttpCalls=@()
  $target=Join-Path $download ($case[0]+'-'+$case[1]+'.zip')
  if($case[3]){Assert-Code $case[3] {Invoke-AbitNodeArchiveDownload $target}}
  else{Invoke-AbitNodeArchiveDownload $target}
  Assert-True ($script:HttpCalls.Count -eq $case[2]) 'Failure crossed its retry boundary'
  if($case[0] -ceq 'partial'){Assert-True ([IO.File]::ReadAllText($target) -ceq 'partial') 'Unreconciled partial artifact was overwritten'}
}
$script:Mode='network';$script:MirrorMode='network'
try {Invoke-AbitNodeArchiveDownload (Join-Path $download 'diagnostic.zip');throw 'Expected mirror transfer failure'}
catch {
  Assert-True ($_.Exception.Data['AbitCode'] -ceq 'NODE_DOWNLOAD_FAILED') 'Unexpected final failure code'
  $details=Get-AbitFailureDetails $_ 'node-download'
  Assert-True ($details.stage -ceq 'node-download-hub' -and $details.category -ceq 'network') 'Failure stage/category were lost'
  $json=$details | ConvertTo-Json -Depth 8 -Compress
  Assert-True (-not $json.Contains('synthetic-private-message') -and -not $json.Contains('https://') -and -not $json.Contains('token-do-not-record')) 'Diagnostic leaked private exception content'
  Assert-True ($details.exceptions.Count -ge 1 -and $details.exceptions[0].type -ceq 'System.IO.IOException') 'Diagnostic omitted the safe exception type'
}
`));

test('Windows HTTP retry classification separates transport reads from file writes and hub requests',windows,t=>run(t,String.raw`
foreach($stage in @('create-destination','write-destination','flush-destination')){
  try{throw (New-Object IO.IOException('private-file-error'))}
  catch{Add-AbitHttpFailureData $_ $stage $true;Assert-True (-not $_.Exception.Data['AbitNodeTransportFailure']) 'File I/O error was treated as a retryable network failure'}
}
foreach($stage in @('network-request','network-response','network-read')){
  try{throw (New-Object IO.IOException('private-network-error'))}
  catch{Add-AbitHttpFailureData $_ $stage $true;Assert-True ($_.Exception.Data['AbitNodeTransportFailure'] -eq $true) 'Official network failure was not marked for the single fallback'}
}
try{throw (New-Object IO.IOException('authenticated-hub-request-error'))}
catch{
  Add-AbitHttpFailureData $_ 'network-read' $false
  Assert-True (-not $_.Exception.Data['AbitNodeTransportFailure']) 'Authenticated hub failure was marked for Node retry'
}
try{Stop-AbitInstall 'HTTP_503'}
catch{
  Add-AbitHttpFailureData $_ 'network-request' $true
  Assert-True (-not $_.Exception.Data['AbitNodeTransportFailure']) 'HTTP status error was marked for retry'
}
try{throw (New-Object InvalidOperationException('unknown-programming-error'))}
catch{
  Add-AbitHttpFailureData $_ 'network-read' $true
  Assert-True (-not $_.Exception.Data['AbitNodeTransportFailure']) 'Non-transport error was marked for retry'
}
`));


const bootstrapPrelude='$bootstrap='+quoted(path.join(root,'scripts','abit-device-bootstrap.ps1'))+'\n$testNode='+quoted(process.execPath)+'\n';

test('Windows bootstrap passes an explicit native install path as one argument with uppercase environment keys',windows,t=>run(t,bootstrapPrelude+String.raw`
$programData=Join-Path $Fixture 'ProgramData'
New-AbitPrivateDirectory $programData
$env:ProgramData=$programData
$agent=Join-Path $Fixture 'argument-observer.exe'
Add-Type -OutputAssembly $agent -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.Collections;
using System.Text;
public static class ArgumentObserver {
  public static int Main(string[] args) {
    Console.WriteLine("ARGC="+args.Length);
    foreach (string arg in args) Console.WriteLine("ARG="+Convert.ToBase64String(Encoding.UTF8.GetBytes(arg)));
    bool upper=false, mixed=false;
    foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables()) {
      string key=(string)entry.Key;
      if (String.Equals(key,"PROGRAMFILES",StringComparison.Ordinal)) upper=true;
      if (String.Equals(key,"ProgramFiles",StringComparison.Ordinal)) mixed=true;
    }
    Console.WriteLine("UPPER="+upper);
    Console.WriteLine("MIXED="+mixed);
    return 0;
  }
}
'@
$nativeFolder=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
[Environment]::SetEnvironmentVariable('ProgramFiles',$null,'Process')
[Environment]::SetEnvironmentVariable('PROGRAMFILES',$nativeFolder,'Process')
[Environment]::SetEnvironmentVariable('ProgramW6432',$nativeFolder,'Process')
$keys=@([Environment]::GetEnvironmentVariables().Keys)
Assert-True ($keys -ccontains 'PROGRAMFILES') 'Test did not reproduce uppercase PROGRAMFILES'
Assert-True (-not ($keys -ccontains 'ProgramFiles')) 'Mixed-case ProgramFiles unexpectedly remained'
$serviceName='ABiT Bootstrap Fixture '+[Guid]::NewGuid().ToString('N')
$expected=Join-Path $nativeFolder $serviceName
Assert-True (-not (Test-Path -LiteralPath $expected)) 'Synthetic service destination already exists'
$pair=New-TestPair
$settings=Join-Path $Fixture 'argument-observer.msh'
[IO.File]::WriteAllText($settings,[Text.Encoding]::UTF8.GetString($pair.Settings)+[Environment]::NewLine+'meshServiceName='+$serviceName)
$agentHash=(Get-FileHash -LiteralPath $agent -Algorithm SHA384).Hash
$settingsHash=(Get-FileHash -LiteralPath $settings -Algorithm SHA384).Hash
function Get-Command {param($Name,$CommandType) if($Name -cne 'node.exe'){throw 'Unexpected executable lookup'};return [pscustomobject]@{Source=$testNode}}
function Get-CimInstance {param($ClassName) if($ClassName -cne 'Win32_Service'){throw 'Unexpected CIM read'};return @()}
try {
  $null=& $bootstrap -AgentPath $agent -SettingsPath $settings -ExpectedSHA384 $agentHash -ExpectedSettingsSHA384 $settingsHash -PublicUrl 'https://mcp.abit.ai' -Install
  throw 'Expected the no-service confirmation guard'
} catch {
  Assert-True ($_.Exception.Message.Contains('a single running service was not confirmed')) 'Bootstrap did not reach the expected no-service guard after the harmless child'
}
$stage=Join-Path $programData 'ABiT-Remote-Bootstrap'
$lines=@([IO.File]::ReadAllLines((Join-Path $stage 'install.stdout.log')))
Assert-True ($lines -contains 'ARGC=3') 'The native child did not receive exactly three arguments'
$arguments=@($lines | Where-Object { $_.StartsWith('ARG=') } | ForEach-Object { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_.Substring(4))) })
Assert-True ($arguments[0] -ceq '-fullinstall' -and $arguments[1] -ceq '--copy-msh=1') 'Existing native install switches changed'
Assert-True ($arguments[2] -ceq ('--installPath='+$expected)) 'Spaces or quoting changed the exact native destination'
Assert-True ($lines -contains 'UPPER=True' -and $lines -contains 'MIXED=False') 'The actual child did not retain the uppercase environment reproduction'
Assert-True (-not (Test-Path -LiteralPath $expected)) 'The harmless native observer changed the real Program Files directory'
Assert-True ((Get-Item -LiteralPath (Join-Path $stage 'install.stderr.log')).Length -eq 0) 'The native observer reported an unexpected error'
`));

test('Windows bootstrap rejects conflicting or reused native paths before launch and before ACL changes',windows,t=>run(t,bootstrapPrelude+String.raw`
$tokens=$null;$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($bootstrap,[ref]$tokens,[ref]$parseErrors)
Assert-True ($parseErrors.Count -eq 0) 'Bootstrap parser errors'
foreach($name in @('Get-MeshNativeProgramFiles','Get-MeshInstallDirectory','Get-VerifiedFile','Protect-MeshServiceState')){
  $function=$ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$true)
  Assert-True ($function.Count -eq 1) 'Bootstrap function was not uniquely found'
  Invoke-Expression $function[0].Extent.Text
}
function Assert-BootstrapFailure([string]$Text,[scriptblock]$Action){
  try {$null=& $Action;throw 'Expected bootstrap path failure'}
  catch {Assert-True ($_.Exception.Message.Contains($Text)) ('Wrong bootstrap guard: '+$_.Exception.Message)}
}
$known=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
[Environment]::SetEnvironmentVariable('ProgramW6432',$known,'Process')
Assert-True ((Get-MeshNativeProgramFiles).Equals($known.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase)) 'Native known-folder resolution changed'
[Environment]::SetEnvironmentVariable('ProgramW6432',$Fixture,'Process')
Assert-BootstrapFailure 'conflicts with the Windows known folder' {Get-MeshNativeProgramFiles}
[Environment]::SetEnvironmentVariable('ProgramW6432',$known,'Process')
$script:NativeParent=Join-Path $Fixture 'Native Program Files'
New-AbitPrivateDirectory $script:NativeParent
function Get-MeshNativeProgramFiles {return $script:NativeParent}
$destination=Get-MeshInstallDirectory 'Mesh Agent'
Assert-True ($destination -ceq (Join-Path $script:NativeParent 'Mesh Agent')) 'Default service target changed'
Assert-True (-not (Test-Path -LiteralPath $destination)) 'Path resolution created the native target'
New-AbitPrivateDirectory $destination
Assert-BootstrapFailure 'already exists' {Get-MeshInstallDirectory 'Mesh Agent'}
Write-AbitPrivateBytes (Join-Path $script:NativeParent 'Existing file') ([Text.Encoding]::UTF8.GetBytes('preserve'))
Assert-BootstrapFailure 'already exists' {Get-MeshInstallDirectory 'Existing file'}
Assert-BootstrapFailure 'Unsupported service installation directory' {Get-MeshInstallDirectory '..\escape'}
Assert-BootstrapFailure 'Unsupported service installation directory' {Get-MeshInstallDirectory 'Trailing '}
$junction=Join-Path $Fixture 'Native junction'
$null=New-Item -ItemType Junction -Path $junction -Value $script:NativeParent
$originalParent=$script:NativeParent
$script:NativeParent=$junction
Assert-BootstrapFailure 'only regular directories' {Get-MeshInstallDirectory 'New service'}
$script:NativeParent=$originalParent
$destinationLink=Join-Path $script:NativeParent 'Linked service'
$null=New-Item -ItemType Junction -Path $destinationLink -Value $Fixture
Assert-BootstrapFailure 'already exists' {Get-MeshInstallDirectory 'Linked service'}
$other=Join-Path $Fixture 'Different service'
New-AbitPrivateDirectory $other
$binary=Join-Path $other 'MeshAgent.exe'
Write-AbitPrivateBytes $binary ([Text.Encoding]::UTF8.GetBytes('synthetic-native'))
$hash=(Get-FileHash -LiteralPath $binary -Algorithm SHA384).Hash
$before=(Get-Acl -LiteralPath $binary).Sddl
$service=[pscustomobject]@{StartName='LocalSystem';PathName=('"'+$binary+'"')}
Assert-BootstrapFailure 'does not match the verified target' {Protect-MeshServiceState $service $hash $Fixture $destination}
Assert-True ((Get-Acl -LiteralPath $binary).Sddl -ceq $before) 'Unexpected native target ACL was changed'
Assert-True (@(Get-ChildItem -LiteralPath $Fixture -Filter 'agent-acl-before-*.json').Count -eq 0) 'Unexpected target crossed the ACL mutation boundary'
`));


test('Windows service path permits only canonical native installer SID metadata and preserves binary gates',windows,t=>run(t,String.raw`
$programFiles=Join-Path $Fixture 'Program Files'
$serviceDirectory=Join-Path $programFiles 'Mesh Agent'
New-AbitPrivateDirectory $programFiles
New-AbitPrivateDirectory $serviceDirectory
$binary=Join-Path $serviceDirectory 'MeshAgent.exe'
Write-AbitPrivateBytes $binary ([Text.Encoding]::UTF8.GetBytes('synthetic-pinned-native'))
$script:AbitAgentSHA384=(Get-FileHash -LiteralPath $binary -Algorithm SHA384).Hash.ToLowerInvariant()
function Get-AbitNativeProgramFiles {return $programFiles}
$quotedBinary='"'+$binary+'"'
$sid='S-1-5-21-4200515006-2568163261-4255833101-1001'
$flag=' --installedByUser="'+$sid+'"'
$differentSid=if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ceq 'S-1-5-21-1-2-3-1001') {'S-1-5-21-1-2-3-1002'} else {'S-1-5-21-1-2-3-1001'}
foreach($command in @($binary,$quotedBinary,($quotedBinary+$flag),($quotedBinary+' --installedByUser="'+$differentSid+'"'),($quotedBinary+' --installedByUser="S-1-5-18"'))){
  $actual=Get-AbitServiceExecutable ([pscustomobject]@{PathName=$command})
  Assert-True ($actual -ceq $binary) 'Valid native service ImagePath was rejected or altered'
}
foreach($command in @(
  ($quotedBinary+' --installedByUser=S-1-5-18'),
  ($quotedBinary+' --installedByUser="not-a-sid"'),
  ($quotedBinary+' --installedByUser="S-1-05-18"'),
  ($quotedBinary+' --installedByUser="S-1-5-4294967296"'),
  ($quotedBinary+' --installedByUser="S-1-5-21-1-2-3-1001"junk'),
  ($quotedBinary+$flag+$flag),
  ($quotedBinary+$flag+' --run'),
  ($quotedBinary+' --unknown="S-1-5-18"'),
  ($quotedBinary+' --installedbyuser="S-1-5-18"'),
  ($quotedBinary+'  --installedByUser="S-1-5-18"'),
  ($quotedBinary+[char]9+'--installedByUser="S-1-5-18"'),
  ($quotedBinary+$flag+[char]10),
  ($quotedBinary+' --installedByUser="S-1-5-'+[char]0+'18"'),
  ($binary+$flag)
)){
  Assert-Code 'SERVICE_ARGUMENTS_DENIED' {Get-AbitServiceExecutable ([pscustomobject]@{PathName=$command})}
}
$trustedHash=$script:AbitAgentSHA384
$script:AbitAgentSHA384='0'*96
Assert-Code 'PACKAGE_HASH_MISMATCH' {Get-AbitServiceExecutable ([pscustomobject]@{PathName=($quotedBinary+$flag)})}
$script:AbitAgentSHA384=$trustedHash
$other=Join-Path $Fixture 'Other Agent'
New-AbitPrivateDirectory $other
$otherBinary=Join-Path $other 'MeshAgent.exe'
Write-AbitPrivateBytes $otherBinary ([Text.Encoding]::UTF8.GetBytes('synthetic-pinned-native'))
Assert-Code 'SERVICE_DIRECTORY_INVALID' {Get-AbitServiceExecutable ([pscustomobject]@{PathName=('"'+$otherBinary+'"'+$flag)})}
`));
