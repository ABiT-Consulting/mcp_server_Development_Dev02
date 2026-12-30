<#
ABiT device enrollment helper. Default: validate only. -Install is explicit activation.
Upstream: https://github.com/Ylianst/MeshCentral/blob/master/agents/meshinstall-linux.sh
Windows installer: https://github.com/Ylianst/MeshAgent/blob/master/meshservice/ServiceMain.c
Export through the signed-in Mesh console:
  /console/meshagents?id=<architecture-id>       (raw native binary)
  /console/meshsettings?id=<device-group-id>     (private enrollment settings)
No login cookies, enrollment identifiers or downloaded script text are passed to a shell.
Obtain both SHA-384 values from the approved package record through a trusted channel.
#>
[CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
param(
  [Parameter(Mandatory=$true)][string]$AgentPath,
  [Parameter(Mandatory=$true)][string]$SettingsPath,
  [Parameter(Mandatory=$true)][ValidatePattern('^[A-Fa-f0-9]{96}$')][string]$ExpectedSHA384,
  [Parameter(Mandatory=$true)][ValidatePattern('^[A-Fa-f0-9]{96}$')][string]$ExpectedSettingsSHA384,
  [Parameter(Mandatory=$true)][Uri]$PublicUrl,
  [switch]$Install
)
$ErrorActionPreference='Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Use the Linux bootstrap helper on Linux.' }
if ($PublicUrl.Scheme -ne 'https' -or $PublicUrl.UserInfo -or $PublicUrl.Query -or $PublicUrl.Fragment -or $PublicUrl.AbsolutePath -ne '/') {
  throw 'PublicUrl must be the approved bare HTTPS origin.'
}
function Get-MeshNativeProgramFiles {
  if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Run the bootstrap from native Windows PowerShell.' }
  $known=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
  if (-not $known -or $known -notmatch '^[A-Za-z]:\\' -or $known -match '[\x00-\x1f"<>|?*]' -or $known.Substring(2).Contains(':')) { throw 'The native Program Files directory could not be verified.' }
  $known=[IO.Path]::GetFullPath($known).TrimEnd('\')
  $native=[Environment]::GetEnvironmentVariable('ProgramW6432')
  if ($native -and -not ([IO.Path]::GetFullPath($native).TrimEnd('\')).Equals($known,[StringComparison]::OrdinalIgnoreCase)) { throw 'The native Program Files environment conflicts with the Windows known folder.' }
  return $known
}
function Get-MeshInstallDirectory([string]$ServiceName) {
  if ($ServiceName -notmatch '^[A-Za-z0-9 _-]{1,80}$' -or $ServiceName -cne $ServiceName.Trim() -or -not $ServiceName.Trim()) { throw 'Unsupported service installation directory name.' }
  $parent=Get-Item -LiteralPath (Get-MeshNativeProgramFiles) -Force
  for ($current=$parent; $null -ne $current; $current=$current.Parent) {
    if ($current -isnot [IO.DirectoryInfo] -or ($current.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'The native Program Files path must contain only regular directories.' }
  }
  $destination=Join-Path $parent.FullName $ServiceName
  $existing=$null
  try { $existing=Get-Item -LiteralPath $destination -Force -ErrorAction Stop }
  catch [System.Management.Automation.ItemNotFoundException] {}
  if ($null -ne $existing) { throw 'The native service directory already exists. Review its previous identity before installation.' }
  return $destination
}
function Get-VerifiedFile([string]$Value,[string]$ExpectedHash) {
  $item=Get-Item -LiteralPath $Value
  if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Package inputs must be regular local files.' }
  if ((Get-FileHash -LiteralPath $item.FullName -Algorithm SHA384).Hash -ne $ExpectedHash) { throw 'The package hash does not match the approved record.' }
  return $item.FullName
}
function Protect-MeshServiceState($Service,[string]$ExpectedHash,[string]$BackupDirectory,[string]$ExpectedDirectory) {
  if ($Service.StartName -ne 'LocalSystem') { throw 'Review a non-System agent service before changing its state permissions.' }
  $command=$Service.PathName.Trim()
  if ($command -match '^"([^"\r\n]+\.exe)"(?:\s.*)?$') { $binaryPath=$matches[1] }
  elseif ($command -match '^([^"\r\n]+?\.exe)(?:\s.*)?$') { $binaryPath=$matches[1] }
  else { throw 'The installed service executable path could not be verified.' }
  $binaryPath=Get-VerifiedFile $binaryPath $ExpectedHash
  $directory=Get-Item -LiteralPath ([IO.Path]::GetDirectoryName($binaryPath))
  if (-not $directory.FullName.Equals($ExpectedDirectory,[StringComparison]::OrdinalIgnoreCase)) { throw 'The installed service directory does not match the verified target.' }
  $programDirectories=@($env:ProgramFiles,[Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) | Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\') }
  if (-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $directory.Parent.FullName -notin $programDirectories) {
    throw 'The new service must own a dedicated regular directory directly below Program Files.'
  }
  if ($directory.Parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are not accepted in the service installation path.' }
  $stem=[IO.Path]::GetFileNameWithoutExtension($binaryPath)
  $files=@(Get-ChildItem -LiteralPath $directory.FullName -Force)
  foreach ($file in $files) {
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $file.Name.StartsWith($stem+'.',[StringComparison]::OrdinalIgnoreCase)) {
      throw 'The service directory contains an unexpected item; review it before changing permissions.'
    }
  }
  if (-not ($files.FullName -contains $binaryPath) -or -not ($files.Name -contains ($stem+'.msh'))) { throw 'The installed executable and enrollment settings were not both found.' }
  $backupPath=Join-Path $BackupDirectory ('agent-acl-before-'+[Guid]::NewGuid().ToString('N')+'.json')
  $before=@($directory)+$files | ForEach-Object {
    $entryAcl=Get-Acl -LiteralPath $_.FullName
    [pscustomobject]@{ Path=$_.FullName; Sddl=$entryAcl.Sddl; Owner=$entryAcl.Owner; InheritanceProtected=$entryAcl.AreAccessRulesProtected }
  }
  $before | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $backupPath -Encoding UTF8
  # Preserve executable access for interactive helpers. Change access rules only;
  # ownership and existing audit rules are preserved.
  $binaryAcl=Get-Acl -LiteralPath $binaryPath
  $binaryAcl.SetAccessRuleProtection($true,$true)
  Set-Acl -LiteralPath $binaryPath -AclObject $binaryAcl
  $directoryAcl=Get-Acl -LiteralPath $directory.FullName
  $traverseSids=@('S-1-5-32-545','S-1-15-2-1','S-1-15-2-2')
  $preserveTraverse=@($directoryAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
    $_.IdentityReference.Value -in $traverseSids -and $_.AccessControlType -eq 'Allow' -and -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::ReadAndExecute) -eq [Security.AccessControl.FileSystemRights]::ReadAndExecute
  } | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
  $directoryAcl.SetAccessRuleProtection($true,$false)
  foreach ($rule in @($directoryAcl.Access)) { $directoryAcl.RemoveAccessRuleSpecific($rule) }
  foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
    $securityId=New-Object Security.Principal.SecurityIdentifier($sid)
    $directoryAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($securityId,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
  }
  foreach ($sid in $preserveTraverse) {
    $securityId=New-Object Security.Principal.SecurityIdentifier($sid)
    $directoryAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($securityId,'ReadAndExecute','None','None','Allow')))
  }
  Set-Acl -LiteralPath $directory.FullName -AclObject $directoryAcl
  foreach ($file in $files | Where-Object { $_.FullName -ne $binaryPath }) {
    $stateAcl=Get-Acl -LiteralPath $file.FullName
    $stateAcl.SetAccessRuleProtection($true,$false)
    foreach ($rule in @($stateAcl.Access)) { $stateAcl.RemoveAccessRuleSpecific($rule) }
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
      $securityId=New-Object Security.Principal.SecurityIdentifier($sid)
      $stateAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($securityId,'FullControl','Allow')))
    }
    Set-Acl -LiteralPath $file.FullName -AclObject $stateAcl
    $verifiedAcl=Get-Acl -LiteralPath $file.FullName
    $unexpected=@($verifiedAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') })
    if (-not $verifiedAcl.AreAccessRulesProtected -or $unexpected.Count -gt 0) { throw 'Private agent state permissions were not confirmed. Review the saved ACL backup before any further enrollment.' }
  }
  $verifiedDirectoryAcl=Get-Acl -LiteralPath $directory.FullName
  $unexpectedInheritance=@($verifiedDirectoryAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.InheritanceFlags -ne 'None' -and $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') })
  if (-not $verifiedDirectoryAcl.AreAccessRulesProtected -or $unexpectedInheritance.Count -gt 0) { throw 'Private inheritance for future agent state was not confirmed.' }
  [pscustomobject]@{ StatePrivacy='Verified'; Directory=$directory.FullName; ProtectedStateFiles=($files.Count-1); AclBackup=$backupPath; ExecutableAccess='Preserved' }
}
$agent=Get-VerifiedFile $AgentPath $ExpectedSHA384
$settingsFile=Get-VerifiedFile $SettingsPath $ExpectedSettingsSHA384
if ([IO.Path]::GetExtension($agent) -ne '.exe') { throw 'Choose the correct Windows native agent executable.' }
$binary=[IO.File]::OpenRead($agent)
try { if ($binary.ReadByte() -ne 0x4d -or $binary.ReadByte() -ne 0x5a) { throw 'The package is not a Windows executable.' } } finally { $binary.Dispose() }
$settings=@{}
foreach ($line in [IO.File]::ReadAllLines($settingsFile)) {
  $i=$line.IndexOf('=')
  if ($i -le 0) { continue }
  $key=$line.Substring(0,$i).Trim()
  if ($settings.ContainsKey($key)) { throw 'Duplicate enrollment settings are not accepted.' }
  $settings[$key]=$line.Substring($i+1).Trim()
}
if ($settings['MeshID'] -notmatch '^0x[0-9A-Fa-f]{96}$' -or $settings['ServerID'] -notmatch '^[0-9A-Fa-f]{96}$') {
  throw 'The enrollment settings are missing valid Mesh group or server identity fields.'
}
$server=$null
if (-not [Uri]::TryCreate($settings['MeshServer'],[UriKind]::Absolute,[ref]$server)) { throw 'The agent connection URL is invalid.' }
if ($server.Scheme -ne 'wss' -or $server.Host -ne $PublicUrl.Host -or $server.Port -ne $PublicUrl.Port -or
    $server.AbsolutePath -ne '/console/agent.ashx' -or $server.Query -or $server.Fragment -or $server.UserInfo) {
  throw 'The enrollment URL does not match the approved public native agent route.'
}
if ($settings.ContainsKey('meshServiceName') -and $settings['meshServiceName'] -notmatch '^[A-Za-z0-9 _-]{1,80}$') { throw 'Unsupported custom service name.' }
$node=(Get-Command node.exe -CommandType Application | Select-Object -First 1).Source
$nodeText=(& $node -p 'process.versions.node').Trim()
$nodeVersion=[version]$nodeText
if ($LASTEXITCODE -ne 0 -or $nodeVersion.Major -lt 22 -or ($nodeVersion.Major -eq 22 -and $nodeVersion.Minor -lt 13)) { throw 'Install official Node22.13+ (tested Node24 family) before enabling ABiT device tools.' }
$customName=$settings['meshServiceName']
function Find-MeshService {
  Get-CimInstance Win32_Service | Where-Object {
    $_.Name -match '^(?i:mesh ?agent)$' -or $_.PathName -match '(?i)(meshagent|meshservice)[^\\]*\.exe' -or ($customName -and $_.Name -eq $customName)
  }
}
if (@(Find-MeshService).Count -gt 0) { throw 'An existing Mesh agent service was found. Use a reviewed migration or upgrade; this helper will not replace it.' }
if (-not $Install) {
  [pscustomobject]@{ Status='Validated'; Host=$env:COMPUTERNAME; Architecture=$env:PROCESSOR_ARCHITECTURE; NodeVersion=$nodeText; Activation='Not performed'; Next='Review target permissions, then use -Install explicitly.' }
  return
}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Installing the native service requires an authorized elevated administrator session.' }
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME,'Install the verified Mesh native device service')) { return }
$installName=if ($customName) { $customName } else { 'Mesh Agent' }
$installDirectory=Get-MeshInstallDirectory $installName
$stage=Join-Path $env:ProgramData 'ABiT-Remote-Bootstrap'
if (Test-Path -LiteralPath $stage) { throw 'The private staging path already exists. Review its previous outcome before another installation.' }
New-Item -ItemType Directory -Path $stage | Out-Null
$acl=New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true,$false)
$acl.SetOwner($identity.User)
foreach ($sid in @($identity.User.Value,'S-1-5-18','S-1-5-32-544') | Select-Object -Unique) {
  $securityId=New-Object Security.Principal.SecurityIdentifier($sid)
  $rule=New-Object Security.AccessControl.FileSystemAccessRule($securityId,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
  $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $stage -AclObject $acl
$stagedAgent=Join-Path $stage 'meshagent.exe'
$stagedSettings=Join-Path $stage 'meshagent.msh'
Copy-Item -LiteralPath $agent -Destination $stagedAgent
Copy-Item -LiteralPath $settingsFile -Destination $stagedSettings
$null=Get-VerifiedFile $stagedAgent $ExpectedSHA384
$null=Get-VerifiedFile $stagedSettings $ExpectedSettingsSHA384
# The legacy native runtime reads environment keys case-sensitively. Use the
# verified known folder explicitly; quote the whole argument for Start-Process.
$installArguments=@('-fullinstall','--copy-msh=1',('"--installPath='+$installDirectory+'"'))
$process=Start-Process -FilePath $stagedAgent -WorkingDirectory $stage -ArgumentList $installArguments -Wait -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $stage 'install.stdout.log') -RedirectStandardError (Join-Path $stage 'install.stderr.log')
if ($process.ExitCode -ne 0) { throw 'The native installer failed. Inspect the private installation logs; do not retry an uncertain installation automatically.' }
$installed=@(Find-MeshService)
if ($installed.Count -ne 1 -or $installed[0].State -ne 'Running') { throw 'The installer returned, but a single running service was not confirmed. Inspect the service before retrying.' }
$statePrivacy=Protect-MeshServiceState $installed[0] $ExpectedSHA384 $stage $installDirectory
if ((Get-Service -Name $installed[0].Name).Status -ne 'Running') { throw 'Agent state was protected but the service is no longer running; inspect its private logs.' }
[pscustomobject]@{ StatePrivacy=$statePrivacy.StatePrivacy; AclBackup=$statePrivacy.AclBackup; Status='Installed'; Host=$env:COMPUTERNAME; ServiceRunning=$true; Identity=$installed[0].StartName; OnlineVerification='Pending in the authorized dashboard'; NodeServicePathVerification='Pending'; PrivateLogs=$stage }
