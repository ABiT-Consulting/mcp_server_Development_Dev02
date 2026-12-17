<#
ABiT Remote Windows connection installer.
Run the delivered script from an elevated Windows PowerShell session.
The browser approval uses the same ABiT account as the ChatGPT connector.
No project checkout, MCP server setup, machine PATH change or reboot is performed.
#>
[CmdletBinding()]
param()

$script:AbitPublicOrigin='https://mcp.abit.ai'
$script:AbitProtocolVersion=1
$script:AbitNodeVersion='24.24.0'
$script:AbitNodeUrl='https://nodejs.org/dist/v24.24.0/node-v24.24.0-win-x64.zip'
$script:AbitNodeSHA256='97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc'
$script:AbitAgentSHA384='319d3ad514173be85838bf7ba5995e11671d8f8e6df8e51b74c8304c3caf70e754e69db74b1baec1a6430ece213ab293'
$script:AbitAgentBytes=3444736

function Show-AbitConnectBrand {
  Write-Host ''
  Write-Host '       AA      RRRRR' -ForegroundColor Cyan
  Write-Host '      A  A     R    R' -ForegroundColor Cyan
  Write-Host '     AAAAAA    RRRRR' -ForegroundColor Cyan
  Write-Host '    A      A   R   R' -ForegroundColor Cyan
  Write-Host '   A        A  R    R' -ForegroundColor Cyan
  Write-Host ''
  Write-Host '   ABiT Remote | Connect a server'
  Write-Host ('   '+$script:AbitPublicOrigin)
  Write-Host ''
}

function Stop-AbitInstall([string]$Code) {
  $exception=New-Object System.InvalidOperationException('ABiT installation stopped; inspect the private installation record.')
  $exception.Data['AbitCode']=$Code
  throw $exception
}
function Get-AbitNow { return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
function Assert-AbitExpiry($Value) {
  if ($Value -isnot [long] -and $Value -isnot [int] -and $Value -isnot [double]) { Stop-AbitInstall 'INVALID_EXPIRY' }
  if ([double]$Value -ne [Math]::Floor([double]$Value) -or $Value -le (Get-AbitNow) -or $Value -gt ((Get-AbitNow)+3600)) { Stop-AbitInstall 'PAIRING_EXPIRED' }
}
function Assert-AbitLocalPath([string]$Value) {
  if ([string]::IsNullOrWhiteSpace($Value) -or $Value -match '[\x00-\x1f\x7f]' -or $Value -notmatch '^[A-Za-z]:\\') { Stop-AbitInstall 'LOCAL_PATH_REQUIRED' }
  $current=[IO.Path]::GetFullPath($Value)
  while ($current) {
    if (Test-Path -LiteralPath $current) {
      $item=Get-Item -LiteralPath $current -Force
      if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { Stop-AbitInstall 'REPARSE_PATH_DENIED' }
    }
    $parent=[IO.Path]::GetDirectoryName($current)
    if (-not $parent -or $parent -eq $current) { break }
    $current=$parent
  }
}
function Assert-AbitPrivatePath([string]$Value,[switch]$Directory) {
  Assert-AbitLocalPath $Value
  $item=Get-Item -LiteralPath $Value -Force
  if ([bool]$item.PSIsContainer -ne [bool]$Directory) { Stop-AbitInstall 'PRIVATE_PATH_TYPE_INVALID' }
  $allowed=@([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18','S-1-5-32-544')
  $acl=Get-Acl -LiteralPath $Value
  if ($allowed -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { Stop-AbitInstall 'PRIVATE_OWNER_REQUIRED' }
  $allowCount=0
  foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -eq 'Allow') {
      $allowCount++
      if ($allowed -notcontains $rule.IdentityReference.Value) { Stop-AbitInstall 'PRIVATE_ACL_REQUIRED' }
    }
  }
  if ($allowCount -eq 0) { Stop-AbitInstall 'PRIVATE_ACL_REQUIRED' }
}
function New-AbitPrivateDirectory([string]$Value) {
  Assert-AbitLocalPath $Value
  if (Test-Path -LiteralPath $Value) {
    Assert-AbitPrivatePath $Value -Directory
    return
  }
  $parent=[IO.Path]::GetDirectoryName($Value)
  if (-not (Test-Path -LiteralPath $parent -PathType Container)) { Stop-AbitInstall 'PARENT_DIRECTORY_REQUIRED' }
  $null=New-Item -ItemType Directory -Path $Value
  $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
  $acl=New-Object Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true,$false)
  $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
  foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
    $securityId=New-Object Security.Principal.SecurityIdentifier($sid)
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($securityId,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
  }
  Set-Acl -LiteralPath $Value -AclObject $acl
  Assert-AbitPrivatePath $Value -Directory
}
function New-AbitPrivateFile([string]$Value) {
  Assert-AbitPrivatePath ([IO.Path]::GetDirectoryName($Value)) -Directory
  Assert-AbitLocalPath $Value
  $stream=New-Object IO.FileStream($Value,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try {
    $acl=Get-Acl -LiteralPath $Value
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    Set-Acl -LiteralPath $Value -AclObject $acl
    Assert-AbitPrivatePath $Value
  }
  catch { $stream.Dispose(); throw }
  return $stream
}
function Write-AbitPrivateBytes([string]$Value,[byte[]]$Bytes) {
  $stream=New-AbitPrivateFile $Value
  try { $stream.Write($Bytes,0,$Bytes.Length); $stream.Flush($true) }
  finally { $stream.Dispose() }
}
function Write-AbitPrivateJson([string]$Value,$Object) {
  $temporary=$Value+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'
  $bytes=[Text.Encoding]::UTF8.GetBytes(($Object | ConvertTo-Json -Depth 16 -Compress)+[Environment]::NewLine)
  Write-AbitPrivateBytes $temporary $bytes
  try {
    if (Test-Path -LiteralPath $Value) {
      Assert-AbitPrivatePath $Value
      [IO.File]::Replace($temporary,$Value,[Management.Automation.Language.NullString]::Value)
    } else { [IO.File]::Move($temporary,$Value) }
    Assert-AbitPrivatePath $Value
  } finally { if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force } }
}
function Read-AbitPrivateJson([string]$Value,[int]$MaximumBytes=524288) {
  Assert-AbitPrivatePath $Value
  if ((Get-Item -LiteralPath $Value).Length -gt $MaximumBytes) { Stop-AbitInstall 'PRIVATE_RECORD_TOO_LARGE' }
  try { return ([IO.File]::ReadAllText($Value,[Text.Encoding]::UTF8) | ConvertFrom-Json -ErrorAction Stop) }
  catch { Stop-AbitInstall 'PRIVATE_RECORD_INVALID' }
}
function Assert-AbitHash([string]$Value,[string]$Expected,[ValidateSet('SHA256','SHA384')][string]$Algorithm) {
  Assert-AbitLocalPath $Value
  $item=Get-Item -LiteralPath $Value -Force
  if ($item.PSIsContainer -or (Get-FileHash -LiteralPath $Value -Algorithm $Algorithm).Hash -ne $Expected) { Stop-AbitInstall 'PACKAGE_HASH_MISMATCH' }
}
function Assert-AbitHubUri([string]$Value) {
  $uri=$null
  if (-not [Uri]::TryCreate($Value,[UriKind]::Absolute,[ref]$uri)) { Stop-AbitInstall 'ARTIFACT_URL_INVALID' }
  $origin=[Uri]$script:AbitPublicOrigin
  if ($uri.Scheme -ne 'https' -or $uri.Host -ne $origin.Host -or $uri.Port -ne $origin.Port -or $uri.UserInfo -or $uri.Fragment) { Stop-AbitInstall 'ARTIFACT_ORIGIN_DENIED' }
  return $uri
}
function Add-AbitHttpFailureData($Record,[string]$Stage,[bool]$OfficialArchive) {
  if ($Stage -notin @('network-request','network-response','network-read') -or $Record.Exception.Data['AbitCode']) { return }
  $cause=$Record.Exception; $transport=$false
  for ($depth=0;$cause -and $depth -lt 6;$depth++) {
    if ($cause -is [IO.IOException] -or $cause -is [OperationCanceledException] -or $cause -is [TimeoutException] -or
        $cause.GetType().FullName -in @('System.Net.Http.HttpRequestException','System.Net.WebException','System.Net.Sockets.SocketException')) { $transport=$true; break }
    $cause=$cause.InnerException
  }
  if ($transport) {
    $Record.Exception.Data['AbitNetworkFailure']=$true
    $Record.Exception.Data['AbitNetworkStage']=$Stage
    if ($OfficialArchive) { $Record.Exception.Data['AbitNodeTransportFailure']=$true }
  }
}
function Get-AbitFailureDetails($Record,[string]$FallbackStage) {
  $stage=[string]$Record.Exception.Data['AbitStage']
  if ($stage -notin @('node-download-official','node-download-hub','node-archive-verify')) { $stage=$FallbackStage }
  if ($stage -notmatch '^[a-z-]{1,48}$') { $stage='installation' }
  $category=if ($Record.Exception.Data['AbitNetworkFailure'] -eq $true) {'network'} elseif ($Record.Exception.Data['AbitCode']) {'checked-error'} else {'operation'}
  $errors=@(); $cause=$Record.Exception
  for ($depth=0;$cause -and $depth -lt 4;$depth++) {
    $type=$cause.GetType().FullName
    if ($type -notmatch '^[A-Za-z0-9_.+]{1,160}$') { $type='System.Exception' }
    $item=[ordered]@{type=$type;hresult=[int]$cause.HResult}
    if ($cause -is [ComponentModel.Win32Exception]) { $item.nativeCode=$cause.NativeErrorCode }
    $errors+=[pscustomobject]$item
    $cause=$cause.InnerException
  }
  # Exception messages, stack traces, URLs, headers and package data are never recorded.
  return [ordered]@{stage=$stage;category=$category;exceptions=$errors}
}
function Invoke-AbitNodeArchiveDownload([string]$Destination) {
  $stage='node-download-official'
  try {
    try { Invoke-AbitHttp -Uri $script:AbitNodeUrl -OfficialNode -Destination $Destination -MaximumBytes 134217728 }
    catch {
      if ($_.Exception.Data['AbitNodeTransportFailure'] -ne $true -or $_.Exception.Data['AbitCode']) { throw }
      if (Test-Path -LiteralPath $Destination) { Stop-AbitInstall 'NODE_PARTIAL_REQUIRES_REVIEW' }
      $stage='node-download-hub'
      Write-Host 'Retrying the verified runtime download through ABiT...'
      # Only this fixed public artifact may be retried. Never forward a pairing token.
      Invoke-AbitHttp -Uri ($script:AbitPublicOrigin+'/install/node-v24.24.0-win-x64.zip') -Destination $Destination -MaximumBytes 134217728
    }
    $stage='node-archive-verify'
    Assert-AbitHash $Destination $script:AbitNodeSHA256 SHA256
  } catch {
    $_.Exception.Data['AbitStage']=$stage
    if (-not $_.Exception.Data['AbitCode']) { $_.Exception.Data['AbitCode']='NODE_DOWNLOAD_FAILED' }
    throw
  }
}
function Invoke-AbitHttp {
  param([string]$Uri,[ValidateSet('GET','POST')][string]$Method='GET',$Body,[string]$Token,[string]$Destination,[int]$MaximumBytes=262144,[switch]$OfficialNode)
  if ($OfficialNode) {
    if ($Uri -cne $script:AbitNodeUrl -or $Method -ne 'GET' -or $Token) { Stop-AbitInstall 'NODE_ORIGIN_DENIED' }
  } else { $null=Assert-AbitHubUri $Uri }
  if ($Token -and $Token -notmatch '^[A-Za-z0-9_-]{32,512}$') { Stop-AbitInstall 'DEVICE_TOKEN_INVALID' }
  $nodeArchive=($Method -ceq 'GET' -and $Destination -and -not $Token -and
    (($OfficialNode -and $Uri -ceq $script:AbitNodeUrl) -or $Uri -ceq ($script:AbitPublicOrigin+'/install/node-v24.24.0-win-x64.zip')))
  $deadlineMilliseconds=if ($nodeArchive) {180000} else {60000}
  Add-Type -AssemblyName System.Net.Http
  [Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $handler=New-Object Net.Http.HttpClientHandler
  $handler.AllowAutoRedirect=$false
  $handler.UseCookies=$false
  $client=New-Object Net.Http.HttpClient($handler)
  $client.Timeout=[TimeSpan]::FromMilliseconds($deadlineMilliseconds)
  $request=New-Object Net.Http.HttpRequestMessage((New-Object Net.Http.HttpMethod($Method)), $Uri)
  $request.Headers.Add('User-Agent','ABiT-Windows-Connect/1')
  if ($Token) { $request.Headers.Authorization=New-Object Net.Http.Headers.AuthenticationHeaderValue('Bearer',$Token) }
  if ($Method -eq 'POST') {
    $json=$Body | ConvertTo-Json -Depth 12 -Compress
    $request.Content=New-Object Net.Http.StringContent($json,[Text.Encoding]::UTF8,'application/json')
  }
  $cancel=New-Object Threading.CancellationTokenSource
  $cancel.CancelAfter($deadlineMilliseconds)
  $response=$null; $input=$null; $output=$null; $successful=$false; $destinationCreated=$false; $operation='network-request'
  try {
    $response=$client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$cancel.Token).GetAwaiter().GetResult()
    if ([int]$response.StatusCode -lt 200 -or [int]$response.StatusCode -ge 300) { Stop-AbitInstall ('HTTP_'+[int]$response.StatusCode) }
    if ($response.Content.Headers.ContentLength -gt $MaximumBytes) { Stop-AbitInstall 'RESPONSE_TOO_LARGE' }
    $operation='network-response'
    $input=$response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
    $operation='create-destination'
    if ($Destination) { $output=New-AbitPrivateFile $Destination; $destinationCreated=$true } else { $output=New-Object IO.MemoryStream }
    $buffer=New-Object byte[] 65536
    $total=0
    while ($true) {
      $operation='network-read'
      $read=$input.ReadAsync($buffer,0,$buffer.Length,$cancel.Token).GetAwaiter().GetResult()
      if ($read -eq 0) { break }
      $total+=$read
      if ($total -gt $MaximumBytes) { Stop-AbitInstall 'RESPONSE_TOO_LARGE' }
      $operation='write-destination'
      $output.Write($buffer,0,$read)
    }
    $operation='flush-destination'
    if ($Destination) { $output.Flush($true); $successful=$true; return }
    $decoder=New-Object Text.UTF8Encoding($false,$true)
    $text=$decoder.GetString($output.ToArray())
    try { $result=$text | ConvertFrom-Json -ErrorAction Stop }
    catch { Stop-AbitInstall 'RESPONSE_JSON_INVALID' }
    $successful=$true
    return $result
  } catch {
    Add-AbitHttpFailureData $_ $operation ([bool]($OfficialNode -and $nodeArchive))
    throw
  } finally {
    if ($output) { $output.Dispose() }
    if ($input) { $input.Dispose() }
    if ($response) { $response.Dispose() }
    $request.Dispose(); $client.Dispose(); $handler.Dispose(); $cancel.Dispose()
    if ($Destination -and $destinationCreated -and -not $successful -and (Test-Path -LiteralPath $Destination)) {
      Assert-AbitPrivatePath $Destination
      Remove-Item -LiteralPath $Destination -Force
    }
  }
}
function Invoke-AbitProcess([string]$Executable,[string[]]$Arguments,[string]$Directory,[int]$TimeoutSeconds=10) {
  Assert-AbitLocalPath $Executable
  $info=New-Object Diagnostics.ProcessStartInfo
  $info.FileName=$Executable
  $quoted=@()
  foreach ($argument in $Arguments) {
    if ($argument -match '[\x00-\x1f\x7f"]' -or $argument.EndsWith('\')) { Stop-AbitInstall 'PROCESS_ARGUMENT_INVALID' }
    $quoted+=('"'+$argument+'"')
  }
  $info.Arguments=$quoted -join ' '
  $info.WorkingDirectory=$Directory
  $info.UseShellExecute=$false; $info.CreateNoWindow=$true
  $info.RedirectStandardOutput=$true; $info.RedirectStandardError=$true
  $info.EnvironmentVariables.Remove('NODE_OPTIONS'); $info.EnvironmentVariables.Remove('NODE_PATH')
  $process=New-Object Diagnostics.Process
  $process.StartInfo=$info
  try {
    $null=$process.Start()
    $stdout=$process.StandardOutput.ReadToEndAsync()
    $stderr=$process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit($TimeoutSeconds*1000)) {
      try { $process.Kill() } catch {}
      Stop-AbitInstall 'OWNED_PROCESS_TIMEOUT'
    }
    if (-not $stdout.Wait(1000) -or -not $stderr.Wait(1000)) { Stop-AbitInstall 'OWNED_PROCESS_OUTPUT_TIMEOUT' }
    if ($stdout.Result.Length -gt 65536 -or $stderr.Result.Length -gt 65536) { Stop-AbitInstall 'OWNED_PROCESS_OUTPUT_LIMIT' }
    return [pscustomobject]@{ ExitCode=$process.ExitCode; Stdout=$stdout.Result; Stderr=$stderr.Result }
  } finally { $process.Dispose() }
}
function Get-AbitNativeProgramFiles {
  $value=[Environment]::GetEnvironmentVariable('ProgramW6432')
  if (-not $value) { $value=$env:ProgramFiles }
  Assert-AbitLocalPath $value
  return [IO.Path]::GetFullPath($value).TrimEnd('\')
}
function Assert-AbitNodeRuntime([string]$Directory) {
  Assert-AbitPrivatePath $Directory -Directory
  $record=Read-AbitPrivateJson (Join-Path $Directory 'abit-runtime.json') 16384
  if ($record.schema -cne 'abit-node-runtime/v1' -or $record.version -cne $script:AbitNodeVersion -or $record.archiveSHA256 -cne $script:AbitNodeSHA256 -or $record.platform -cne 'win32' -or $record.architecture -cne 'x64' -or $record.nodeSHA256 -notmatch '^[a-f0-9]{64}$' -or $record.npmSHA256 -notmatch '^[a-f0-9]{64}$') { Stop-AbitInstall 'NODE_RUNTIME_CONFLICT' }
  $node=Join-Path $Directory 'node.exe'
  $npm=Join-Path $Directory 'node_modules\npm\bin\npm-cli.js'
  Assert-AbitPrivatePath $node; Assert-AbitPrivatePath $npm
  Assert-AbitHash $node $record.nodeSHA256 SHA256
  Assert-AbitHash $npm $record.npmSHA256 SHA256
  $version=Invoke-AbitProcess $node @('--version') $Directory 10
  if ($version.ExitCode -ne 0 -or $version.Stdout.Trim() -cne ('v'+$script:AbitNodeVersion) -or $version.Stderr.Trim()) { Stop-AbitInstall 'NODE_RUNTIME_INVALID' }
  return $node
}
function Install-AbitNodeRuntime([string]$Archive) {
  Assert-AbitHash $Archive $script:AbitNodeSHA256 SHA256
  $root=Join-Path (Get-AbitNativeProgramFiles) 'ABiT Remote'
  New-AbitPrivateDirectory $root
  $destination=Join-Path $root 'runtime'
  if (Test-Path -LiteralPath $destination) { return Assert-AbitNodeRuntime $destination }
  $staged=Join-Path $root ('runtime.install-'+[Guid]::NewGuid().ToString('N'))
  New-AbitPrivateDirectory $staged
  $zip=$null; $committed=$false
  try {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip=[IO.Compression.ZipFile]::OpenRead($Archive)
    $prefix='node-v'+$script:AbitNodeVersion+'-win-x64/'
    $entries=@(); $names=@{}; [long]$total=0
    if ($zip.Entries.Count -lt 3 -or $zip.Entries.Count -gt 30000) { Stop-AbitInstall 'NODE_ARCHIVE_LAYOUT_INVALID' }
    foreach ($entry in $zip.Entries) {
      $name=$entry.FullName
      if (-not $name.StartsWith($prefix,[StringComparison]::Ordinal) -or $name -match '[\\:\x00-\x1f\x7f]') { Stop-AbitInstall 'NODE_ARCHIVE_LAYOUT_INVALID' }
      $relative=$name.Substring($prefix.Length).TrimEnd('/')
      if (-not $relative) { if ($name -cne $prefix) { Stop-AbitInstall 'NODE_ARCHIVE_LAYOUT_INVALID' }; continue }
      foreach ($component in $relative.Split('/')) {
        if (-not $component -or $component -in @('.','..') -or $component -match '[<>|?*]' -or $component -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)' -or $component.EndsWith('.') -or $component.EndsWith(' ')) { Stop-AbitInstall 'NODE_ARCHIVE_PATH_INVALID' }
      }
      if ($names.ContainsKey($relative)) { Stop-AbitInstall 'NODE_ARCHIVE_DUPLICATE' }
      $names[$relative]=$true
      if ((($entry.ExternalAttributes -shr 16) -band 0xf000) -eq 0xa000 -or ($entry.ExternalAttributes -band 0x400)) { Stop-AbitInstall 'NODE_ARCHIVE_LINK_DENIED' }
      $target=[IO.Path]::GetFullPath((Join-Path $staged $relative.Replace('/','\')))
      if (-not $target.StartsWith($staged+'\',[StringComparison]::OrdinalIgnoreCase)) { Stop-AbitInstall 'NODE_ARCHIVE_PATH_INVALID' }
      $total+=$entry.Length
      if ($total -gt 536870912 -or $entry.Length -gt 134217728) { Stop-AbitInstall 'NODE_ARCHIVE_SIZE_INVALID' }
      $entries+=([pscustomobject]@{ Entry=$entry; Target=$target; Directory=$name.EndsWith('/') })
    }
    # Every destination has already been checked for exact archive root, traversal,
    # duplicate names and links. This new staging tree admits only SYSTEM/Admins.
    # Supply its private DACL atomically when creating each file; do not perform
    # repeated PowerShell/ACL walks for the entire npm tree.
    $fileSecurity=New-Object Security.AccessControl.FileSecurity
    $fileSecurity.SetAccessRuleProtection($true,$false)
    $fileSecurity.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
      $securityId=New-Object Security.Principal.SecurityIdentifier($sid)
      $fileSecurity.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($securityId,'FullControl','Allow')))
    }
    foreach ($item in $entries) {
      if ($item.Directory) { $null=[IO.Directory]::CreateDirectory($item.Target); continue }
      $parent=[IO.Path]::GetDirectoryName($item.Target)
      $null=[IO.Directory]::CreateDirectory($parent)
      $input=$item.Entry.Open(); $output=$null
      try {
        $output=New-Object IO.FileStream($item.Target,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,65536,[IO.FileOptions]::None,$fileSecurity)
        $input.CopyTo($output)
        if ($output.Length -ne $item.Entry.Length) { Stop-AbitInstall 'NODE_EXTRACTION_FAILED' }
        $output.Flush($true)
      } finally { $input.Dispose(); if ($output) { $output.Dispose() } }
    }
    $zip.Dispose(); $zip=$null
    $node=Join-Path $staged 'node.exe'
    $npm=Join-Path $staged 'node_modules\npm\bin\npm-cli.js'
    Assert-AbitPrivatePath $node; Assert-AbitPrivatePath $npm
    $record=[ordered]@{
      schema='abit-node-runtime/v1'; version=$script:AbitNodeVersion; platform='win32'; architecture='x64'
      archiveSHA256=$script:AbitNodeSHA256
      nodeSHA256=(Get-FileHash -LiteralPath $node -Algorithm SHA256).Hash.ToLowerInvariant()
      npmSHA256=(Get-FileHash -LiteralPath $npm -Algorithm SHA256).Hash.ToLowerInvariant()
      installedAt=[DateTimeOffset]::UtcNow.ToString('o')
    }
    Write-AbitPrivateJson (Join-Path $staged 'abit-runtime.json') $record
    $null=Assert-AbitNodeRuntime $staged
    if (Test-Path -LiteralPath $destination) { Stop-AbitInstall 'NODE_RUNTIME_CONFLICT' }
    [IO.Directory]::Move($staged,$destination); $committed=$true
    return Assert-AbitNodeRuntime $destination
  } finally {
    if ($zip) { $zip.Dispose() }
    if (-not $committed -and (Test-Path -LiteralPath $staged)) {
      Assert-AbitPrivatePath $staged -Directory
      foreach ($item in Get-ChildItem -LiteralPath $staged -Force -Recurse) { if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { Stop-AbitInstall 'STAGING_LINK_DENIED' } }
      Remove-Item -LiteralPath $staged -Recurse -Force
    }
  }
}
function Read-AbitSettings([byte[]]$Bytes) {
  if ($Bytes.Length -gt 131072 -or $Bytes.Length -lt 100) { Stop-AbitInstall 'SETTINGS_SIZE_INVALID' }
  try { $text=(New-Object Text.UTF8Encoding($false,$true)).GetString($Bytes) }
  catch { Stop-AbitInstall 'SETTINGS_UTF8_INVALID' }
  $settings=@{}
  foreach ($line in ($text -split '\r?\n')) {
    if (-not $line.Trim()) { continue }
    if ($line -match '[\x00-\x1f\x7f]') { Stop-AbitInstall 'SETTINGS_CONTROL_DENIED' }
    $at=$line.IndexOf('=')
    if ($at -le 0) { Stop-AbitInstall 'SETTINGS_FORMAT_INVALID' }
    $key=$line.Substring(0,$at)
    if ($key -notin @('MeshName','MeshType','MeshID','ServerID','MeshServer','webSocketMaskOverride','translation','ignoreProxyFile') -or $settings.ContainsKey($key)) { Stop-AbitInstall 'SETTINGS_OVERRIDE_DENIED' }
    $settings[$key]=$line.Substring($at+1)
  }
  if ($settings.MeshType -cne '2' -or -not $settings.MeshName -or $settings.MeshName.Length -gt 256 -or $settings.MeshID -notmatch '^0x[0-9A-Fa-f]{96}$' -or $settings.ServerID -notmatch '^[0-9A-Fa-f]{96}$') { Stop-AbitInstall 'SETTINGS_IDENTITY_INVALID' }
  $server=$null; $origin=[Uri]$script:AbitPublicOrigin
  if (-not [Uri]::TryCreate($settings.MeshServer,[UriKind]::Absolute,[ref]$server) -or $server.Scheme -ne 'wss' -or $server.Host -ne $origin.Host -or $server.Port -ne $origin.Port -or $server.AbsolutePath -cne '/console/agent.ashx' -or $server.Query -or $server.Fragment -or $server.UserInfo) { Stop-AbitInstall 'SETTINGS_ORIGIN_DENIED' }
  if ($settings.ContainsKey('webSocketMaskOverride') -and $settings.webSocketMaskOverride -notin @('0','1')) { Stop-AbitInstall 'SETTINGS_OVERRIDE_DENIED' }
  if ($settings.ContainsKey('ignoreProxyFile') -and $settings.ignoreProxyFile -cne '1') { Stop-AbitInstall 'SETTINGS_OVERRIDE_DENIED' }
  if ($settings.ContainsKey('translation')) {
    try { $translation=$settings.translation | ConvertFrom-Json -ErrorAction Stop } catch { Stop-AbitInstall 'SETTINGS_TRANSLATION_INVALID' }
    if ($translation -isnot [pscustomobject]) { Stop-AbitInstall 'SETTINGS_TRANSLATION_INVALID' }
  }
  return $settings
}
function Get-AbitMeshServices {
  return @(Get-CimInstance Win32_Service | Where-Object { $_.Name -match '^(?i:mesh ?agent)$' -or $_.PathName -match '(?i)(meshagent|meshservice)[^\\]*\.exe' })
}
function Get-AbitServiceExecutable($Service) {
  if ($Service.PathName -match '[\x00-\x1f\x7f]') { Stop-AbitInstall 'SERVICE_ARGUMENTS_DENIED' }
  $command=$Service.PathName.Trim()
  if ($command -match '^"([^"\r\n]+\.exe)"(?:\s.*)?$') { $binary=$matches[1] }
  elseif ($command -match '^([^"\r\n]+?\.exe)(?:\s.*)?$') { $binary=$matches[1] }
  else { Stop-AbitInstall 'SERVICE_PATH_INVALID' }
  if ($command -cne ('"'+$binary+'"') -and $command -cne $binary) {
    # The pinned native installer records the installer account as one metadata flag.
    $prefix='"'+$binary+'"'
    if (-not $command.StartsWith($prefix,[StringComparison]::Ordinal)) { Stop-AbitInstall 'SERVICE_ARGUMENTS_DENIED' }
    $suffix=$command.Substring($prefix.Length)
    if ($suffix -cnotmatch '^ --installedByUser="(S-1-[0-9]+(?:-[0-9]+){1,15})"$') { Stop-AbitInstall 'SERVICE_ARGUMENTS_DENIED' }
    $sidText=$matches[1]
    try { $installerSid=New-Object Security.Principal.SecurityIdentifier($sidText) }
    catch { Stop-AbitInstall 'SERVICE_ARGUMENTS_DENIED' }
    if ($installerSid.Value -cne $sidText) { Stop-AbitInstall 'SERVICE_ARGUMENTS_DENIED' }
  }
  Assert-AbitLocalPath $binary
  Assert-AbitHash $binary $script:AbitAgentSHA384 SHA384
  $directory=Get-Item -LiteralPath ([IO.Path]::GetDirectoryName($binary)) -Force
  if (-not $directory.PSIsContainer -or $directory.Parent.FullName -ne (Get-AbitNativeProgramFiles)) { Stop-AbitInstall 'SERVICE_DIRECTORY_INVALID' }
  return $binary
}
function Get-AbitNodeIdentity([string]$Binary) {
  Assert-AbitHash $Binary $script:AbitAgentSHA384 SHA384
  $result=Invoke-AbitProcess $Binary @('-nodeid') ([IO.Path]::GetDirectoryName($Binary)) 10
  $hex=$result.Stdout.Trim()
  if ($result.ExitCode -ne 0 -or $result.Stderr.Trim() -or $hex -notmatch '^[A-Fa-f0-9]{96}$') { Stop-AbitInstall 'NATIVE_ID_UNAVAILABLE' }
  $bytes=New-Object byte[] 48
  for ($index=0;$index -lt 48;$index++) { $bytes[$index]=[Convert]::ToByte($hex.Substring($index*2,2),16) }
  return [pscustomobject]@{ Hex=$hex.ToLowerInvariant(); NodeId=('node/console/'+[Convert]::ToBase64String($bytes).Replace('+','@').Replace('/','$')) }
}
function Assert-AbitPairingId([string]$Value) {
  if ($Value -notmatch '^[A-Za-z0-9_-]{16,128}$') { Stop-AbitInstall 'PAIRING_ID_INVALID' }
}
function Assert-AbitOwnership($Value) {
  if ($Value.ownerUserId -notmatch '^user/console/[^/\x00-\x20\x7f]{1,255}$' -or $Value.groupId -notmatch '^mesh/console/[A-Za-z0-9@$]{64}$') { Stop-AbitInstall 'PAIRING_OWNER_INVALID' }
}
function Assert-AbitPoll($Value,$Started) {
  if ($Value.pairingId -cne $Started.pairingId -or $Value.expiresAt -ne $Started.expiresAt -or $Value.state -notin @('pending','provisioning','approved','delivered','bound','connected','expired','denied','failed','revoked')) { Stop-AbitInstall 'PAIRING_STATE_INVALID' }
  if ($Value.state -in @('expired','denied','failed','revoked')) { Stop-AbitInstall ('PAIRING_'+$Value.state.ToUpperInvariant()) }
  Assert-AbitExpiry $Value.expiresAt
  if ($Value.intervalSeconds -lt 5 -or $Value.intervalSeconds -gt 30) { Stop-AbitInstall 'POLL_INTERVAL_INVALID' }
  if ($Value.state -in @('approved','delivered','bound','connected')) { Assert-AbitOwnership $Value }
}
function Assert-AbitManifest($Value,$Started) {
  if ($Value.protocolVersion -ne 1 -or $Value.pairingId -cne $Started.pairingId -or $Value.expiresAt -ne $Started.expiresAt -or $Value.publicOrigin -cne $script:AbitPublicOrigin -or $Value.platform -cne 'win32' -or $Value.architecture -cne 'x64') { Stop-AbitInstall 'PACKAGE_IDENTITY_INVALID' }
  Assert-AbitExpiry $Value.expiresAt
  Assert-AbitOwnership $Value
  $nativeUrl=$script:AbitPublicOrigin+'/pair/device/agent?pairingId='+[Uri]::EscapeDataString($Started.pairingId)
  if ($Value.nativeAgent.url -cne $nativeUrl -or $Value.nativeAgent.sha384 -cne $script:AbitAgentSHA384 -or $Value.nativeAgent.size -ne $script:AbitAgentBytes) { Stop-AbitInstall 'NATIVE_PACKAGE_NOT_APPROVED' }
  if ($Value.bootstrap.url -cne ($script:AbitPublicOrigin+'/install/windows-bootstrap.ps1') -or $Value.bootstrap.sha256 -notmatch '^[a-f0-9]{64}$') { Stop-AbitInstall 'BOOTSTRAP_PACKAGE_INVALID' }
  if ($Value.nodeRuntime.version -cne $script:AbitNodeVersion -or $Value.nodeRuntime.url -cne $script:AbitNodeUrl -or $Value.nodeRuntime.sha256 -cne $script:AbitNodeSHA256) { Stop-AbitInstall 'NODE_PACKAGE_NOT_APPROVED' }
  if ($Value.settingsBase64 -isnot [string] -or $Value.settingsBase64.Length -gt 174764 -or $Value.settingsBase64 -notmatch '^[A-Za-z0-9+/]*={0,2}$' -or $Value.settingsSha384 -notmatch '^[a-f0-9]{96}$') { Stop-AbitInstall 'SETTINGS_PACKAGE_INVALID' }
  try { $settingsBytes=[Convert]::FromBase64String($Value.settingsBase64) } catch { Stop-AbitInstall 'SETTINGS_PACKAGE_INVALID' }
  $algorithm=[Security.Cryptography.SHA384]::Create()
  try { $digest=([BitConverter]::ToString($algorithm.ComputeHash($settingsBytes))).Replace('-','').ToLowerInvariant() } finally { $algorithm.Dispose() }
  if ($digest -cne $Value.settingsSha384) { Stop-AbitInstall 'SETTINGS_HASH_MISMATCH' }
  $settings=Read-AbitSettings $settingsBytes
  $groupBytes=New-Object byte[] 48
  for ($index=0;$index -lt 48;$index++) { $groupBytes[$index]=[Convert]::ToByte($settings.MeshID.Substring(2+$index*2,2),16) }
  $groupId='mesh/console/'+[Convert]::ToBase64String($groupBytes).Replace('+','@').Replace('/','$')
  if ($groupId -cne $Value.groupId) { Stop-AbitInstall 'SETTINGS_GROUP_MISMATCH' }
  return ,$settingsBytes
}

function Get-AbitRecoveryPolicy([string]$ServiceName) {
  if (-not ('ABiTRemoteBootstrap.ServiceQueries' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace ABiTRemoteBootstrap {
  public sealed class RecoveryPolicy {
    public uint ResetSeconds;
    public uint[] Types;
    public uint[] Delays;
    public bool NonCrashFailures;
  }
  public static class ServiceQueries {
    [StructLayout(LayoutKind.Sequential)]
    private struct FailureActions {
      public uint ResetPeriod;
      public IntPtr RebootMessage;
      public IntPtr Command;
      public uint Count;
      public IntPtr Actions;
    }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr OpenSCManager(string machine, string database, uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool QueryServiceConfig2(IntPtr service, uint level, IntPtr buffer, uint size, out uint required);
    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);
    private static IntPtr Query(IntPtr service, uint level) {
      uint size;
      QueryServiceConfig2(service, level, IntPtr.Zero, 0, out size);
      if (size == 0 || size > 1048576) throw new Win32Exception();
      IntPtr buffer=Marshal.AllocHGlobal((int)size);
      if (!QueryServiceConfig2(service,level,buffer,size,out size)) {
        int error=Marshal.GetLastWin32Error(); Marshal.FreeHGlobal(buffer); throw new Win32Exception(error);
      }
      return buffer;
    }
    public static RecoveryPolicy Read(string name) {
      IntPtr manager=IntPtr.Zero, service=IntPtr.Zero, actions=IntPtr.Zero, flag=IntPtr.Zero;
      try {
        manager=OpenSCManager(null,null,1);
        if (manager==IntPtr.Zero) throw new Win32Exception();
        service=OpenService(manager,name,1);
        if (service==IntPtr.Zero) throw new Win32Exception();
        actions=Query(service,2);
        FailureActions value=(FailureActions)Marshal.PtrToStructure(actions,typeof(FailureActions));
        if (value.Count > 32 || (value.Count > 0 && value.Actions==IntPtr.Zero)) throw new InvalidOperationException();
        RecoveryPolicy result=new RecoveryPolicy { ResetSeconds=value.ResetPeriod, Types=new uint[value.Count], Delays=new uint[value.Count] };
        for (int i=0;i<value.Count;i++) {
          result.Types[i]=unchecked((uint)Marshal.ReadInt32(value.Actions,i*8));
          result.Delays[i]=unchecked((uint)Marshal.ReadInt32(value.Actions,i*8+4));
        }
        flag=Query(service,4);
        result.NonCrashFailures=Marshal.ReadInt32(flag)!=0;
        return result;
      } finally {
        if (flag!=IntPtr.Zero) Marshal.FreeHGlobal(flag);
        if (actions!=IntPtr.Zero) Marshal.FreeHGlobal(actions);
        if (service!=IntPtr.Zero) CloseServiceHandle(service);
        if (manager!=IntPtr.Zero) CloseServiceHandle(manager);
      }
    }
  }
}
'@
  }
  return [ABiTRemoteBootstrap.ServiceQueries]::Read($ServiceName)
}
function Assert-AbitRecoveryPolicy($Policy) {
  if ($Policy.ResetSeconds -ne 7200 -or $Policy.Types.Count -ne 3 -or $Policy.Delays.Count -ne 3 -or -not $Policy.NonCrashFailures) { Stop-AbitInstall 'SERVICE_RECOVERY_UNCONFIRMED' }
  for ($index=0;$index -lt 3;$index++) {
    if ($Policy.Types[$index] -ne 1 -or $Policy.Delays[$index] -ne 5000) { Stop-AbitInstall 'SERVICE_RECOVERY_UNCONFIRMED' }
  }
}
function Set-AbitNewServiceRecovery($Service) {
  if ($Service.Name -cne 'Mesh Agent' -or $Service.StartName -ne 'LocalSystem') { Stop-AbitInstall 'SERVICE_IDENTITY_INVALID' }
  $null=Get-AbitServiceExecutable $Service
  Set-Service -Name $Service.Name -StartupType Automatic
  $sc=Join-Path $env:SystemRoot 'System32\sc.exe'
  foreach ($arguments in @(
    @('failure',$Service.Name,'reset=','7200','actions=','restart/5000/restart/5000/restart/5000'),
    @('failureflag',$Service.Name,'1')
  )) {
    $result=Invoke-AbitProcess $sc $arguments $env:SystemRoot 10
    if ($result.ExitCode -ne 0) { Stop-AbitInstall 'SERVICE_RECOVERY_FAILED' }
  }
  $fresh=Get-CimInstance Win32_Service -Filter "Name='Mesh Agent'"
  if ($fresh.StartMode -ne 'Auto' -or $fresh.StartName -ne 'LocalSystem' -or $fresh.State -ne 'Running') { Stop-AbitInstall 'SERVICE_START_UNCONFIRMED' }
  Assert-AbitRecoveryPolicy (Get-AbitRecoveryPolicy $Service.Name)
  return $fresh
}
function Assert-AbitOwnedInstallation([string]$ReceiptPath) {
  $receipt=Read-AbitPrivateJson $ReceiptPath 32768
  if ($receipt.schema -cne 'abit-windows-agent-installation/v1' -or $receipt.status -cne 'connected' -or $receipt.publicOrigin -cne $script:AbitPublicOrigin -or $receipt.agentSHA384 -cne $script:AbitAgentSHA384 -or $receipt.settingsSHA384 -notmatch '^[a-f0-9]{96}$' -or $receipt.serviceName -cne 'Mesh Agent') { Stop-AbitInstall 'OWNERSHIP_RECEIPT_INVALID' }
  Assert-AbitPairingId $receipt.pairingId
  Assert-AbitOwnership $receipt
  $services=@(Get-AbitMeshServices)
  if ($services.Count -ne 1 -or $services[0].Name -cne $receipt.serviceName -or $services[0].StartName -ne 'LocalSystem') { Stop-AbitInstall 'OWNED_SERVICE_CONFLICT' }
  $service=$services[0]
  $binary=Get-AbitServiceExecutable $service
  if (-not $binary.Equals([string]$receipt.binaryPath,[StringComparison]::OrdinalIgnoreCase)) { Stop-AbitInstall 'OWNED_SERVICE_CONFLICT' }
  $settingsPath=[IO.Path]::ChangeExtension($binary,'.msh')
  if (-not $settingsPath.Equals([string]$receipt.settingsPath,[StringComparison]::OrdinalIgnoreCase)) { Stop-AbitInstall 'OWNED_SERVICE_CONFLICT' }
  Assert-AbitPrivatePath $settingsPath
  Assert-AbitHash $settingsPath $receipt.settingsSHA384 SHA384
  $null=Read-AbitSettings ([IO.File]::ReadAllBytes($settingsPath))
  $identity=Get-AbitNodeIdentity $binary
  if ($identity.NodeId -cne $receipt.nodeId) { Stop-AbitInstall 'OWNED_NATIVE_ID_CHANGED' }
  $runtime=Join-Path (Get-AbitNativeProgramFiles) 'ABiT Remote\runtime'
  $node=Assert-AbitNodeRuntime $runtime
  if (-not $node.Equals([string]$receipt.nodePath,[StringComparison]::OrdinalIgnoreCase)) { Stop-AbitInstall 'OWNED_RUNTIME_CHANGED' }
  Assert-AbitRecoveryPolicy (Get-AbitRecoveryPolicy $service.Name)
  if ($service.StartMode -ne 'Auto') { Stop-AbitInstall 'OWNED_STARTUP_CHANGED' }
  return [pscustomobject]@{
    status='already-installed'; hostname=$env:COMPUTERNAME; publicOrigin=$script:AbitPublicOrigin
    serviceName=$service.Name; serviceRunning=($service.State -eq 'Running')
    automaticStart=$true; recoveryVerified=$true; identityPreserved=$true
    onlineVerification='Not requested; check the signed-in dashboard.'
    receipt=$ReceiptPath
  }
}
# A pairing that expired before package redemption can be retried with a new
# approval. Never reuse the token or recover an uncertain redemption/install.
function Test-AbitExpiredApprovalRecord($Record,[string]$Hostname,[long]$Now) {
  if (-not $Record -or
      $Record.schema -cne 'abit-windows-agent-pending/v1' -or
      $Record.phase -cne 'awaiting-approval' -or
      $Record.publicOrigin -cne $script:AbitPublicOrigin -or
      -not [string]::Equals([string]$Record.hostname,$Hostname,[StringComparison]::OrdinalIgnoreCase) -or
      $Record.reviewRequired -isnot [bool] -or -not $Record.reviewRequired -or
      $Record.lastFailure.stage -cne 'awaiting-approval' -or
      -not (($Record.lastFailure.category -ceq 'network' -and $Record.lastErrorCode -ceq 'INSTALLATION_IO_FAILED') -or
            ($Record.lastFailure.category -ceq 'checked-error' -and $Record.lastErrorCode -ceq 'PAIRING_EXPIRED')) -or
      ($Record.expiresAt -isnot [int] -and $Record.expiresAt -isnot [long]) -or
      $Record.expiresAt -le 0 -or $Record.expiresAt -gt $Now -or
      $Record.pairingId -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return $false }
  $allowed=@('schema','phase','publicOrigin','hostname','pairingId','deviceToken','expiresAt','createdAt','lastErrorCode','lastFailure','reviewRequired')
  foreach ($property in $Record.PSObject.Properties) {
    if ($allowed -cnotcontains $property.Name) { return $false }
  }
  return $true
}
function Move-AbitExpiredApprovalAside([string]$StateRoot,[string]$PendingPath,[string]$ReceiptPath) {
  # Called only with the installer lock held; use the same private directory so
  # the original incident record retains its ACL and no package is deleted.
  $pending=Read-AbitPrivateJson $PendingPath 32768
  if (-not (Test-AbitExpiredApprovalRecord $pending $env:COMPUTERNAME (Get-AbitNow)) -or
      (Test-Path -LiteralPath $ReceiptPath) -or
      (Test-Path -LiteralPath (Join-Path $env:ProgramData 'ABiT-Remote-Bootstrap')) -or
      (Test-Path -LiteralPath (Join-Path (Get-AbitNativeProgramFiles) 'ABiT Remote')) -or
      @(Get-AbitMeshServices).Count -gt 0 -or
      @(Get-ChildItem -LiteralPath $StateRoot -Filter 'package-*' -Force -ErrorAction Stop).Count -gt 0) {
    Stop-AbitInstall 'PREVIOUS_INSTALLATION_REQUIRES_REVIEW'
  }
  $archive=Join-Path $StateRoot ('expired-approval-'+$pending.pairingId+'.json')
  Assert-AbitLocalPath $archive
  if (Test-Path -LiteralPath $archive) { Stop-AbitInstall 'PREVIOUS_INSTALLATION_REQUIRES_REVIEW' }
  [IO.File]::Move($PendingPath,$archive)
  Assert-AbitPrivatePath $archive
  Write-Host 'The previous approval expired before installation. A fresh approval is required.'
}
function Invoke-AbitConnect {
  $ErrorActionPreference='Stop'
  if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem -or [Environment]::OSVersion.Version.Major -lt 10) { Stop-AbitInstall 'WINDOWS_X64_REQUIRED' }
  $processors=@(Get-CimInstance Win32_Processor)
  if (-not $processors.Count -or @($processors | Where-Object { $_.Architecture -ne 9 }).Count) { Stop-AbitInstall 'WINDOWS_X64_REQUIRED' }
  $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
  $principal=New-Object Security.Principal.WindowsPrincipal($identity)
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-AbitInstall 'ELEVATED_POWERSHELL_REQUIRED' }

  $stateRoot=Join-Path $env:ProgramData 'ABiT Remote'
  Assert-AbitLocalPath $stateRoot
  $receiptPath=Join-Path $stateRoot 'installation.json'
  if (Test-Path -LiteralPath $receiptPath) { return Assert-AbitOwnedInstallation $receiptPath }
  if (@(Get-AbitMeshServices).Count -gt 0) { Stop-AbitInstall 'EXISTING_AGENT_REQUIRES_REVIEW' }
  if (Test-Path -LiteralPath (Join-Path $env:ProgramData 'ABiT-Remote-Bootstrap')) { Stop-AbitInstall 'PREVIOUS_BOOTSTRAP_REQUIRES_REVIEW' }
  New-AbitPrivateDirectory $stateRoot
  $pendingPath=Join-Path $stateRoot 'pending-installation.json'
  $lockPath=Join-Path $stateRoot 'installation.lock'
  if (Test-Path -LiteralPath $lockPath) { Stop-AbitInstall 'PREVIOUS_INSTALLATION_REQUIRES_REVIEW' }
  $lock=New-AbitPrivateFile $lockPath
  $started=$null; $transaction=$null; $packageDirectory=$null
  try {
    if (Test-Path -LiteralPath $pendingPath) { Move-AbitExpiredApprovalAside $stateRoot $pendingPath $receiptPath }
    Write-Host 'Preparing a secure ABiT device connection...'
    $started=Invoke-AbitHttp -Uri ($script:AbitPublicOrigin+'/pair/device/start') -Method POST -Body @{hostname=$env:COMPUTERNAME;platform='win32';architecture='x64'}
    if ($started.protocolVersion -ne 1 -or $started.deviceToken -notmatch '^[A-Za-z0-9_-]{32,512}$' -or $started.userCode -notmatch '^[A-Z0-9-]{6,24}$' -or $started.verificationUri -cne ($script:AbitPublicOrigin+'/pair/approve') -or $started.intervalSeconds -lt 5 -or $started.intervalSeconds -gt 30) { Stop-AbitInstall 'PAIRING_START_INVALID' }
    Assert-AbitPairingId $started.pairingId
    Assert-AbitExpiry $started.expiresAt
    $transaction=[ordered]@{
      schema='abit-windows-agent-pending/v1'; phase='awaiting-approval'; publicOrigin=$script:AbitPublicOrigin
      hostname=$env:COMPUTERNAME; pairingId=$started.pairingId; deviceToken=$started.deviceToken
      expiresAt=$started.expiresAt; createdAt=[DateTimeOffset]::UtcNow.ToString('o')
    }
    Write-AbitPrivateJson $pendingPath $transaction
    Write-Host ('Open '+$started.verificationUri+' and sign in with the ABiT account you will use in ChatGPT.')
    Write-Host ('Approval code: '+$started.userCode)
    Write-Host ('Approve this server: '+$env:COMPUTERNAME)
    try { Start-Process -FilePath $started.verificationUri | Out-Null } catch { Write-Host 'Open the approval address on another browser if this server has no browser.' }
    while ($true) {
      Assert-AbitExpiry $started.expiresAt
      Start-Sleep -Seconds $started.intervalSeconds
      $poll=Invoke-AbitHttp -Uri ($script:AbitPublicOrigin+'/pair/device/poll') -Method POST -Token $started.deviceToken -Body @{pairingId=$started.pairingId}
      Assert-AbitPoll $poll $started
      if ($poll.state -eq 'approved') { break }
      if ($poll.state -notin @('pending','provisioning')) { Stop-AbitInstall 'PACKAGE_STATE_REQUIRES_REVIEW' }
      $started.intervalSeconds=$poll.intervalSeconds
    }
    # Persist the uncertainty boundary before redeeming the one-use package.
    $transaction.phase='package-requesting'
    Write-AbitPrivateJson $pendingPath $transaction
    Assert-AbitExpiry $started.expiresAt
    $package=Invoke-AbitHttp -Uri ($script:AbitPublicOrigin+'/pair/device/package') -Method POST -Token $started.deviceToken -Body @{pairingId=$started.pairingId}
    $settingsBytes=Assert-AbitManifest $package $started
    if ($package.ownerUserId -cne $poll.ownerUserId -or $package.groupId -cne $poll.groupId) { Stop-AbitInstall 'PAIRING_OWNER_CHANGED' }
    $transaction.phase='package-received'
    $transaction.package=$package
    Write-AbitPrivateJson $pendingPath $transaction

    $packageDirectory=Join-Path $stateRoot ('package-'+$started.pairingId)
    if (Test-Path -LiteralPath $packageDirectory) { Stop-AbitInstall 'PACKAGE_DIRECTORY_CONFLICT' }
    New-AbitPrivateDirectory $packageDirectory
    $agentPath=Join-Path $packageDirectory 'meshagent.exe'
    $settingsPath=Join-Path $packageDirectory 'meshagent.msh'
    $bootstrapPath=Join-Path $packageDirectory 'abit-device-bootstrap.ps1'
    $archivePath=Join-Path $packageDirectory 'node-v24.24.0-win-x64.zip'
    Assert-AbitExpiry $started.expiresAt
    Invoke-AbitHttp -Uri $package.nativeAgent.url -Token $started.deviceToken -Destination $agentPath -MaximumBytes $script:AbitAgentBytes
    if ((Get-Item -LiteralPath $agentPath).Length -ne $script:AbitAgentBytes) { Stop-AbitInstall 'NATIVE_SIZE_MISMATCH' }
    Assert-AbitHash $agentPath $script:AbitAgentSHA384 SHA384
    Invoke-AbitHttp -Uri $package.bootstrap.url -Destination $bootstrapPath -MaximumBytes 262144
    Assert-AbitHash $bootstrapPath $package.bootstrap.sha256 SHA256
    Write-AbitPrivateBytes $settingsPath $settingsBytes
    Assert-AbitHash $settingsPath $package.settingsSha384 SHA384
    Assert-AbitExpiry $started.expiresAt
    $transaction.stage='node-download'
    Write-AbitPrivateJson $pendingPath $transaction
    Write-Host 'Downloading the verified private runtime...'
    Invoke-AbitNodeArchiveDownload $archivePath
    $transaction.stage='node-runtime-extraction'
    Write-AbitPrivateJson $pendingPath $transaction
    Write-Host 'Installing the verified private runtime and background agent...'
    $node=Install-AbitNodeRuntime $archivePath
    Assert-AbitExpiry $started.expiresAt
    if (@(Get-AbitMeshServices).Count -gt 0) { Stop-AbitInstall 'AGENT_APPEARED_DURING_APPROVAL' }
    $transaction.phase='native-install-started'; $transaction.stage='native-installation'
    Write-AbitPrivateJson $pendingPath $transaction
    $powershell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not [Environment]::Is64BitProcess) { $powershell=Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe' }
    $previousPath=$env:PATH
    try {
      # This process-only PATH lets the reviewed bootstrap find our private Node.
      # Device workers select the same absolute runtime independently of machine PATH.
      $env:PATH=[IO.Path]::GetDirectoryName($node)+';'+$previousPath
      $arguments=@('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$bootstrapPath,
        '-AgentPath',$agentPath,'-SettingsPath',$settingsPath,'-ExpectedSHA384',$script:AbitAgentSHA384,
        '-ExpectedSettingsSHA384',$package.settingsSha384,'-PublicUrl',$script:AbitPublicOrigin,'-Install')
      $installed=Invoke-AbitProcess $powershell $arguments $packageDirectory 180
    } finally { $env:PATH=$previousPath }
    if ($installed.ExitCode -ne 0) { Stop-AbitInstall 'NATIVE_INSTALL_REQUIRES_REVIEW' }
    $services=@(Get-AbitMeshServices)
    if ($services.Count -ne 1 -or $services[0].Name -cne 'Mesh Agent' -or $services[0].State -ne 'Running' -or $services[0].StartName -ne 'LocalSystem') { Stop-AbitInstall 'NATIVE_INSTALL_UNCONFIRMED' }
    $service=$services[0]
    $installedBinary=Get-AbitServiceExecutable $service
    $installedSettings=[IO.Path]::ChangeExtension($installedBinary,'.msh')
    Assert-AbitPrivatePath $installedSettings
    Assert-AbitHash $installedSettings $package.settingsSha384 SHA384
    $null=Read-AbitSettings ([IO.File]::ReadAllBytes($installedSettings))
    $service=Set-AbitNewServiceRecovery $service
    $native=$null
    for ($attempt=0;$attempt -lt 6;$attempt++) {
      Assert-AbitExpiry $started.expiresAt
      try { $native=Get-AbitNodeIdentity $installedBinary; break }
      catch { if ($_.Exception.Data['AbitCode'] -ne 'NATIVE_ID_UNAVAILABLE' -or $attempt -eq 5) { throw }; Start-Sleep -Seconds 5 }
    }
    if (-not $native) { Stop-AbitInstall 'NATIVE_ID_UNAVAILABLE' }
    $transaction.phase='native-installed'; $transaction.nodeId=$native.NodeId
    $transaction.binaryPath=$installedBinary; $transaction.settingsPath=$installedSettings
    Write-AbitPrivateJson $pendingPath $transaction
    Assert-AbitExpiry $started.expiresAt
    $bound=Invoke-AbitHttp -Uri ($script:AbitPublicOrigin+'/pair/device/bind') -Method POST -Token $started.deviceToken -Body @{pairingId=$started.pairingId;nodeIdHex=$native.Hex}
    if ($bound.pairingId -cne $started.pairingId -or $bound.state -cne 'bound' -or $bound.nodeId -cne $native.NodeId) { Stop-AbitInstall 'NATIVE_BIND_UNCONFIRMED' }
    $transaction.phase='bound-awaiting-connection'
    Write-AbitPrivateJson $pendingPath $transaction
    Write-Host 'Agent installed. Waiting for the hub to verify this exact device...'
    while ($true) {
      Assert-AbitExpiry $started.expiresAt
      Start-Sleep -Seconds $started.intervalSeconds
      $poll=Invoke-AbitHttp -Uri ($script:AbitPublicOrigin+'/pair/device/poll') -Method POST -Token $started.deviceToken -Body @{pairingId=$started.pairingId}
      Assert-AbitPoll $poll $started
      if ($poll.ownerUserId -cne $package.ownerUserId -or $poll.groupId -cne $package.groupId -or $poll.nodeId -cne $native.NodeId) { Stop-AbitInstall 'NATIVE_IDENTITY_CHANGED' }
      if ($poll.state -eq 'connected' -and $poll.online -eq $true) { break }
      if ($poll.state -notin @('bound','connected')) { Stop-AbitInstall 'NATIVE_CONNECTION_UNCONFIRMED' }
      $started.intervalSeconds=$poll.intervalSeconds
    }
    $service=Get-CimInstance Win32_Service -Filter "Name='Mesh Agent'"
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto' -or $service.StartName -ne 'LocalSystem') { Stop-AbitInstall 'SERVICE_START_UNCONFIRMED' }
    Assert-AbitHash $installedBinary $script:AbitAgentSHA384 SHA384
    Assert-AbitHash $installedSettings $package.settingsSha384 SHA384
    Assert-AbitRecoveryPolicy (Get-AbitRecoveryPolicy $service.Name)
    $receipt=[ordered]@{
      schema='abit-windows-agent-installation/v1'; status='connected'; publicOrigin=$script:AbitPublicOrigin
      hostname=$env:COMPUTERNAME; pairingId=$started.pairingId; ownerUserId=$package.ownerUserId; groupId=$package.groupId
      nodeId=$native.NodeId; serviceName=$service.Name; binaryPath=$installedBinary; settingsPath=$installedSettings
      agentSHA384=$script:AbitAgentSHA384; settingsSHA384=$package.settingsSha384; bootstrapSHA256=$package.bootstrap.sha256
      nodePath=$node; nodeVersion=$script:AbitNodeVersion; nodeArchiveSHA256=$script:AbitNodeSHA256
      automaticStart=$true; failureRestartVerified=$true; completedAt=[DateTimeOffset]::UtcNow.ToString('o')
    }
    Write-AbitPrivateJson $receiptPath $receipt
    Remove-Item -LiteralPath $pendingPath -Force
    foreach ($item in Get-ChildItem -LiteralPath $packageDirectory -Force -Recurse) { Assert-AbitLocalPath $item.FullName }
    Remove-Item -LiteralPath $packageDirectory -Recurse -Force
    return [pscustomobject]@{
      status='connected'; hostname=$env:COMPUTERNAME; publicOrigin=$script:AbitPublicOrigin
      serviceRunning=$true; automaticStart=$true; recoveryVerified=$true; nativeIdentityVerified=$true
      receipt=$receiptPath
    }
  } catch {
    if ($transaction) {
      $safeCode=$_.Exception.Data['AbitCode']
      if (-not $safeCode -or $safeCode -notmatch '^[A-Z0-9_]{1,80}$') { $safeCode='INSTALLATION_IO_FAILED' }
      $transaction.lastErrorCode=$safeCode
      $failureStage=if ($transaction.stage) {$transaction.stage} else {$transaction.phase}
      $transaction.lastFailure=Get-AbitFailureDetails $_ $failureStage
      $transaction.reviewRequired=$true
      try { Write-AbitPrivateJson $pendingPath $transaction } catch {}
    }
    throw
  } finally {
    $lock.Dispose()
    if (Test-Path -LiteralPath $lockPath) { Assert-AbitPrivatePath $lockPath; Remove-Item -LiteralPath $lockPath -Force }
  }
}

# Dot sourcing is for the repository's isolated tests; it performs no installation.
if ($MyInvocation.InvocationName -ne '.') {
  Show-AbitConnectBrand
  try {
    $result=Invoke-AbitConnect
    $global:LASTEXITCODE=0
    $result | ConvertTo-Json -Depth 5
    if ($result.status -eq 'already-installed' -and -not $result.serviceRunning) {
      Write-Host 'The existing owned agent is stopped. Its identity was preserved; inspect its service state before starting work.'
      $global:LASTEXITCODE=2
      if ($PSCommandPath) { exit 2 }
      return
    }
  } catch {
    $code=$_.Exception.Data['AbitCode']
    if (-not $code -or $code -notmatch '^[A-Z0-9_]{1,80}$') { $code='INSTALLATION_IO_FAILED' }
    Write-Host ('ABiT connection was not completed: '+$code+'.')
    if ($code -ceq 'EXISTING_AGENT_REQUIRES_REVIEW') {
      Write-Host 'An existing agent was found and left unchanged. Ask the ABiT Remote administrator to grant your authorized account access to this existing device. Do not uninstall the agent or retry setup to change ownership.'
    } else {
      Write-Host 'No success is claimed. Existing agent identity was preserved. Inspect the private ABiT installation record before retrying an uncertain installation.'
    }
    $global:LASTEXITCODE=1
    if ($PSCommandPath) { exit 1 }
    return
  }
}
