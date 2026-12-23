param(
  [Parameter(Mandatory=$true)][ValidateSet('Install','Rollback')][string]$Mode,
  [Parameter(Mandatory=$true)][string]$ArtifactPath,
  [Parameter(Mandatory=$true)][string]$Approval
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ($env:COMPUTERNAME -ne 'DEV-02' -or $Approval -ne 'chat-20261223-dev02-kvm-upstream-candidate-approved' -or $env:AGENT_NAME -ne 'DEV-02' -or -not $env:BUILD_BUILDID) { throw 'TARGET_OR_APPROVAL_MISMATCH' }
$old='CBF10A37FC01F74F2473AECA0A4B391DCA6F9D0A8D0300AA7181DBCE7BACC51E'
$new='156F3392B014A746656F4086751F44E8CF742E1852CB7D04A72C76328C6462D2'
$exe='C:\Program Files\Mesh Agent\MeshAgent.exe'
$backup="$exe.ar-issue2-11365.bak"
$svc='Mesh Agent'
function Hash([string]$File) { (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash }
function Check-Idle {
  $s=Get-CimInstance Win32_Service -Filter "Name='Mesh Agent'"
  if ($s.State -ne 'Running' -or $s.ProcessId -eq 0 -or $s.StartName -ne 'LocalSystem') { throw 'SERVICE_BASELINE_MISMATCH' }
  $p=Get-CimInstance Win32_Process -Filter "ProcessId=$($s.ProcessId)"
  if ($p.ExecutablePath -ne $exe -or $p.SessionId -ne 0) { throw 'SERVICE_PATH_MISMATCH' }
  $others=@(Get-CimInstance Win32_Process -Filter "Name='MeshAgent.exe'" | Where-Object {$_.ProcessId -ne $s.ProcessId})
  if ($others.Count) { throw 'ACTIVE_CAPTURE_SESSION_ABORT' }
}
function Wait-Healthy([string]$Expected) {
  for($i=0;$i -lt 20;$i++){
    Start-Sleep -Seconds 2
    $s=Get-CimInstance Win32_Service -Filter "Name='Mesh Agent'"
    if ($s.State -eq 'Running' -and $s.ProcessId -gt 0 -and (Hash $exe) -eq $Expected) {
      $p=Get-CimInstance Win32_Process -Filter "ProcessId=$($s.ProcessId)"
      if($p.ExecutablePath -eq $exe -and $p.SessionId -eq 0 -and @(Get-NetTCPConnection -OwningProcess $s.ProcessId -State Established -ErrorAction SilentlyContinue).Count -gt 0){return}
    }
  }
  throw 'SERVICE_CONNECTION_OR_HASH_NOT_VERIFIED'
}
function Replace-Service([string]$From,[string]$Expected) {
  if ((Hash $From) -ne $Expected) { throw 'REPLACEMENT_HASH_MISMATCH' }
  $tmp="$exe.ar-issue2-$env:BUILD_BUILDID.tmp"
  if(Test-Path -LiteralPath $tmp){throw 'EXISTING_STAGED_FILE'}
  Copy-Item -LiteralPath $From -Destination $tmp
  if((Hash $tmp) -ne $Expected){throw 'STAGED_HASH_MISMATCH'}
  Set-Acl -LiteralPath $tmp -AclObject (Get-Acl -LiteralPath $exe)
  $displaced="$exe.ar-issue2-$env:BUILD_BUILDID-$Expected.displaced"
  if(Test-Path -LiteralPath $displaced){throw 'EXISTING_DISPLACED_FILE'}
  $previous=Hash $exe
  [IO.File]::Replace($tmp,$exe,$displaced)
  if((Hash $displaced) -ne $previous){throw 'DISPLACED_HASH_MISMATCH'}
  if((Hash $exe) -ne $Expected){throw 'INSTALLED_HASH_MISMATCH'}
}
Check-Idle
if($Mode -eq 'Install'){
  $candidate=Join-Path $ArtifactPath 'MeshService64.exe'
  if((Hash $candidate) -ne $new -or (Hash $exe) -ne $old ){throw 'BASELINE_OR_CANDIDATE_MISMATCH'}
  if(-not (Test-Path -LiteralPath $backup)){Copy-Item -LiteralPath $exe -Destination $backup}
  if((Hash $backup) -ne $old){throw 'BACKUP_HASH_MISMATCH'}
  Check-Idle
  try {
    Stop-Service -Name $svc -ErrorAction Stop
    (Get-Service -Name $svc).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
    Replace-Service $candidate $new
    Start-Service -Name $svc
    Wait-Healthy $new
    [pscustomobject]@{scope='DEV-02';mode=$Mode;candidateSha256=$new;backupSha256=$old;serviceHealth='connected';actualDesktopVerified=$false;run=$env:BUILD_BUILDID} | ConvertTo-Json -Compress
  } catch {
    $reason=$_.Exception.Message
    Stop-Service -Name $svc -ErrorAction SilentlyContinue
    (Get-Service -Name $svc).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
    if((Hash $exe) -eq $new){Replace-Service $backup $old}
    elseif((Hash $exe) -ne $old){throw 'ROLLBACK_UNKNOWN_EXECUTABLE_HASH'}
    Start-Service -Name $svc
    Wait-Healthy $old
    throw "CANDIDATE_FAILED_ROLLBACK_VERIFIED: $reason"
  }
} else {
  if((Hash $backup) -ne $old -or (Hash $exe) -ne $new){throw 'ROLLBACK_BASELINE_MISMATCH'}
  Stop-Service -Name $svc
  (Get-Service -Name $svc).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
  Replace-Service $backup $old
  Start-Service -Name $svc
  Wait-Healthy $old
  [pscustomobject]@{scope='DEV-02';mode=$Mode;restoredSha256=$old;serviceHealth='connected';run=$env:BUILD_BUILDID} | ConvertTo-Json -Compress
}
