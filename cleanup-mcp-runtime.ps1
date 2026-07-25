$ErrorActionPreference = 'SilentlyContinue'

$runtimeDir = 'C:\Code\mcp-dev02-server\.runtime'
$maxCompletedJobs = 40
$maxAge = (Get-Date).ToUniversalTime().AddDays(-3)
$maxCompletedLogBytes = 2MB
$watchdogLogMaxBytes = 1MB

function Trim-FileTail {
  param([string]$Path, [long]$MaxBytes)
  $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
  if (-not $item -or $item.Length -le $MaxBytes) {
    return
  }

  $stream = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
  try {
    $bytesToRead = [int][Math]::Min($MaxBytes, $stream.Length)
    $buffer = New-Object byte[] $bytesToRead
    [void]$stream.Seek(-$bytesToRead, 'End')
    $read = $stream.Read($buffer, 0, $bytesToRead)
  } finally {
    $stream.Dispose()
  }

  [System.IO.File]::WriteAllBytes($Path, $buffer[0..($read - 1)])
}

$completedJobs = @()
$metadataFiles = Get-ChildItem -LiteralPath $runtimeDir -Filter 'background-*.json' -File -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -notlike '*.status.json' }

foreach ($metadataFile in $metadataFiles) {
  try {
    $metadata = Get-Content -LiteralPath $metadataFile.FullName -Raw | ConvertFrom-Json
  } catch {
    continue
  }

  $statusExists = Test-Path -LiteralPath $metadata.statusFile
  $running = $false
  if (-not $statusExists -and $metadata.pid) {
    $running = $null -ne (Get-Process -Id ([int]$metadata.pid) -ErrorAction SilentlyContinue)
  }

  if ($running) {
    continue
  }

  $completedJobs += [pscustomobject]@{
    Id = [string]$metadata.id
    LastWriteTimeUtc = $metadataFile.LastWriteTimeUtc
    OutLog = [string]$metadata.stdoutLog
    ErrLog = [string]$metadata.stderrLog
  }
}

$completedJobs = @($completedJobs | Sort-Object LastWriteTimeUtc -Descending)
for ($index = 0; $index -lt $completedJobs.Count; $index++) {
  $job = $completedJobs[$index]
  $expired = $job.LastWriteTimeUtc -lt $maxAge
  $overLimit = $index -ge $maxCompletedJobs

  if ($expired -or $overLimit) {
    Get-ChildItem -LiteralPath $runtimeDir -Filter "background-$($job.Id).*" -File -ErrorAction SilentlyContinue |
      Remove-Item -Force -ErrorAction SilentlyContinue
    continue
  }

  Trim-FileTail -Path $job.OutLog -MaxBytes $maxCompletedLogBytes
  Trim-FileTail -Path $job.ErrLog -MaxBytes $maxCompletedLogBytes
}

Get-ChildItem -LiteralPath $runtimeDir -Filter 'background-*' -File -ErrorAction SilentlyContinue |
  Where-Object { $_.LastWriteTimeUtc -lt $maxAge -and $_.Extension -ne '.json' } |
  ForEach-Object {
    $metadataCandidate = Join-Path $runtimeDir (($_.BaseName -replace '\.(out|err)$','') + '.json')
    if (-not (Test-Path -LiteralPath $metadataCandidate)) {
      Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
    }
  }

$watchdogLog = Join-Path $runtimeDir 'watchdog.log'
if ((Get-Item -LiteralPath $watchdogLog -ErrorAction SilentlyContinue).Length -gt $watchdogLogMaxBytes) {
  $archive = Join-Path $runtimeDir 'watchdog.previous.log'
  Remove-Item -LiteralPath $archive -Force -ErrorAction SilentlyContinue
  Move-Item -LiteralPath $watchdogLog -Destination $archive -Force
}
