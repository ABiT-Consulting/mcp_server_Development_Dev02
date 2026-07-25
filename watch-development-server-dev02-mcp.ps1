$ErrorActionPreference = 'SilentlyContinue'

$serverService = 'ABITMCPDev02'
$tunnelService = 'ABITMCPDev02Tunnel'
$serverScript = 'C:\Code\mcp-dev02-server\scheduled-public-server.mjs'
$tunnelConfig = 'C:\Code\mcp-dev02-server\.runtime\development-server-dev-02-tunnel.yml'
$runtimeDir = 'C:\Code\mcp-dev02-server\.runtime'
$logPath = Join-Path $runtimeDir 'watchdog.log'
$lockPath = Join-Path $runtimeDir 'watchdog.lock'
$cleanupScript = 'C:\Code\mcp-dev02-server\cleanup-mcp-runtime.ps1'
$localHealth = 'http://127.0.0.1:3882/healthz'
$publicHealth = 'https://development-server-dev-02.abit.ai/healthz'

try {
  $watchdogLock = [System.IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
} catch {
  exit 0
}

function Write-WatchdogLog {
  param([string]$Message)
  $timestamp = (Get-Date).ToUniversalTime().ToString('o')
  Add-Content -LiteralPath $logPath -Value "$timestamp $Message"
}

function Test-Health {
  param([string]$Uri, [int]$Attempts = 2)
  for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
    try {
      $response = Invoke-WebRequest -UseBasicParsing -Uri $Uri -TimeoutSec 6
      if ($response.StatusCode -eq 200) {
        return $true
      }
    } catch {}
    if ($attempt -lt $Attempts) {
      Start-Sleep -Seconds 2
    }
  }
  return $false
}

function Get-McpNodeProcesses {
  Get-CimInstance Win32_Process | Where-Object {
    $_.Name -eq 'node.exe' -and $_.CommandLine -like "*$serverScript*"
  }
}

function Get-McpTunnelProcesses {
  Get-CimInstance Win32_Process | Where-Object {
    $_.Name -eq 'cloudflared.exe' -and $_.CommandLine -like "*$tunnelConfig*"
  }
}

foreach ($serviceName in @($serverService, $tunnelService)) {
  try { Set-Service -Name $serviceName -StartupType Automatic } catch {}
  $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
  if ($service -and $service.Status -ne 'Running') {
    Start-Service -Name $serviceName
  }
}

$localOk = Test-Health -Uri $localHealth
$nodeProcesses = @(Get-McpNodeProcesses)
if (-not $localOk -or $nodeProcesses.Count -ne 1) {
  Write-WatchdogLog "server service recovery localOk=$localOk processCount=$($nodeProcesses.Count)"
  Restart-Service -Name $serverService -Force
  for ($i = 0; $i -lt 15; $i++) {
    Start-Sleep -Seconds 1
    if (Test-Health -Uri $localHealth -Attempts 1) {
      $localOk = $true
      break
    }
  }
}

$tunnelProcesses = @(Get-McpTunnelProcesses)
$publicOk = if ($localOk) { Test-Health -Uri $publicHealth } else { $false }
if ($tunnelProcesses.Count -ne 1 -or -not $publicOk) {
  Write-WatchdogLog "tunnel service recovery publicOk=$publicOk processCount=$($tunnelProcesses.Count)"
  Restart-Service -Name $tunnelService -Force
  for ($i = 0; $i -lt 15; $i++) {
    Start-Sleep -Seconds 1
    if (Test-Health -Uri $publicHealth -Attempts 1) {
      $publicOk = $true
      break
    }
  }
}

if (Test-Path -LiteralPath $cleanupScript) {
  & $cleanupScript
}

$watchdogLock.Dispose()
if (-not $localOk -or -not $publicOk) {
  Write-WatchdogLog "unhealthy after service recovery localOk=$localOk publicOk=$publicOk"
  exit 1
}

exit 0

