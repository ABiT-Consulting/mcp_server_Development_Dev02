$ErrorActionPreference = 'Stop'
$cloudflared = 'C:\Code\Imran\cli\cloudflared.exe'
if (-not (Test-Path -LiteralPath $cloudflared)) { $cloudflared = 'C:\Program Files\cloudflared\cloudflared.exe' }
if (-not (Test-Path -LiteralPath $cloudflared)) { $cloudflared = (Get-Command cloudflared -ErrorAction Stop).Source }
$config = 'C:\Code\mcp-dev02-server\.runtime\development-server-dev-02-tunnel.yml'
$log = 'C:\Code\mcp-dev02-server\.runtime\development-server-dev-02-tunnel.log'
& $cloudflared tunnel --config $config --logfile $log --loglevel info run
