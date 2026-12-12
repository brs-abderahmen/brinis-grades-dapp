# Puts the 5 running nodes online: one Cloudflare quick tunnel (public https URL) per node.
# The nodes keep running on the ports of this machine; the tunnel forwards public traffic to them.
# Usage:  .\start_network.ps1   then   .\deploy_online.ps1 [-Cloudflared path\to\cloudflared.exe]
param([string]$Cloudflared = "")
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Cloudflared) {
    $local = Join-Path $here "..\..\_tools\cloudflared\cloudflared.exe"
    $Cloudflared = if (Test-Path $local) { (Resolve-Path $local).Path } else { "cloudflared" }
}
$logs = Join-Path $here "tunnels"
New-Item -ItemType Directory -Force $logs | Out-Null
$nodes = [ordered]@{ teacher = 5001; sami = 5002; abderahmen = 5003; registrar = 5004; dean = 5005 }

foreach ($a in $nodes.Keys) {
    $log = Join-Path $logs "$a.log"
    Remove-Item $log -ErrorAction SilentlyContinue
    Start-Process $Cloudflared -WindowStyle Minimized -ArgumentList "tunnel", "--no-autoupdate", "--url", "http://localhost:$($nodes[$a])", "--logfile", "`"$log`""
}

$urls = [ordered]@{}
$deadline = (Get-Date).AddSeconds(60)
while ($urls.Count -lt $nodes.Count -and (Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 2
    foreach ($a in $nodes.Keys) {
        if ($urls.Contains($a)) { continue }
        $log = Join-Path $logs "$a.log"
        if (Test-Path $log) {
            $m = Select-String -Path $log -Pattern "https://[a-z0-9-]+\.trycloudflare\.com" | Select-Object -First 1
            if ($m) { $urls[$a] = $m.Matches[0].Value }
        }
    }
}

$lines = foreach ($a in $nodes.Keys) { "{0,-11} localhost:{1}  ->  {2}" -f $a, $nodes[$a], $urls[$a] }
$lines | Set-Content -Encoding utf8 (Join-Path $here "public_urls.txt")
$lines
