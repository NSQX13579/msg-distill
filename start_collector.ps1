$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$envFile = Join-Path $PSScriptRoot ".env"
$fwUrl = ""
$fwPort = ""
$localPort = ""
$sshHost = ""

if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile -Encoding UTF8) {
        if ($line -match '^\s*WX_FW_URL\s*=\s*(.+)$') {
            $fwUrl = $Matches[1].Trim().Trim('"').Trim("'")
        }
        elseif ($line -match '^\s*WX_FW_PORT\s*=\s*(.+)$') {
            $fwPort = $Matches[1].Trim().Trim('"').Trim("'")
        }
        elseif ($line -match '^\s*WX_SSH_LOCAL_PORT\s*=\s*(.+)$') {
            $localPort = $Matches[1].Trim().Trim('"').Trim("'")
        }
        elseif ($line -match '^\s*WX_SSH_HOST\s*=\s*(.+)$') {
            $sshHost = $Matches[1].Trim().Trim('"').Trim("'")
        }
    }
}

$needTunnel = (-not $fwUrl) -or ($fwUrl -match '^https?://(127\.0\.0\.1|localhost)(:(\d+))?/?$')
if ($needTunnel) {
    if (-not $localPort -and $fwUrl -match ':(\d+)/?$') {
        $localPort = $Matches[1]
    }
    if (-not $fwPort) { $fwPort = $localPort }
    if (-not $localPort) { $localPort = $fwPort }
    if (-not ($sshHost -and $fwPort -and $localPort)) {
        throw "请在 .env 中填写 WX_SSH_HOST、WX_FW_PORT（以及可选 WX_SSH_LOCAL_PORT）"
    }
}

$sshConfig = Join-Path $env:USERPROFILE ".ssh\config"
$pyExe = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$collectorPy = Join-Path $PSScriptRoot "collector.py"
$sshProc = $null

function Ensure-Tunnel {
    if (-not $needTunnel) { return }
    if ($null -eq $script:sshProc -or $script:sshProc.HasExited) {
        Write-Host "[wx_fw] Starting encrypted SSH tunnel to $sshHost (127.0.0.1:$localPort -> 127.0.0.1:$fwPort)..."
        $script:sshProc = Start-Process -FilePath "ssh" -ArgumentList @(
            "-F", $sshConfig,
            "-o", "BatchMode=yes",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3",
            "-N", "-L", "${localPort}:127.0.0.1:${fwPort}",
            $sshHost
        ) -PassThru -WindowStyle Hidden
        Start-Sleep -Seconds 3
    }
}

try {
    Ensure-Tunnel
    Write-Host "[wx_fw] Initial sync (waiting for WeChat backfill stability)..."
    try {
        & $pyExe $collectorPy --since-hours 24
    } catch {
        Write-Host "[wx_fw] Initial sync error: $_"
    }

    Write-Host "[wx_fw] Entering 60s incremental polling loop..."
    while ($true) {
        Start-Sleep -Seconds 60
        try {
            Ensure-Tunnel
            & $pyExe $collectorPy --no-wait --since-hours 24
        } catch {
            Write-Host "[wx_fw] Sync loop error: $_"
        }
    }
}
finally {
    if ($sshProc -and -not $sshProc.HasExited) {
        Stop-Process -Id $sshProc.Id -Force -ErrorAction SilentlyContinue
        Write-Host "[wx_fw] SSH tunnel stopped."
    }
}
