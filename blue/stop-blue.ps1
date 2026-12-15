<#
.SYNOPSIS
    Stop what run-blue.ps1 started: the console, the case watcher, the local LLM, the containment lab and the telemetry stack.

.DESCRIPTION
    Containers are stopped and removed, but their volumes (Wazuh data, indexer
    data, ET Open rules) are kept, so the next start is quick. Only processes
    that belong to this folder are stopped: the console started by run-blue.ps1
    and the Ollama binary under var\ollama.

.EXAMPLE
    .\stop-blue.ps1
    .\stop-blue.ps1 -KeepDocker        # stop the console and the LLM, leave the containers running
#>
[CmdletBinding()]
param(
    [int]$Port = 8765,
    [switch]$KeepDocker
)

$ErrorActionPreference = "Continue"
$BlueDir = $PSScriptRoot
$LogDir = Join-Path $BlueDir "var\launcher"
Set-Location $BlueDir
$Py = (Get-Command python -ErrorAction SilentlyContinue).Source

function Write-Step([string]$text) { Write-Host ""; Write-Host "== $text" -ForegroundColor Cyan }
function Get-Cmdline([int]$id) {
    (Get-CimInstance Win32_Process -Filter "ProcessId=$id" -ErrorAction SilentlyContinue).CommandLine
}

Write-Step "Blue console"
$ids = @()
$pidFile = Join-Path $LogDir "console.pid"
if (Test-Path $pidFile) { $ids += [int](Get-Content $pidFile -Raw).Trim() }
$ids += @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $_.OwningProcess })
$stopped = $false
foreach ($id in ($ids | Select-Object -Unique)) {
    $cmd = Get-Cmdline $id
    if ($cmd -and $cmd -match "pandemonium_blue" -and $cmd -match "serve") {
        Stop-Process -Id $id -Force -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "   stopped PID $id"
        $stopped = $true
    }
}
Remove-Item $pidFile -ErrorAction SilentlyContinue
if (-not $stopped) { Write-Host "   not running" }

Write-Step "Case watcher"
$wpid = Join-Path $LogDir "watch.pid"
$wstopped = $false
$wids = @()
if (Test-Path $wpid) { $wids += [int](Get-Content $wpid -Raw).Trim() }
$wids += @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match "pandemonium_blue" -and $_.CommandLine -match "soar.+watch" } | ForEach-Object { $_.ProcessId })
foreach ($id in ($wids | Select-Object -Unique)) {
    $cmd = Get-Cmdline $id
    if ($cmd -and $cmd -match "pandemonium_blue" -and $cmd -match "watch") {
        Stop-Process -Id $id -Force -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "   stopped PID $id"
        $wstopped = $true
    }
}
Remove-Item $wpid -ErrorAction SilentlyContinue
if (-not $wstopped) { Write-Host "   not running" }

Write-Step "Local LLM (Ollama from var\ollama)"
$ollamaDir = Join-Path $BlueDir "var\ollama"
$procs = Get-CimInstance Win32_Process -Filter "Name='ollama.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($ollamaDir, [StringComparison]::OrdinalIgnoreCase) }
if ($procs) {
    foreach ($p in $procs) { Stop-Process -Id $p.ProcessId -Force -Confirm:$false -ErrorAction SilentlyContinue }
    Write-Host "   stopped $(@($procs).Count) process(es)"
} else {
    Write-Host "   not running (an Ollama installed elsewhere is left alone)"
}

if ($KeepDocker) {
    Write-Host ""
    Write-Host "Containers left running (-KeepDocker)."
    exit 0
}

$dockerUp = $false
& docker info --format "{{.ServerVersion}}" 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { $dockerUp = $true }

Write-Step "Containment lab"
if ($dockerUp -and $Py) { & $Py -m pandemonium_blue soar lab down | Out-Host } else { Write-Host "   Docker is not running" }

Write-Step "Telemetry stack"
if ($dockerUp -and $Py) { & $Py -m pandemonium_blue stack down | Out-Host } else { Write-Host "   Docker is not running" }

Write-Host ""
Write-Host "Blue stopped. Volumes are kept; Docker Desktop itself is left running (quit it from the tray before starting EVE-NG)."
exit 0
