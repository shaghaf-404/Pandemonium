<#
.SYNOPSIS
    Start the whole Blue system in order, check each part, and open the Blue console.

.DESCRIPTION
    Order: Python package -> Docker Desktop -> telemetry stack (Wazuh, Suricata, Zeek)
    -> local LLM (Ollama, qwen2.5:3b) -> containment lab -> first accounts -> console.
    Each step waits for its health check before the next one starts. Everything
    the script prints is also kept in var\launcher\run-<time>.log.

    Profiles (Docker Desktop has about 8 GB on a 16 GB PC):
      full     telemetry + LLM + containment lab + console   (default)
      demo     LLM + containment lab + console               (no Wazuh; lightest live demo)
      soc      telemetry + LLM + console                     (monitoring, no lab)
      local    LLM + console                                 (no Docker; for the test shop: localsite demo)
      console  console only                                  (results pages read files; no Docker)

    Docker Desktop and EVE-NG (VMware) cannot run at the same time on this PC.
    Stop with stop-blue.ps1 (or stop-blue.bat).

.EXAMPLE
    .\run-blue.ps1
    .\run-blue.ps1 -Profile demo
    .\run-blue.ps1 -Profile console -NoBrowser
#>
[CmdletBinding()]
param(
    [ValidateSet("full", "demo", "soc", "local", "console")]
    [string]$Profile = "full",
    [int]$Port = 8765,
    [switch]$NoBrowser,
    [switch]$Install,
    [string]$WatchEnv = "lab",
    [switch]$NoWatch
)

$ErrorActionPreference = "Stop"
$BlueDir = $PSScriptRoot
$LogDir = Join-Path $BlueDir "var\launcher"
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
Start-Transcript -Path (Join-Path $LogDir "run-$Stamp.log") | Out-Null
Set-Location $BlueDir

$want = @{
    telemetry = $Profile -in @("full", "soc")
    llm       = $Profile -in @("full", "demo", "soc", "local")
    lab       = $Profile -in @("full", "demo")
}
$needDocker = $want.telemetry -or $want.lab
$script:steps = New-Object System.Collections.ArrayList

function Write-Step([string]$text) { Write-Host ""; Write-Host "== $text" -ForegroundColor Cyan }
function Write-Ok([string]$text) { Write-Host "   ok    $text" -ForegroundColor Green }
function Write-Warn2([string]$text) { Write-Host "   warn  $text" -ForegroundColor Yellow }
function Add-Result([string]$name, [string]$state, [string]$detail) {
    [void]$script:steps.Add([pscustomobject]@{ Step = $name; State = $state; Detail = $detail })
}
function Stop-Launcher([string]$why) {
    Write-Host ""
    Write-Host "   FAILED  $why" -ForegroundColor Red
    Write-Host "   Log: $LogDir\run-$Stamp.log"
    Stop-Transcript | Out-Null
    exit 1
}
function Wait-Until([scriptblock]$test, [int]$seconds, [string]$what) {
    $deadline = (Get-Date).AddSeconds($seconds)
    $n = 0
    while ((Get-Date) -lt $deadline) {
        if (& $test) { return $true }
        $n++
        if ($n % 6 -eq 0) { Write-Host "   ...   still waiting for $what" }
        Start-Sleep -Seconds 5
    }
    return $false
}
function Invoke-Blue([string[]]$argv) {
    # stdout is shown and logged; the exit code decides
    & $script:Py -u -m pandemonium_blue @argv | Out-Host
    return $LASTEXITCODE
}
function Test-Console {
    try {
        $r = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$Port/healthz" -TimeoutSec 3
        return $r.StatusCode -eq 200 -and $r.Content -match "blue-console"
    } catch { return $false }
}

Write-Host "Pandemonium Blue launcher  (profile: $Profile)" -ForegroundColor White
Write-Host "Folder: $BlueDir"

# ------------------------------------------------------------------ 1. Python and the package
Write-Step "1/7  Python and the pandemonium-blue package"
$script:Py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $script:Py) { Stop-Launcher "Python 3.10+ is not on PATH. Install it from python.org and tick 'Add to PATH'." }
$ver = & $script:Py -c "import sys; print('%d.%d' % sys.version_info[:2]); sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if ($LASTEXITCODE -ne 0) { Stop-Launcher "Python $ver is too old; Blue needs 3.10 or newer." }
& $script:Py -c "import pandemonium_blue, fastapi, uvicorn, yaml" 2>$null
if ($Install -or $LASTEXITCODE -ne 0) {
    Write-Host "   installing the package with the console extras (one time)"
    & $script:Py -m pip install --disable-pip-version-check -q -e ".[soar]" | Out-Host
    if ($LASTEXITCODE -ne 0) { Stop-Launcher "pip install -e .[soar] failed (see above)." }
}
Write-Ok "Python $ver, package importable"
Add-Result "Python package" "up" "Python $ver"

# ------------------------------------------------------------------ 2. Docker Desktop
Write-Step "2/7  Docker Desktop"
if ($needDocker) {
    if (Get-Process -Name "vmware-vmx" -ErrorAction SilentlyContinue) {
        Write-Warn2 "a VMware VM is running (EVE-NG?). Docker Desktop and EVE-NG cannot run together on this PC."
    }
    $dockerUp = { & docker info --format "{{.ServerVersion}}" 2>$null | Out-Null; $LASTEXITCODE -eq 0 }
    if (-not (& $dockerUp)) {
        $exe = Join-Path $env:ProgramFiles "Docker\Docker\Docker Desktop.exe"
        if (-not (Test-Path $exe)) { Stop-Launcher "Docker Desktop is not installed ($exe)." }
        Write-Host "   starting Docker Desktop"
        Start-Process -FilePath $exe | Out-Null
        if (-not (Wait-Until $dockerUp 240 "the Docker engine")) { Stop-Launcher "Docker Desktop did not start within 4 minutes." }
    }
    $mem = [int64](& docker info --format "{{.MemTotal}}")
    $gb = [math]::Round($mem / 1GB, 1)
    Write-Ok "Docker engine up ($gb GB for containers)"
    if ($Profile -eq "full" -and $gb -lt 6) { Write-Warn2 "under 6 GB for Docker: Wazuh plus the lab may be slow; try -Profile demo or soc" }
    Add-Result "Docker Desktop" "up" "$gb GB"
} else {
    Write-Host "   not needed for profile '$Profile'"
    Add-Result "Docker Desktop" "skipped" "profile $Profile"
}

# ------------------------------------------------------------------ 3. Telemetry stack
Write-Step "3/7  Telemetry: Wazuh, Suricata, Zeek"
if ($want.telemetry) {
    if ((Invoke-Blue @("stack", "up")) -ne 0) { Stop-Launcher "pandemonium-blue stack up failed." }
    Write-Host "   waiting for the Wazuh indexer and dashboard (1 to 3 minutes on first start)"
    $ok = Wait-Until { & $script:Py -m pandemonium_blue console health --require telemetry *> $null; $LASTEXITCODE -eq 0 } 360 "Wazuh"
    if (-not $ok) {
        & $script:Py -m pandemonium_blue console health | Out-Host
        Stop-Launcher "the telemetry stack did not become healthy in 6 minutes (docker compose logs wazuh.indexer)."
    }
    Write-Ok "Wazuh manager, indexer, dashboard, tap, Suricata and Zeek running"
    Add-Result "Telemetry stack" "up" "Wazuh dashboard https://127.0.0.1:8443"
} else {
    Add-Result "Telemetry stack" "skipped" "profile $Profile"
    Write-Host "   skipped for profile '$Profile'"
}

# ------------------------------------------------------------------ 4. Local LLM
Write-Step "4/7  Local LLM for triage (Ollama, qwen2.5:3b)"
if ($want.llm) {
    if ((Invoke-Blue @("console", "llm")) -ne 0) {
        Write-Warn2 "the LLM did not start; triage pages still show the measured results. Retry: pandemonium-blue console llm"
        Add-Result "Local LLM" "down" "see var\ollama\serve.log"
    } else {
        Write-Ok "Ollama answering, model present"
        Add-Result "Local LLM" "up" "http://127.0.0.1:11434"
    }
} else {
    Add-Result "Local LLM" "skipped" "profile $Profile"
    Write-Host "   skipped for profile '$Profile'"
}

# ------------------------------------------------------------------ 5. Containment lab
Write-Step "5/7  Containment lab (8 containers, no internet)"
if ($want.lab) {
    $labOk = { & $script:Py -m pandemonium_blue soar lab status *> $null; $LASTEXITCODE -eq 0 }
    if (& $labOk) {
        Write-Host "   already running"
    } else {
        Invoke-Blue @("soar", "lab", "up") | Out-Null   # services inside need a few seconds after the containers start
        if (-not (Wait-Until $labOk 90 "the lab services")) {
            Invoke-Blue @("soar", "lab", "status") | Out-Null
            Stop-Launcher "the containment lab did not pass its checks (pandemonium-blue soar lab status)."
        }
    }
    Write-Ok "lab paths checked, no route out"
    Add-Result "Containment lab" "up" "pandemonium-blue soar drill runs the playbooks"
} else {
    Add-Result "Containment lab" "skipped" "profile $Profile"
    Write-Host "   skipped for profile '$Profile'"
}

# ------------------------------------------------------------------ 6. Accounts
Write-Step "6/7  Console accounts and ML lab flows"
if ((Invoke-Blue @("console", "bootstrap")) -ne 0) { Stop-Launcher "could not create the first accounts." }
Add-Result "Accounts" "up" "passwords: var\soar\analysts-initial.txt"
if ((Invoke-Blue @("console", "samples", "--if-missing")) -eq 0) { Add-Result "ML lab flows" "up" "var\console\ml-samples.npz" } else { Add-Result "ML lab flows" "skipped" "needs the trained models and the ml extras" }

# ------------------------------------------------------------------ 7. Console
Write-Step "7/7  Blue console on http://127.0.0.1:$Port"
if (Test-Console) {
    Write-Ok "already running"
} else {
    $busy = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    if ($busy) {
        # An older Blue approval UI (before the console) answers /login but not /healthz: replace it.
        $old = $false
        try { $old = (Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$Port/login" -TimeoutSec 3).Content -match "Blue (SOAR|console)" } catch { }
        if (-not $old) { Stop-Launcher "port $Port is used by another program (PID $($busy[0].OwningProcess)); use -Port." }
        Write-Host "   replacing an older Blue UI on port $Port (PID $($busy[0].OwningProcess))"
        try { Stop-Process -Id $busy[0].OwningProcess -Force -Confirm:$false -ErrorAction Stop }
        catch { Stop-Launcher "could not stop it (it runs as administrator?). Press Ctrl+C in its window, then run this again." }
        Start-Sleep -Seconds 2
    }
    $out = Join-Path $LogDir "console.log"
    $err = Join-Path $LogDir "console.err.log"
    $proc = Start-Process -FilePath $script:Py -ArgumentList @("-u", "-m", "pandemonium_blue", "console", "serve", "--port", "$Port") `
        -WorkingDirectory $BlueDir -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
    Set-Content -Path (Join-Path $LogDir "console.pid") -Value $proc.Id -Encoding ascii
    if (-not (Wait-Until { Test-Console } 60 "the console")) {
        Get-Content $err -Tail 20 -ErrorAction SilentlyContinue | Out-Host
        Stop-Launcher "the console did not answer on port $Port (log: $err)."
    }
    Write-Ok "console answering (PID $($proc.Id))"
}
Add-Result "Blue console" "up" "http://127.0.0.1:$Port"

# ------------------------------------------------------------------ case watcher
if ($want.telemetry -and -not $NoWatch) {
    $wpid = Join-Path $LogDir "watch.pid"
    $running = $false
    if (Test-Path $wpid) {
        $old = Get-CimInstance Win32_Process -Filter "ProcessId=$([int](Get-Content $wpid -Raw).Trim())" -ErrorAction SilentlyContinue
        $running = $old -and $old.CommandLine -match "pandemonium_blue" -and $old.CommandLine -match "watch"
    }
    if (-not $running) {
        $wproc = Start-Process -FilePath $script:Py -ArgumentList @("-u", "-m", "pandemonium_blue", "soar", "watch", "--env", $WatchEnv) `
            -WorkingDirectory $BlueDir -WindowStyle Hidden -RedirectStandardOutput (Join-Path $LogDir "watch.log") `
            -RedirectStandardError (Join-Path $LogDir "watch.err.log") -PassThru
        Set-Content -Path $wpid -Value $wproc.Id -Encoding ascii
    }
    Add-Result "Case watcher" "up" "new Wazuh alerts open cases ($WatchEnv); log var\launcher\watch.log"
} else {
    Add-Result "Case watcher" "skipped" $(if ($NoWatch) { "-NoWatch" } else { "needs the telemetry stack" })
}

# ------------------------------------------------------------------ summary
Write-Host ""
Write-Host "== Health" -ForegroundColor Cyan
& $script:Py -m pandemonium_blue console health | Out-Host
Write-Host ""
$script:steps | Format-Table -AutoSize | Out-Host
Write-Host "Blue console:  http://127.0.0.1:$Port" -ForegroundColor Green
Write-Host "Sign in with an account from var\soar\analysts-initial.txt (admin manages accounts in Admin > Accounts)."
Write-Host "Stop everything:  .\stop-blue.ps1"
Stop-Transcript | Out-Null
if (-not $NoBrowser) { Start-Process "http://127.0.0.1:$Port/" }
exit 0
