# Step 1 (DC-01 only): clock, evaluation period, computer name. Ends with a restart.
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')) { Write-Host 'Open this as Administrator.' -Fore Red; exit 1 }
$ip = Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -eq '10.10.30.10'
if (-not $ip) { Write-Host 'STOP: this PC is not 10.10.30.10, so it is not DC-01. Nothing was changed.' -Fore Red; exit 1 }
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) { Write-Host 'This is already a domain controller. Go on with step 3.' -Fore Yellow; exit 0 }

Write-Host '1. Clock' -Fore Cyan
# The virtual machine's hardware clock runs on UTC. With Windows on UTC too, the time stays right after a restart.
Set-TimeZone -Id 'UTC'
Write-Host ("   DC-01 thinks it is now {0:yyyy-MM-dd HH:mm} in Cairo." -f [DateTime]::UtcNow.AddHours(2))
$t = Read-Host '   Correct? Press Enter. If not, type the Cairo date and time from your phone, like 2026-12-25 21:40'
if ($t) {
    $c = [DateTime]::ParseExact($t.Trim(), 'yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    Set-Date $c.AddHours(-2) | Out-Null
    Write-Host ("   Clock set: {0:yyyy-MM-dd HH:mm} UTC" -f [DateTime]::UtcNow)
}

Write-Host '2. Evaluation period' -Fore Cyan
$p = Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" | Select-Object -First 1
$left = (Get-CimInstance SoftwareLicensingService).RemainingWindowsReArmCount
Write-Host ("   {0}" -f $p.Description)
Write-Host ("   License status {0} (1 or 2 = fine), {1:N1} days left, {2} extension(s) left" -f $p.LicenseStatus, ($p.GracePeriodRemaining/1440), $left)
if ($p.LicenseStatus -in 1,2 -and $p.GracePeriodRemaining -gt 4320) { Write-Host '   More than 3 days left, so no extension is used.' }
elseif ($left -gt 0) {
    $o = cscript.exe //nologo "$env:windir\System32\slmgr.vbs" /rearm; $o | ForEach-Object { "   $_" }
    if ($LASTEXITCODE -ne 0) { Write-Host 'STOP: Windows refused the extension. Send Blue''s lead a photo of this screen.' -Fore Red; exit 1 }
} else {
    Write-Host 'STOP: no extension is left. Windows would keep shutting itself down about every hour.' -Fore Red
    Write-Host 'Do not go on with step 2. Tell Blue''s lead.' -Fore Red; exit 1
}

Write-Host '3. Computer name' -Fore Cyan
if ($env:COMPUTERNAME -ne 'DC-01') { Rename-Computer -NewName 'DC-01' -Force -WarningAction SilentlyContinue; Write-Host '   Renamed to DC-01, active after the restart.' } else { Write-Host '   Already DC-01.' }
$free = [math]::Round((Get-PSDrive C).Free/1GB,1); Write-Host "   Free space on C: $free GB"
Read-Host 'Press Enter to restart now. After the restart, sign in and run 2.cmd'
Restart-Computer -Force
