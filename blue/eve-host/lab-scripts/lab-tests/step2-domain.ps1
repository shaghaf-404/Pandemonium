# Step 2 (DC-01 only): Active Directory and DNS, new isolated test forest pandemonium.lab. Ends with a restart.
$ErrorActionPreference = 'Stop'
if (-not (Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -eq '10.10.30.10')) { Write-Host 'STOP: not DC-01. Nothing was changed.' -Fore Red; exit 1 }
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) { Write-Host 'This is already a domain controller. Go on with step 3.' -Fore Yellow; exit 0 }
if ($env:COMPUTERNAME -ne 'DC-01') { Write-Host 'STOP: the name is not DC-01 yet. Run 1.cmd first and let it restart.' -Fore Red; exit 1 }
$left = (Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" | Select-Object -First 1)
Write-Host ("License status {0} (1 or 2 = fine), {1:N1} days left" -f $left.LicenseStatus, ($left.GracePeriodRemaining/1440))
if ($left.LicenseStatus -notin 1,2 -or $left.GracePeriodRemaining -lt 1440) { if ((Read-Host 'The evaluation period was not extended, so Windows may shut down during the install. Type GO to continue anyway') -cne 'GO') { exit 1 } }

Write-Host 'Choose a recovery password (DSRM) for this lab domain. Type it twice. It is not shown or saved.' -Fore Cyan
Write-Host 'At least 8 characters, with capital letters, small letters and numbers. Do not reuse a real password.'
while ($true) {
    $a = Read-Host 'Recovery password' -AsSecureString; $b = Read-Host 'Again' -AsSecureString
    $same = [Net.NetworkCredential]::new('',$a).Password -ceq [Net.NetworkCredential]::new('',$b).Password
    if ($same -and $a.Length -ge 8) { break }
    Write-Host 'The two do not match, or it is too short. Try again.' -Fore Yellow
}
Write-Host ("{0:HH:mm:ss} UTC  installing Active Directory and DNS (several minutes)" -f [DateTime]::UtcNow) -Fore Cyan
$f = Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools
if (-not $f.Success) { Write-Host 'STOP: the Windows features did not install.' -Fore Red; $f; exit 1 }
$o = @{ DomainName='pandemonium.lab'; DomainNetbiosName='PANDEMONIUM'; InstallDns=$true; CreateDnsDelegation=$false; SafeModeAdministratorPassword=$a; NoRebootOnCompletion=$true; Force=$true }
Write-Host ("{0:HH:mm:ss} UTC  checking the requirements" -f [DateTime]::UtcNow) -Fore Cyan
$t = Test-ADDSForestInstallation @o -WarningAction SilentlyContinue
if ($t.Status -contains 'Error') { $t | Format-List Status, Message; Write-Host 'STOP: a requirement failed. The domain was not created.' -Fore Red; exit 1 }
Write-Host ("{0:HH:mm:ss} UTC  creating the domain pandemonium.lab" -f [DateTime]::UtcNow) -Fore Cyan
$r = Install-ADDSForest @o -WarningAction SilentlyContinue
if ($r.Status -contains 'Error') { $r | Format-List Status, Message; Write-Host 'STOP: creating the domain failed.' -Fore Red; exit 1 }
Write-Host ("{0:HH:mm:ss} UTC  done" -f [DateTime]::UtcNow) -Fore Green
Read-Host 'Press Enter to restart. The first start is slow. Then sign in as PANDEMONIUM\Administrator (same password as before) and run 3.cmd'
Restart-Computer -Force
