# Step 3 (DC-01 only): audit policy, Sysmon, and a check of what the Wazuh agent reads.
$ErrorActionPreference = 'Stop'; $bad = 0
function Say($ok,$t){ if ($ok) { Write-Host "  OK    $t" -Fore Green } else { Write-Host "  FAIL  $t" -Fore Red; $script:bad++ } }
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -lt 4) { Write-Host 'STOP: this is not a domain controller yet. Run 2.cmd first.' -Fore Red; exit 1 }
Write-Host '1. Domain' -Fore Cyan
$n = 0; while ($true) { try { $d = Get-ADDomain; break } catch { if (++$n -gt 30) { throw }; Write-Host '  waiting for Active Directory...'; Start-Sleep 10 } }
Say ($d.DNSRoot -eq 'pandemonium.lab') "domain $($d.DNSRoot)"
Say ([bool](Resolve-DnsName dc-01.pandemonium.lab -Server 127.0.0.1 -ErrorAction SilentlyContinue)) 'DNS answers for dc-01.pandemonium.lab'

Write-Host '2. Audit policy' -Fore Cyan
# Keep these detailed settings when the domain's older audit policy is applied.
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' SCENoApplyLegacyAuditPolicy 1 -Type DWord
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; if (-not (Test-Path $k)) { New-Item $k -Force | Out-Null }
Set-ItemProperty $k ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord
$sub = [ordered]@{ 'Process Creation'='0CCE922B'; 'Kerberos Authentication Service'='0CCE9242'; 'Kerberos Service Ticket Operations'='0CCE9240'; 'Credential Validation'='0CCE923F'
  'Logon'='0CCE9215'; 'Special Logon'='0CCE921B'; 'Directory Service Access'='0CCE923B'; 'Directory Service Changes'='0CCE923C'
  'User Account Management'='0CCE9235'; 'Computer Account Management'='0CCE9236'; 'Security Group Management'='0CCE9237'; 'Registry'='0CCE921E'; 'Audit Policy Change'='0CCE922F' }
foreach ($s in $sub.Keys) {
    $g = "{$($sub[$s])-69AE-11D9-BED3-505054503030}"
    auditpol.exe /set /subcategory:$g /success:enable /failure:enable | Out-Null; $set = $LASTEXITCODE -eq 0
    $v = (auditpol.exe /get /subcategory:$g /r | Where-Object { $_ } | ConvertFrom-Csv).'Inclusion Setting'
    Say ($set -and $v -match 'Success') "$s : $v"
}
# 4657 needs an audit entry on the key itself: record writes to the Run key.
$rk = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; $acl = Get-Acl $rk -Audit
$acl.AddAuditRule([Security.AccessControl.RegistryAuditRule]::new([Security.Principal.SecurityIdentifier]'S-1-1-0','SetValue','ContainerInherit','None','Success')); Set-Acl $rk $acl
Say ((Get-Acl $rk -Audit).Audit.Count -gt 0) 'writes to the Run key are recorded'

Write-Host '3. Sysmon' -Fore Cyan
$dst = 'C:\Pandemonium'; New-Item -ItemType Directory -Force $dst | Out-Null
Copy-Item "$PSScriptRoot\Sysmon64.exe","$PSScriptRoot\sysmonconfig-export.xml" $dst -Force
Get-ChildItem $dst | ForEach-Object { $_.IsReadOnly = $false }
$sig = Get-AuthenticodeSignature "$dst\Sysmon64.exe"
$sigOk = $sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation'
$hashOk = (Get-FileHash "$dst\Sysmon64.exe").Hash -eq 'B77C0B98FC1BADCC362D2A11DF45F55361D54DC1B73B38E77D29A9BF1DEA9B5A' -and (Get-FileHash "$dst\sysmonconfig-export.xml").Hash -eq '055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162'
Say $hashOk 'files are the ones Blue checked (SHA-256)'
Say $sigOk "Microsoft signature: $($sig.Status)"
if (-not $hashOk) { Write-Host 'STOP: Sysmon was not installed.' -Fore Red; exit 1 }
if (-not $sigOk) { if ((Read-Host 'The file is the one checked on the laptop, but this server cannot confirm the signature. Type GO to install') -cne 'GO') { exit 1 } }
$ErrorActionPreference = 'Continue'
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { & "$dst\Sysmon64.exe" -c "$dst\sysmonconfig-export.xml" 2>&1 | Out-Null }
else { & "$dst\Sysmon64.exe" -accepteula -i "$dst\sysmonconfig-export.xml" 2>&1 | Out-Null }
Start-Sleep 5
Say ((Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status -eq 'Running') ("Sysmon {0} running" -f (Get-Item "$dst\Sysmon64.exe").VersionInfo.FileVersion)

Write-Host '4. Wazuh agent' -Fore Cyan
$w = 'C:\Program Files (x86)\ossec-agent'
Restart-Service WazuhSvc -ErrorAction SilentlyContinue; Start-Sleep 25
Say ((Get-Service WazuhSvc -ErrorAction SilentlyContinue).Status -eq 'Running') 'agent running'
$log = Get-Content "$w\ossec.log" -Tail 200 -ErrorAction SilentlyContinue
foreach ($c in 'Security','System','Microsoft-Windows-Sysmon/Operational','Directory Service') {
    $line = $log | Where-Object { $_ -match 'Analyzing event log' -and $_ -match [regex]::Escape("'$c'") } | Select-Object -Last 1
    Say ([bool]$line) "agent reads: $c"
}
Say ([bool]($log | Where-Object { $_ -match 'Connected to the server' })) 'agent is connected to Wazuh'
if ($bad) { Write-Host "$bad check(s) failed. Send Blue's lead a photo of this screen before step 4." -Fore Red } else { Write-Host 'All good. Tell Blue''s lead, then run 4.cmd when asked.' -Fore Green }
