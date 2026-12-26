# Step 4 (DC-01 only): small harmless test events with made-up accounts. Everything it makes is removed at the end.
$ErrorActionPreference = 'Stop'
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -lt 4 -or (Get-ADDomain).DNSRoot -ne 'pandemonium.lab') { Write-Host 'STOP: this only runs on the lab domain pandemonium.lab.' -Fore Red; exit 1 }
$svc='pandemo-svc'; $usr='pandemo-user'; $spn='PandemoTest/dc-01.pandemonium.lab'; $wmi='PandemoTest'; $run='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$rows=@(); $script:t0=$null
# Each test is framed by a comment-only command. It appears in the logs, so alerts can be matched to tests by time.
function Begin($id,$what){ cmd.exe /c "rem PANDEMO-MARK $id start"; Start-Sleep 2; $script:t0=[DateTime]::UtcNow; Write-Host ("{0:HH:mm:ss} UTC  {1}  {2}" -f $script:t0,$id,$what) -Fore Cyan }
function Finish($id){ $e=[DateTime]::UtcNow; Start-Sleep 3; cmd.exe /c "rem PANDEMO-MARK $id end"; $script:rows += [pscustomobject]@{Test=$id; StartUTC=$script:t0.ToString('HH:mm:ss.fff'); EndUTC=$e.ToString('HH:mm:ss.fff')}; Start-Sleep 5 }
function RandomPassword { $b=[byte[]]::new(24); $r=[Security.Cryptography.RandomNumberGenerator]::Create(); $r.GetBytes($b); ConvertTo-SecureString ([Convert]::ToBase64String($b)+'aA1!') -AsPlainText -Force }
function CleanUp {
    $ErrorActionPreference='SilentlyContinue'
    Remove-ItemProperty $run -Name $wmi
    Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | Where-Object { "$($_.Filter)" -match $wmi } | Remove-CimInstance
    Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -Filter "Name='$wmi'" | Remove-CimInstance
    Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -Filter "Name='$wmi'" | Remove-CimInstance
    foreach ($u in $svc,$usr) { if (Get-ADUser -Filter "SamAccountName -eq '$u'") { Remove-ADUser $u -Confirm:$false } }
    Remove-Item "$env:TEMP\pandemo-*.txt" -Force
}
$existing = Get-ADUser -Filter "SamAccountName -eq '$svc' -or SamAccountName -eq '$usr'"
if ($existing -and ($existing | Where-Object Description -ne 'Pandemonium harmless test')) { Write-Host 'STOP: an account with a test name exists and is not from this script.' -Fore Red; exit 1 }
CleanUp
$all0=[DateTime]::UtcNow
try {
    Begin 'process' 'a normal program start with its command line (4688)'
    cmd.exe /c "echo pandemonium harmless test" | Out-Null
    Finish 'process'

    Begin 'encoded' 'PowerShell with an encoded command that only prints a line'
    $enc=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'pandemonium harmless test'"))
    powershell.exe -NoProfile -EncodedCommand $enc | Out-Null
    Finish 'encoded'

    Begin 'certutil' 'certutil decodes a small local text file'
    [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('pandemonium harmless test')) | Set-Content "$env:TEMP\pandemo-in.txt" -Encoding ascii
    certutil.exe -decode "$env:TEMP\pandemo-in.txt" "$env:TEMP\pandemo-out.txt" | Out-Null
    Finish 'certutil'

    New-ADUser $svc -SamAccountName $svc -Description 'Pandemonium harmless test' -AccountPassword (RandomPassword) -Enabled $true -ServicePrincipalNames $spn -OtherAttributes @{'msDS-SupportedEncryptionTypes'=4}
    Start-Sleep 5
    Begin 'kerberos' 'a Kerberos service ticket with RC4 for the made-up service account (4769)'
    klist.exe get $spn 2>&1 | Select-String 'KerbTicket Encryption|Error|failed' | ForEach-Object { "          $("$_".Trim())" }
    Finish 'kerberos'

    New-ADUser $usr -SamAccountName $usr -Description 'Pandemonium harmless test' -AccountPassword (RandomPassword) -Enabled $false
    Begin 'group' 'a disabled made-up user is added to Domain Admins and removed at once (4728, 4729)'
    try { Add-ADGroupMember 'Domain Admins' $usr } finally { Remove-ADGroupMember 'Domain Admins' $usr -Confirm:$false }
    Finish 'group'

    Begin 'runkey-reg' 'a Run key that does nothing, set with reg.exe, removed again (Sysmon 13, 4657)'
    reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' /v $wmi /t REG_SZ /d 'cmd.exe /c rem pandemonium harmless test' /f | Out-Null
    Start-Sleep 2; Remove-ItemProperty $run -Name $wmi
    Finish 'runkey-reg'

    Begin 'runkey-ps' 'the same, set with PowerShell'
    New-ItemProperty $run -Name $wmi -Value 'cmd.exe /c rem pandemonium harmless test' -PropertyType String -Force | Out-Null
    Start-Sleep 2; Remove-ItemProperty $run -Name $wmi
    Finish 'runkey-ps'

    Begin 'wmi' 'a WMI subscription that never fires, removed again (Sysmon 19, 20, 21)'
    $f=New-CimInstance -Namespace root/subscription -ClassName __EventFilter -Property @{Name=$wmi; EventNamespace='root\cimv2'; QueryLanguage='WQL'; Query="SELECT * FROM __InstanceModificationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Year = 1999"}
    $c=New-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -Property @{Name=$wmi; CommandLineTemplate='cmd.exe /c rem pandemonium harmless test'}
    New-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -Property @{Filter=[ref]$f; Consumer=[ref]$c} | Out-Null
    Start-Sleep 4
    Finish 'wmi'

    Begin 'signin' 'five sign-ins with a user name that does not exist (4625)'
    foreach ($i in 1..5) { try { Start-Process cmd.exe '/c rem' -Credential ([pscredential]::new('PANDEMONIUM\pandemo-nobody',(RandomPassword))) -ErrorAction Stop } catch { }; Start-Sleep 2 }
    Finish 'signin'
}
catch { Write-Host "A test failed: $($_.Exception.Message)" -Fore Red; $failed=$true }
finally { CleanUp }
$leftover = @(Get-ADUser -Filter "SamAccountName -like 'pandemo-*'").Count + @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -Filter "Name='$wmi'").Count + @((Get-Item $run).GetValueNames() | Where-Object { $_ -eq $wmi }).Count
$rows | Format-Table -AutoSize
Write-Host ("Start {0:yyyy-MM-dd HH:mm:ss} UTC, end {1:HH:mm:ss} UTC. Test items left behind: {2}" -f $all0,[DateTime]::UtcNow,$leftover) -Fore $(if ($leftover -or $failed) {'Red'} else {'Green'})
Write-Host 'Leave this window open and tell Blue''s lead.'
