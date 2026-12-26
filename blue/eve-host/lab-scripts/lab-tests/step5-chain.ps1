# Step 5 (DC-01 only): ONE harmless chain in the order of a real attack, with made-up accounts. Everything it makes is removed at the end.
# No credential dumping, no lsass, no DCSync. Every command it plants only prints a line or does nothing.
$ErrorActionPreference = 'Stop'
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -lt 4 -or (Get-ADDomain).DNSRoot -ne 'pandemonium.lab') { Write-Host 'STOP: this only runs on the lab domain pandemonium.lab.' -Fore Red; exit 1 }
$svc='pandemo-svc'; $usr='pandemo-user'; $spn='PandemoTest/dc-01.pandemonium.lab'; $name='PandemoTest'; $run='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$rows=@(); $failed=$false
function Step($id,$what,[scriptblock]$do){ $t=[DateTime]::UtcNow; Write-Host ("{0:HH:mm:ss} UTC  {1}  {2}" -f $t,$id,$what) -Fore Cyan; & $do; $script:rows += [pscustomobject]@{Step=$id; StartUTC=$t.ToString('HH:mm:ss.fff'); EndUTC=[DateTime]::UtcNow.ToString('HH:mm:ss.fff')}; Start-Sleep 6 }
function RandomPassword { $b=[byte[]]::new(24); $r=[Security.Cryptography.RandomNumberGenerator]::Create(); $r.GetBytes($b); ConvertTo-SecureString ([Convert]::ToBase64String($b)+'aA1!') -AsPlainText -Force }
function CleanUp {
    $ErrorActionPreference='SilentlyContinue'
    Remove-ItemProperty $run -Name $name
    Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | Where-Object { "$($_.Filter)" -match $name } | Remove-CimInstance
    Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -Filter "Name='$name'" | Remove-CimInstance
    Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -Filter "Name='$name'" | Remove-CimInstance
    foreach ($u in $svc,$usr) { if (Get-ADUser -Filter "SamAccountName -eq '$u'") { Remove-ADUser $u -Confirm:$false } }
}
$existing = Get-ADUser -Filter "SamAccountName -eq '$svc' -or SamAccountName -eq '$usr'" -Properties Description
if ($existing -and ($existing | Where-Object Description -ne 'Pandemonium harmless test')) { Write-Host 'STOP: an account with a test name exists and is not from this script.' -Fore Red; exit 1 }
CleanUp
$all0=[DateTime]::UtcNow
try {
    $pw = RandomPassword
    New-ADUser $usr -SamAccountName $usr -Description 'Pandemonium harmless test' -AccountPassword $pw -Enabled $true
    New-ADUser $svc -SamAccountName $svc -Description 'Pandemonium harmless test' -AccountPassword (RandomPassword) -Enabled $true -ServicePrincipalNames $spn -OtherAttributes @{'msDS-SupportedEncryptionTypes'=4}
    Start-Sleep 5
    Step '1-guess' 'twelve failed sign-ins with user names that do not exist (4625)' { foreach ($i in 1..12) { try { Start-Process cmd.exe '/c rem' -Credential ([pscredential]::new("PANDEMONIUM\pandemo-nobody$i",(RandomPassword))) -ErrorAction Stop } catch { }; Start-Sleep -Milliseconds 700 } }
    Step '2-signin' 'the made-up user signs in to the directory (4624)' { Get-ADDomain -Server 'dc-01.pandemonium.lab' -Credential ([pscredential]::new("PANDEMONIUM\$usr",$pw)) | Out-Null }
    Step '3-run' 'PowerShell with an encoded command that only prints a line' { $enc=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'pandemonium harmless test'")); powershell.exe -NoProfile -EncodedCommand $enc | Out-Null }
    Step '4-ticket' 'a Kerberos service ticket with RC4 for the made-up service account (4769)' { klist.exe get $spn 2>&1 | Select-String 'KerbTicket Encryption|Error|failed' | ForEach-Object { "          $("$_".Trim())" } }
    # The user is switched off BEFORE it joins the group, so no usable admin account ever exists.
    Step '5-group' 'the made-up user, now disabled, is added to Domain Admins and removed at once (4728, 4729)' { Disable-ADAccount $usr; try { Add-ADGroupMember 'Domain Admins' $usr } finally { Remove-ADGroupMember 'Domain Admins' $usr -Confirm:$false } }
    Step '6-stay' 'a Run key that does nothing, removed again (Sysmon 13)' { reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' /v $name /t REG_SZ /d 'cmd.exe /c rem pandemonium harmless test' /f | Out-Null; Start-Sleep 2; Remove-ItemProperty $run -Name $name }
}
catch { Write-Host "A step failed: $($_.Exception.Message)" -Fore Red; $failed=$true }
finally { CleanUp }
$leftover = @(Get-ADUser -Filter "SamAccountName -like 'pandemo-*'").Count + @((Get-Item $run).GetValueNames() | Where-Object { $_ -eq $name }).Count
$rows | Format-Table -AutoSize
Write-Host ("Start {0:yyyy-MM-dd HH:mm:ss} UTC, end {1:HH:mm:ss} UTC. Test items left behind: {2}" -f $all0,[DateTime]::UtcNow,$leftover) -Fore $(if ($leftover -or $failed) {'Red'} else {'Green'})
Write-Host 'Leave this window open and tell Blue''s lead.'
