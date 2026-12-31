# The accounts and the share that windows_dc_integration.py needs, on the new
# domain controller. All accounts have one password, except müller.
$ErrorActionPreference = 'Stop'

function New-User($Name, $Password = '@PASSWORD@') {
  New-ADUser $Name -SamAccountName $Name -Enabled $true `
    -AccountPassword (ConvertTo-SecureString $Password -AsPlainText -Force)
}

foreach ($name in 'alice', '加藤', 'guarded', 'oldname', 'dotted', 'groups', 'aes128', 'rc4only',
    'easy', 'easyaes', 'disabled', 'expired', 'nightshift', 'locked', 'newcomer', 'aged', 'smartcard',
    'other', 'offline', 'oldservice') {
  New-User $name
}
New-User 'müller' '@PASSWORD@パスワード'

# Accounts that can log on
Add-ADGroupMember 'Protected Users' guarded
# The salt of the password's key keeps the first name.
Set-ADUser oldname -SamAccountName newname
Set-ADUser dotted -UserPrincipalName first.last@ad.adasmb.test
Set-ADUser alice -UserPrincipalName alice.miller@mail.test
Set-ADUser aes128 -KerberosEncryptionType AES128
Set-ADUser easyaes -KerberosEncryptionType AES128, AES256
'easy', 'easyaes' | ForEach-Object { Set-ADAccountControl $_ -DoesNotRequirePreAuth $true }
# About as many groups as an account can have. This way is much faster than New-ADGroup.
New-ADOrganizationalUnit many
$many = [ADSI] 'LDAP://OU=many,DC=ad,DC=adasmb,DC=test'
$member = "LDAP://$((Get-ADUser groups).DistinguishedName)"
1..1000 | ForEach-Object {
  $group = $many.Create('group', "CN=group-$_")
  $group.Put('sAMAccountName', "group-$_")
  $group.SetInfo()
  $group.Add($member)
}

# Accounts that cannot
Set-ADUser rc4only -KerberosEncryptionType RC4
Disable-ADAccount disabled
Set-ADUser expired -AccountExpirationDate (Get-Date).AddDays(-2)
Set-ADUser nightshift -Replace @{ logonHours = [byte[]] (,0 * 21) }
Set-ADUser newcomer -ChangePasswordAtLogon $true
Set-ADUser smartcard -SmartcardLogonRequired $true
# Three wrong passwords lock the account, and a password lasts one second.
New-ADFineGrainedPasswordPolicy strict -Precedence 1 -LockoutThreshold 3 -LockoutDuration 0:30 `
  -LockoutObservationWindow 0:30 -MinPasswordAge 0 -MaxPasswordAge 0:0:1
Add-ADFineGrainedPasswordPolicySubject strict -Subjects locked, aged

# Accounts of other servers
Set-ADUser other -ServicePrincipalNames @{ Add = 'cifs/other.ad.adasmb.test' }
Set-ADUser offline -ServicePrincipalNames @{ Add = 'cifs/offline.ad.adasmb.test' }
Disable-ADAccount offline
Set-ADUser oldservice -ServicePrincipalNames @{ Add = 'cifs/old.ad.adasmb.test' } `
  -KerberosEncryptionType RC4

# The share of the other integration tests (populate in windows_integration.py)
New-Item C:\share -ItemType Directory
[IO.File]::WriteAllText('C:\share\fixture.txt', "AdaSMB integration fixture`n")
[IO.File]::WriteAllBytes('C:\share\interrupted-read.bin', [byte[]] (0..70000 | ForEach-Object { $_ % 251 }))
[IO.File]::WriteAllText('C:\share\readonly.txt', "read-only test fixture`n")
(Get-Item C:\share\readonly.txt).IsReadOnly = $true
0..1199 | ForEach-Object { [IO.File]::WriteAllText(('C:\share\pagination-{0:0000}.txt' -f $_), '') }
icacls C:\share /grant 'Authenticated Users:(OI)(CI)M'
if ($LASTEXITCODE) { throw 'icacls has failed' }
New-SmbShare adasmb_test -Path C:\share -ChangeAccess 'Authenticated Users'
