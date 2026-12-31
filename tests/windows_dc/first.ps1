# Runs once in the new machine, at the first logon. From then on the test
# gives its commands over SSH.
$ErrorActionPreference = 'Stop'
Start-Transcript C:\first.log
Copy-Item $PSScriptRoot C:\setup -Recurse
Set-Service sshd -StartupType Automatic
Start-Service sshd
$keys = 'C:\ProgramData\ssh\administrators_authorized_keys'
Copy-Item C:\setup\key.pub $keys
icacls $keys /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F'
if ($LASTEXITCODE) { throw 'icacls has failed' }
New-NetFirewallRule -DisplayName 'SSH for the test' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow
Stop-Transcript
