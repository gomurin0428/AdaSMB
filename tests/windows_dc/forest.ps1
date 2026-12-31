# Makes the machine the first domain controller of a new domain. The restart
# completes it.
$ErrorActionPreference = 'Stop'
Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools
Install-ADDSForest -DomainName ad.adasmb.test -DomainNetbiosName ADASMB -InstallDns `
  -SafeModeAdministratorPassword (ConvertTo-SecureString '@PASSWORD@' -AsPlainText -Force) `
  -NoRebootOnCompletion -Force
shutdown /r /t 1
