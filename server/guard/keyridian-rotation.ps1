<#
.SYNOPSIS
  Prepares a Windows server for password rotation by Keyridian.

.DESCRIPTION
  Keyridian changes the passwords of local Windows accounts over SSH, with the
  OpenSSH server that Microsoft ships with Windows Server 2019 and newer. This
  script installs and starts it, and opens the port for Keyridian's address only.
  An SSH server that already runs here keeps its settings and firewall rules.

  Run as administrator:
    powershell -ExecutionPolicy Bypass -File keyridian-rotation.ps1 -KeyridianAddress 10.10.0.5

  Name accounts that have to change their own password with -Account. Without a
  manager account in Keyridian, every rotated account without administrator
  rights needs this on Windows Server 2025:
    ... -KeyridianAddress 10.10.0.5 -Account appuser,backup
#>
param([Parameter(Mandatory)][string]$KeyridianAddress, [string[]]$Account = @())

$ErrorActionPreference = 'Stop'
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in a PowerShell window that was opened as administrator.' }
$parsed = $null
if (-not [Net.IPAddress]::TryParse($KeyridianAddress, [ref]$parsed)) { throw 'KeyridianAddress has to be the IP address that this server sees Keyridian come from.' }

$service = Get-Service sshd -ErrorAction SilentlyContinue
$ours = -not $service -or $service.Status -ne 'Running'
if (-not $service) {
  Write-Host 'Installing the OpenSSH server of Windows. This can take a few minutes.'
  $feature = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' | Select-Object -First 1
  if (-not $feature) { throw 'Windows offers no OpenSSH server here. It comes with Windows Server 2019 and newer.' }
  Add-WindowsCapability -Online -Name $feature.Name | Out-Null
}
if ($ours) {
  # Before the service starts, so that the port is never open to everyone.
  Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
}
Get-NetFirewallRule -Name 'Keyridian-Rotation' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -Name 'Keyridian-Rotation' -DisplayName 'Keyridian password rotation (SSH)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 -RemoteAddress $KeyridianAddress | Out-Null
Set-Service sshd -StartupType Automatic
Start-Service sshd

if ($Account.Count) {
  # Windows Server 2025 only lets administrators and this group in.
  $group = Get-LocalGroup 'OpenSSH Users' -ErrorAction SilentlyContinue
  if ($group) {
    foreach ($name in $Account) {
      try { Add-LocalGroupMember -Group $group -Member $name } catch [Microsoft.PowerShell.Commands.MemberExistsException] { }
    }
  }
}

$folder = Join-Path $env:ProgramData 'ssh'
for ($i = 0; $i -lt 20 -and -not (Test-Path "$folder\ssh_host_*_key.pub"); $i++) { Start-Sleep -Milliseconds 500 }
Write-Host ''
Write-Host 'Ready. In Keyridian, turn on password rotation for this asset, and confirm the key if it is one of these:'
foreach ($file in Get-ChildItem "$folder\ssh_host_*_key.pub") {
  $parts = (Get-Content $file.FullName -Raw).Split(' ')
  $hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String($parts[1]))
  Write-Host "  SHA256:$([Convert]::ToBase64String($hash).TrimEnd('='))  ($($parts[0]))"
}
if (-not $ours) { Write-Host 'An SSH server was running here already. Its own firewall rules were left as they are.' }
