# Turns a throwaway Windows Server into a test target for windows.test.ts: PostgreSQL,
# guacd (as a WSL 1 system), RDP with NLA, an account without administrator rights and
# Windows Guard. Only for a disposable machine such as a CI runner.
param([Parameter(Mandatory)][string]$Guacd)
$ErrorActionPreference = 'Stop'

$service = Get-Service 'postgresql*' | Select-Object -First 1
Set-Service $service.Name -StartupType Manual
Start-Service $service.Name
$env:PGPASSWORD = 'root'
& "$env:PGBIN\psql.exe" -U postgres -h 127.0.0.1 -c 'SELECT version()'
if ($LASTEXITCODE) { throw 'PostgreSQL does not answer.' }

# A new password every time, because a CI log is public.
$password = 'Kr1-' + [guid]::NewGuid().ToString('N')
Write-Host "::add-mask::$password"
$env:TEST_WINDOWS_PASSWORD = $password
$env:TEST_DATABASE_URL = 'postgres://postgres:root@127.0.0.1:5432/postgres'
New-LocalUser krwin -Password (ConvertTo-SecureString $password -AsPlainText -Force) -PasswordNeverExpires | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member krwin -ErrorAction SilentlyContinue
Add-LocalGroupMember -SID 'S-1-5-32-555' -Member krwin

Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' fDenyTSConnections 0
Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' UserAuthentication 1
Start-Service TermService

& powershell -ExecutionPolicy Bypass -File "$PSScriptRoot\..\guard\keyridian-guard.ps1" -Install
if ($LASTEXITCODE) { throw 'Windows Guard was not installed.' }

foreach ($name in 'krself', 'krother', 'krmanager') { New-LocalUser $name -Password (ConvertTo-SecureString $password -AsPlainText -Force) -PasswordNeverExpires | Out-Null }
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member krself, krother -ErrorAction SilentlyContinue
Add-LocalGroupMember -SID 'S-1-5-32-555' -Member krother
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member krmanager
& powershell -ExecutionPolicy Bypass -File "$PSScriptRoot\..\guard\keyridian-rotation.ps1" -KeyridianAddress 127.0.0.1 -Account krself
if ($LASTEXITCODE) { throw 'The server was not prepared for rotation.' }
# So that krother cannot sign in over SSH on any version of Windows, as on Windows Server 2025.
$config = "$env:ProgramData\ssh\sshd_config"
Set-Content $config (@('DenyUsers krother') + (Get-Content $config))
Restart-Service sshd

$folder = "$env:RUNNER_TEMP\guacd"
wsl --import guacd $folder $Guacd --version 1
if ($LASTEXITCODE) { throw 'WSL did not take the guacd files.' }
# The folder for files, as Windows and as guacd know it.
$env:TEST_EXCHANGE = "$env:RUNNER_TEMP\exchange"
New-Item -ItemType Directory -Force $env:TEST_EXCHANGE | Out-Null
$env:TEST_GUACD_EXCHANGE = '/mnt/' + $env:TEST_EXCHANGE.Substring(0, 1).ToLower() + $env:TEST_EXCHANGE.Substring(2).Replace('\', '/')
wsl -d guacd -u root -- ls -ld $env:TEST_GUACD_EXCHANGE
if ($LASTEXITCODE) { throw 'guacd cannot see the folder for files.' }
Start-Process wsl -ArgumentList '-d', 'guacd', '-u', 'root', '--', 'env', 'LD_LIBRARY_PATH=/opt/guacamole/lib', 'LC_ALL=C.UTF-8', 'HOME=/tmp', '/opt/guacamole/sbin/guacd', '-b', '127.0.0.1', '-L', 'debug', '-f' -WindowStyle Hidden -RedirectStandardOutput "$env:RUNNER_TEMP\guacd-out.log" -RedirectStandardError "$env:RUNNER_TEMP\guacd-err.log"

foreach ($port in 3389, 4822) {
  for ($i = 0; $i -lt 60; $i++) {
    try { (New-Object Net.Sockets.TcpClient('127.0.0.1', $port)).Close(); break } catch { Start-Sleep 1 }
  }
  if ($i -eq 60) { throw "Nothing answers on port $port." }
}
