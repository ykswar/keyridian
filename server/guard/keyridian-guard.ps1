<#
.SYNOPSIS
  Keyridian Windows Guard. Tells Keyridian which programs and windows people open
  in their RDP session, and closes the ones that a Keyridian command rule forbids.

.DESCRIPTION
  RDP only carries a picture, so Keyridian cannot see from outside that someone
  opens Control Panel. This script runs inside each RDP session and talks to
  Keyridian through that same RDP connection. It opens no port, holds no password
  and does nothing in sessions that do not come from Keyridian.

  Run as administrator on the Windows server:
    powershell -ExecutionPolicy Bypass -File keyridian-guard.ps1 -Install
    powershell -ExecutionPolicy Bypass -File keyridian-guard.ps1 -Uninstall

  Works with the Windows PowerShell 5.1 that Windows Server 2016 and newer include.
#>
param([switch]$Install, [switch]$Uninstall)

$ErrorActionPreference = 'Stop'
$TaskName = 'Keyridian Windows Guard'
$Folder = Join-Path $env:ProgramFiles 'Keyridian'
$Target = Join-Path $Folder 'keyridian-guard.ps1'

function Assert-Administrator {
  $me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in a PowerShell window that was opened as administrator.' }
}

if ($Uninstall) {
  Assert-Administrator
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
  Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" | Where-Object { $_.CommandLine -like "*$Target*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Remove-Item $Target -Force -ErrorAction SilentlyContinue
  Write-Host 'Keyridian Windows Guard was removed.'
  return
}

if ($Install) {
  Assert-Administrator
  # Program Files: people without administrator rights can read the script there, but not change it.
  New-Item -ItemType Directory -Path $Folder -Force | Out-Null
  if ($PSCommandPath -ne $Target) { Copy-Item $PSCommandPath $Target -Force }
  Unblock-File $Target
  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Target`""
  $logon = New-ScheduledTaskTrigger -AtLogOn
  $class = Get-CimClass -Namespace Root/Microsoft/Windows/TaskScheduler -ClassName MSFT_TaskSessionStateChangeTrigger
  $back = New-CimInstance -CimClass $class -ClientOnly -Property @{ StateChange = 3; Enabled = $true } # 3: someone connects again over RDP
  # S-1-5-32-545 is the Users group, whatever language Windows has.
  $users = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Highest
  $settings = New-ScheduledTaskSettingsSet -MultipleInstances Parallel -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 5
  Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $logon, $back -Principal $users -Settings $settings -Force | Out-Null
  Write-Host 'Keyridian Windows Guard is installed. It starts when someone signs in, so sign out of sessions that are open now.'
  return
}

# From here on: running inside someone's session.

$created = $false
$single = New-Object Threading.Mutex($true, 'Local\KeyridianWindowsGuard', [ref]$created)
if (-not $created) { return }

# C# 5, because that is what Windows PowerShell compiles.
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class KeyridianGuard {
  public class Window { public long Handle; public int Process; public string Title; }

  delegate bool Each(IntPtr window, IntPtr data);
  [DllImport("user32.dll")] static extern bool EnumWindows(Each each, IntPtr data);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, Each each, IntPtr data);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder text, int size);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder text, int size);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out int process);
  [DllImport("user32.dll")] static extern bool PostMessage(IntPtr window, uint message, IntPtr w, IntPtr l);
  [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr window, int attribute, out int value, int size);
  [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Ansi)] static extern IntPtr WTSVirtualChannelOpen(IntPtr server, int session, string name);
  [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSVirtualChannelWrite(IntPtr channel, byte[] data, int size, out int written);
  [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSVirtualChannelRead(IntPtr channel, int timeout, byte[] data, int size, out int read);
  [DllImport("wtsapi32.dll")] static extern bool WTSVirtualChannelClose(IntPtr channel);

  static string Class(IntPtr window) { StringBuilder s = new StringBuilder(256); GetClassName(window, s, 256); return s.ToString(); }

  public static List<Window> Windows() {
    List<Window> found = new List<Window>();
    EnumWindows(delegate(IntPtr w, IntPtr unused) {
      if (!IsWindowVisible(w)) return true;
      int cloaked;
      // Store apps that wait in the background count as visible, but are cloaked.
      if (DwmGetWindowAttribute(w, 14, out cloaked, 4) == 0 && cloaked != 0) return true;
      string kind = Class(w);
      if (kind == "Progman" || kind == "WorkerW" || kind == "Shell_TrayWnd" || kind == "Shell_SecondaryTrayWnd") return true;
      StringBuilder title = new StringBuilder(512);
      GetWindowText(w, title, 512);
      if (title.Length == 0) return true;
      int process;
      GetWindowThreadProcessId(w, out process);
      if (kind == "ApplicationFrameWindow") {
        // The frame belongs to Windows. The app itself is a window inside it.
        int frame = process, app = 0;
        EnumChildWindows(w, delegate(IntPtr child, IntPtr alsoUnused) {
          int owner;
          GetWindowThreadProcessId(child, out owner);
          if (owner != frame) app = owner;
          return app == 0;
        }, IntPtr.Zero);
        if (app != 0) process = app;
      }
      found.Add(new Window { Handle = w.ToInt64(), Process = process, Title = title.ToString() });
      return true;
    }, IntPtr.Zero);
    return found;
  }

  public static void Close(long window) { PostMessage(new IntPtr(window), 0x0010, IntPtr.Zero, IntPtr.Zero); }

  static IntPtr channel = IntPtr.Zero;

  public static bool Connect() {
    if (channel == IntPtr.Zero) channel = WTSVirtualChannelOpen(IntPtr.Zero, -1, "KRGUARD");
    return channel != IntPtr.Zero;
  }

  static void Drop() { WTSVirtualChannelClose(channel); channel = IntPtr.Zero; }

  public static bool Send(string line) {
    byte[] data = Encoding.UTF8.GetBytes(line + "\n");
    int written;
    if (channel != IntPtr.Zero && WTSVirtualChannelWrite(channel, data, data.Length, out written)) return true;
    if (channel != IntPtr.Zero) Drop();
    return false;
  }

  public static string Receive() {
    if (channel == IntPtr.Zero) return "";
    byte[] data = new byte[8192];
    int read;
    if (!WTSVirtualChannelRead(channel, 0, data, data.Length, out read)) return "";
    return Encoding.UTF8.GetString(data, 0, read);
  }
}
'@

$session = [Diagnostics.Process]::GetCurrentProcess().SessionId
$shell = New-Object -ComObject Shell.Application
# Control Panel by its identity instead of its title, which changes with the language of Windows.
$ControlPanel = '\{(26EE0668-A00A-44D7-9371-BEB064C98683|21EC2020-3AEA-1069-A2DD-08002B30309D)\}(.*)$'
# These start by themselves in the background. They only count once they show a window.
$Quiet = 'SystemSettings', 'ApplicationFrameHost', 'ShellExperienceHost', 'StartMenuExperienceHost', 'SearchApp', 'SearchHost'

$seen = @{}      # What was reported: key to program and title, or to path.
$processes = @{} # Every process in this session, by number.
$closing = @{}   # What has to disappear: key to details.
$connected = $false
$lastBeat = [DateTime]::MinValue

function Short([string]$text, [int]$most) { if ($text.Length -gt $most) { $text.Substring(0, $most) } else { $text } }
function Send($message) { [KeyridianGuard]::Send((ConvertTo-Json $message -Compress)) }
function Report([string]$id, [string]$program, [string]$command, [string]$title, [bool]$again) {
  Send ([ordered]@{ t = 'open'; id = $id; program = (Short $program 100); command = (Short $command 700); title = (Short $title 300); again = $again }) | Out-Null
}
function NameOf([int]$number) { if ($processes.ContainsKey($number)) { $processes[$number] } else { try { [Diagnostics.Process]::GetProcessById($number).ProcessName } catch { '' } } }

function Look-AtProcesses([bool]$quietly) {
  $now = @{}
  foreach ($p in [Diagnostics.Process]::GetProcesses()) {
    if ($p.SessionId -eq $session) { $now[$p.Id] = $p.ProcessName }
    $p.Dispose()
  }
  foreach ($number in @($now.Keys)) {
    if ($quietly -or ($processes[$number] -eq $now[$number]) -or $number -eq $PID) { continue }
    $name = $now[$number]
    if ($Quiet -contains $name) { continue }
    $more = Get-CimInstance Win32_Process -Filter "ProcessId = $number" -ErrorAction SilentlyContinue
    if ($more -and $more.ParentProcessId -eq $PID) { continue }
    $command = if ($more) { [string]$more.CommandLine } else { '' }
    # Control Panel pages such as ncpa.cpl run inside rundll32.
    if ($name -eq 'rundll32' -and $command -match 'Control_RunDLL\w*\s*(.*)$') { $name = 'control'; $command = "control $($Matches[1])" }
    Report "p$number" $name $command '' $false
  }
  $script:processes = $now
}

function Look-AtWindows {
  $now = @{}
  foreach ($w in [KeyridianGuard]::Windows()) {
    if ($w.Process -eq $PID) { continue }
    $key = "w$($w.Handle)"
    # The window of a Store app is there before the app is inside it, so a change of program counts too.
    $program = NameOf $w.Process
    $now[$key] = "$program|$($w.Title)"
    if ($seen[$key] -cne $now[$key]) { Report $key $program '' $w.Title ("$($seen[$key])".StartsWith("$program|")) }
  }
  foreach ($w in @($shell.Windows())) {
    try {
      $path = [string]$w.Document.Folder.Self.Path
      if ($path -notmatch $ControlPanel) { continue }
      $key = "s$($w.HWND)"
      $now[$key] = $path
      if ($seen[$key] -cne $path) { Report $key 'control' "control $($Matches[2].Trim('\'))" ([string]$w.LocationName) $seen.ContainsKey($key) }
    } catch { } # A window that closes while it is looked at.
  }
  $script:seen = $now
}

function Close-Now([string]$id) {
  $number = [long]$id.Substring(1)
  switch ($id[0]) {
    'p' { Stop-Process -Id $number -Force -ErrorAction SilentlyContinue }
    's' { foreach ($w in @($shell.Windows())) { try { if ($w.HWND -eq $number) { $w.Quit() } } catch { } } }
    'w' { [KeyridianGuard]::Close($number) }
  }
}

function StillThere([string]$id) {
  if ($id[0] -eq 'p') { return $null -ne (Get-Process -Id ([int]$id.Substring(1)) -ErrorAction SilentlyContinue) }
  return $seen.ContainsKey($id)
}

while ($true) {
  if (-not $connected -and [KeyridianGuard]::Connect()) {
    $connected = Send @{ t = 'hello'; version = 1 }
    if ($connected) { $seen = @{}; $closing = @{}; $lastBeat = [DateTime]::UtcNow; Look-AtProcesses $true }
  }
  if (-not $connected) { Start-Sleep -Milliseconds 1000; continue }
  try {
    foreach ($m in [regex]::Matches([KeyridianGuard]::Receive(), '\{"t":"close","id":"([pws]\d+)"\}')) {
      $id = $m.Groups[1].Value
      Close-Now $id
      $closing[$id] = @{ at = [DateTime]::UtcNow; forced = $false }
    }
    Look-AtProcesses $false
    Look-AtWindows
    foreach ($id in @($closing.Keys)) {
      if (-not (StillThere $id)) { $closing.Remove($id); continue }
      if (([DateTime]::UtcNow - $closing[$id].at).TotalSeconds -lt 2) { continue }
      if ($closing[$id].forced) { $closing.Remove($id); Send @{ t = 'stuck'; id = $id } | Out-Null; continue }
      # It did not close when asked, for example because it wants to save something first.
      if ($id[0] -eq 'w') {
        $window = [KeyridianGuard]::Windows() | Where-Object { "w$($_.Handle)" -eq $id } | Select-Object -First 1
        if ($window -and (NameOf $window.Process) -ne 'explorer') { Stop-Process -Id $window.Process -Force -ErrorAction SilentlyContinue }
      } elseif ($id[0] -eq 's') { [KeyridianGuard]::Close([long]$id.Substring(1)) }
      $closing[$id] = @{ at = [DateTime]::UtcNow; forced = $true }
    }
  } catch { } # One odd window or process must not stop the guard.
  if (([DateTime]::UtcNow - $lastBeat).TotalSeconds -ge 5) {
    $connected = Send @{ t = 'beat' }
    $lastBeat = [DateTime]::UtcNow
  }
  Start-Sleep -Milliseconds 300
}
