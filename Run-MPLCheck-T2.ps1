# MPL Tier 1 - PC check (read-only checks, then opens Process Explorer)
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($PSCommandPath) {
        Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
        exit
    }
    Write-Host 'Please open PowerShell as Administrator and run the command again.' -ForegroundColor Yellow
    return
}
$Host.UI.RawUI.BackgroundColor = 'Black'
try { $s = $Host.UI.RawUI.BufferSize; if ($s.Width -lt 160) { $s.Width = 160; $Host.UI.RawUI.BufferSize = $s }; $w = $Host.UI.RawUI.WindowSize; $w.Width = [Math]::Min(160, $Host.UI.RawUI.MaxPhysicalWindowSize.Width); $Host.UI.RawUI.WindowSize = $w } catch {}

$script:Total = 0; $script:Passed = 0
function Section($n) { Write-Host "`n--- $n ---" -ForegroundColor Cyan }
function Ok($m)   { Write-Host "SUCCESS: $m" -ForegroundColor Green }
function Info($m) { Write-Host "INFO: $m" -ForegroundColor Gray }
function Check($Name, [scriptblock]$Test) {
    Section $Name
    $script:Total++
    try {
        $r = & $Test
        if ($r.Pass) { $script:Passed++; Ok $r.Msg } else { Write-Host "FAILURE: $($r.Msg)" -ForegroundColor Red }
    } catch { Write-Host "WARNING: could not check - $($_.Exception.Message)" -ForegroundColor Yellow }
}
function Result($pass, $msg) { @{ Pass = [bool]$pass; Msg = $msg } }
function ListResult($hits, $good, $bad) {
    $h = @($hits | Where-Object { $_ } | Select-Object -Unique)
    if ($h.Count) { Result $false "$bad -> $($h -join ', ')" } else { Result $true $good }
}

Clear-Host
Write-Host @'
 __  __  ____   _          ____   _____   ____   ___   ____   ____   ___  _   _   ____
|  \/  ||  _ \ | |        |  _ \ | ____| / ___| / _ \ |  _ \ |  _ \ |_ _|| \ | | / ___|
| |\/| || |_) || |        | |_) ||  _|  | |    | | | || |_) || | | | | | |  \| || |  _
| |  | ||  __/ | |___     |  _ < | |___ | |___ | |_| ||  _ < | |_| | | | | |\  || |_| |
|_|  |_||_|    |_____|    |_| \_\|_____| \____| \___/ |_| \_\|____/ |___||_| \_| \____|
 ____    ___   _      ___   ____ __   __     _____  ____
|  _ \  / _ \ | |    |_ _| / ___|\ \ / /    |_   _||___ \
| |_) || | | || |     | | | |     \ V /       | |    __) |
|  __/ | |_| || |___  | | | |___   | |        | |   / __/
|_|     \___/ |_____||___| \____|  |_|        |_|  |_____|
'@ -ForegroundColor Cyan
Write-Host "`nMPL Tier 2 v2.6.5"

function Step($n, $title) {
    Clear-Host
    Write-Host "[$n/7] $title" -ForegroundColor Cyan
    Write-Host '[ #################### ] 100%'
}
function Pause-Step($n) { Read-Host "`n[$n/7] Press Enter" | Out-Null }

Write-Host "`n[1/7] System Check" -ForegroundColor Cyan
Write-Host '[ #################### ] 100%'
Write-Host "Run time: $(Get-Date)  |  PC: $env:COMPUTERNAME"

Check 'Modules' {
    $bad = foreach ($c in 'Get-MpPreference','Get-MpComputerStatus','Get-Process','Get-CimInstance','Get-ItemProperty','Get-AuthenticodeSignature') {
        $cmd = Get-Command $c -ErrorAction Stop
        $base = $cmd.Module.ModuleBase
        if ($cmd.CommandType -eq 'Alias' -or ($base -and $base -notlike "$env:windir\*")) { "$c ($($cmd.CommandType) $base)" }
    }
    ListResult $bad 'Modules OK' 'Commands overridden'
}

Section 'System'
try {
    $cpu = (Get-CimInstance Win32_Processor).Name -join ', '
    $gpu = (Get-CimInstance Win32_VideoController).Name -join ', '
    Ok "$cpu | $gpu"
} catch { Write-Host 'WARNING: could not read hardware' -ForegroundColor Yellow }

Check 'OS' {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    if ([int]$os.BuildNumber -ge 19041) { Result $true "OS OK ($($os.Caption) $($os.BuildNumber))" }
    else { Result $false "Old Windows build $($os.BuildNumber)" }
}

Check 'Virtual Machine' {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $id = "$($cs.Manufacturer) $($cs.Model)"
    if ($id -match 'VMware|VirtualBox|innotek|QEMU|KVM|Xen|Parallels|Virtual Machine') { Result $false "VM detected -> $id" }
    else { Result $true 'Not a VM' }
}

Check 'Windows Defender' {
    $st = Get-MpComputerStatus -ErrorAction Stop
    if ($st.RealTimeProtectionEnabled) { Result $true 'Windows Defender real-time protection enabled.' }
    else { Result $false 'Real-time protection is OFF.' }
}

Check 'Defender Exclusions' {
    $p = Get-MpPreference -ErrorAction Stop
    ListResult (@($p.ExclusionPath) + @($p.ExclusionProcess) + @($p.ExclusionExtension) + @($p.ExclusionIpAddress)) 'No Defender exclusions.' 'Exclusions found'
}

Check 'Allowed Threats' {
    $p = Get-MpPreference -ErrorAction Stop
    $ids = @($p.ThreatIDDefaultAction_Ids); $acts = @($p.ThreatIDDefaultAction_Actions)
    $hits = for ($i = 0; $i -lt $ids.Count; $i++) { if ($acts[$i] -eq 6) { "ThreatID $($ids[$i])" } }
    ListResult $hits 'No allowed threats.' 'Allowed threats'
}

Check 'Memory Integrity' {
    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
    if ($dg.SecurityServicesRunning -contains 2) { Result $true 'Memory Integrity enabled.' }
    else { Result $false 'Memory Integrity is not running.' }
}

Section 'NVIDIA ShadowPlay'
if (Test-Path 'HKLM:\SOFTWARE\NVIDIA Corporation\Global\FTS') { Info 'ShadowPlay FTS key present (normal on many NVIDIA PCs, not scored)' }
else { Ok 'ShadowPlay FTS N/A' }

Check 'Process Scan' {
    $names = 'cheatengine*','x64dbg','x32dbg','ProcessHacker','SystemInformer','ksdumper*','kdmapper*','xenos*','*injector*','ReClass*','ida','ida64'
    $procs = Get-Process
    $hits = foreach ($p in $procs) {
        foreach ($n in $names) { if ($p.ProcessName -like $n) { $p.ProcessName } }
        if ($p.Path -and ($p.Path -like "$env:TEMP\*" -or $p.Path -like "$env:USERPROFILE\Downloads\*")) {
            if ((Get-AuthenticodeSignature -LiteralPath $p.Path).Status -ne 'Valid') { "unsigned: $($p.Path)" }
        }
    }
    ListResult $hits 'Processes clean' 'Suspicious processes'
}

Check 'KeyAuth Check' {
    $hits = @()
    if (Test-Path "$env:ProgramData\KeyAuth") { $hits += "$env:ProgramData\KeyAuth folder" }
    $hits += Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object Entry -match 'keyauth' | ForEach-Object { "DNS: $($_.Entry)" }
    $hits += Select-String -Path "$env:windir\System32\drivers\etc\hosts" -Pattern 'keyauth' | ForEach-Object { "hosts: $($_.Line.Trim())" }
    ListResult $hits 'KeyAuth clean' 'KeyAuth traces'
}

Check 'Windhawk' {
    $hits = @()
    $hits += Get-Process windhawk -ErrorAction SilentlyContinue | ForEach-Object { 'process running' }
    $hits += Get-Service Windhawk -ErrorAction SilentlyContinue | ForEach-Object { 'service installed' }
    foreach ($d in "$env:ProgramFiles\Windhawk", "$env:ProgramData\Windhawk") { if (Test-Path $d) { $hits += $d } }
    ListResult $hits 'Windhawk not detected' 'Windhawk detected'
}

Check 'External / Overlay' {
    if (-not ('MplWin' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class MplWin {
    delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p, IntPtr l);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr h, int i);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    public static List<uint> Overlays() {
        var list = new List<uint>();
        EnumWindows((h, l) => {
            int ex = GetWindowLong(h, -20);
            int mask = 0x8 | 0x20 | 0x80000; // topmost, click-through, layered
            if (IsWindowVisible(h) && (ex & mask) == mask) { uint pid; GetWindowThreadProcessId(h, out pid); list.Add(pid); }
            return true;
        }, IntPtr.Zero);
        return list;
    }
}
"@
    }
    $hits = foreach ($id in [MplWin]::Overlays() | Select-Object -Unique) {
        $p = Get-Process -Id $id -ErrorAction SilentlyContinue
        if ($p -and $p.Path -and (Get-AuthenticodeSignature -LiteralPath $p.Path).Status -ne 'Valid') { "$($p.ProcessName) ($($p.Path))" }
    }
    ListResult $hits 'No external/overlay cheat detected' 'Unsigned overlay windows'
}

Check 'PowerShell' {
    $hits = @()
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { $hits += "language mode $($ExecutionContext.SessionState.LanguageMode)" }
    $hits += $PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost |
        Where-Object { Test-Path $_ } | ForEach-Object { "profile script $_" }
    ListResult $hits 'PowerShell OK' 'Review'
}

Check 'Registry' {
    $hits = @()
    foreach ($e in 'MsMpEng.exe','procexp.exe','procexp64.exe','taskmgr.exe','powershell.exe') {
        $k = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$e"
        if ((Get-ItemProperty $k -ErrorAction SilentlyContinue).Debugger) { $hits += "IFEO debugger on $e" }
    }
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    if ((Get-ItemProperty $pol -ErrorAction SilentlyContinue).DisableAntiSpyware -eq 1) { $hits += 'DisableAntiSpyware' }
    if ((Get-ItemProperty "$pol\Real-Time Protection" -ErrorAction SilentlyContinue).DisableRealtimeMonitoring -eq 1) { $hits += 'DisableRealtimeMonitoring' }
    $words = 'cheat|(?<!down)loader|injector|spoofer|aimbot|wallhack|kdmapper|unlockall'
    $mui = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache'
    if (Test-Path $mui) { $hits += (Get-Item $mui).Property | Where-Object { $_ -match $words } | ForEach-Object { "MuiCache: $_" } }
    $ua = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\*\Count'
    foreach ($key in Get-Item $ua -ErrorAction SilentlyContinue) {
        foreach ($n in $key.Property) {
            $plain = -join ($n.ToCharArray() | ForEach-Object {
                $c = [int]$_
                if (($c -ge 65 -and $c -le 77) -or ($c -ge 97 -and $c -le 109)) { [char]($c + 13) }
                elseif (($c -ge 78 -and $c -le 90) -or ($c -ge 110 -and $c -le 122)) { [char]($c - 13) }
                else { $_ }
            })
            if ($plain -match $words) { $hits += "UserAssist: $plain" }
        }
    }
    ListResult $hits 'Registry clean' 'Registry hits (review each)'
}

$rate = [Math]::Floor(100 * $script:Passed / $script:Total)
Write-Host "`nResult: $rate%" -ForegroundColor Cyan
Pause-Step 2

Step 2 'BAM Key Entries'
try {
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
    if (-not (Test-Path $root)) { $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings' }
    $bam = @(foreach ($k in Get-ChildItem $root -ErrorAction Stop) {
        foreach ($n in $k.GetValueNames()) {
            $v = $k.GetValue($n)
            if ($v -is [byte[]] -and $v.Length -ge 8) {
                [pscustomobject]@{ LastRun = [DateTime]::FromFileTime([BitConverter]::ToInt64($v, 0)); Path = $n; User = $k.PSChildName }
            }
        }
    })
    $bam | Sort-Object LastRun -Descending | Out-GridView -Title "BAM Key Entries ($($bam.Count))"
    Ok 'BAM entries opened'
} catch { Write-Host "FAILURE: $($_.Exception.Message)" -ForegroundColor Red }
Pause-Step 3

Step 3 'Prefetch Viewer'
try {
    $pf = @(Get-ChildItem "$env:windir\Prefetch" -Filter *.pf -ErrorAction Stop | Sort-Object LastWriteTime -Descending |
        Select-Object Name, LastWriteTime, CreationTime, Length)
    if (-not $pf.Count) { Write-Host 'WARNING: Prefetch is empty or disabled' -ForegroundColor Yellow }
    else { $pf | Out-GridView -Title 'Prefetch Viewer'; Ok 'Prefetch opened' }
} catch { Write-Host "FAILURE: $($_.Exception.Message)" -ForegroundColor Red }
Pause-Step 4

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$dir = Join-Path $env:ProgramFiles 'MPLCheck'
New-Item -ItemType Directory -Path $dir -Force | Out-Null

function Test-Microsoft($path) {
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    $sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation'
}
function Open-Sysinternals($file, $label) {
    Write-Host "Launching $label..." -ForegroundColor Green
    try {
        $exe = Join-Path $dir $file
        if (-not ((Test-Path $exe) -and (Test-Microsoft $exe))) {
            Invoke-WebRequest "https://live.sysinternals.com/$file" -OutFile $exe -UseBasicParsing -ErrorAction Stop
        }
        if (-not (Test-Microsoft $exe)) { throw 'Signature check failed; not launching.' }
        Start-Process $exe
        Ok "$label opened"
    } catch { Write-Host "FAILURE: $($_.Exception.Message)" -ForegroundColor Red }
}

Step 4 'Process Explorer'
Open-Sysinternals 'procexp64.exe' 'Process Explorer'
Pause-Step 5

Step 5 'Last Activity Viewer'
Write-Host 'Launching Last Activity Viewer...' -ForegroundColor Green
try {
    $lav = Join-Path $dir 'LastActivityView.exe'
    if (-not (Test-Path $lav)) {
        $zip = Join-Path $dir 'lastactivityview.zip'
        Invoke-WebRequest 'https://www.nirsoft.net/utils/lastactivityview.zip' -OutFile $zip -UseBasicParsing -ErrorAction Stop
        Expand-Archive $zip -DestinationPath $dir -Force
    }
    Start-Process $lav -ErrorAction Stop
    Ok 'Last Activity Viewer opened.'
} catch { Write-Host "FAILURE: $($_.Exception.Message)" -ForegroundColor Red }
Pause-Step 6

Step 6 'WinObj Check'
Write-Host 'Must navigate to Sessions > 0 > DosDevices and expand each subfolder.' -ForegroundColor Yellow
Open-Sysinternals 'Winobj64.exe' 'WinObj'
Pause-Step 7

Step 7 'Autoruns'
Write-Host 'Wait for it to say Ready in bottom left before scrolling.' -ForegroundColor Yellow
Open-Sysinternals 'Autoruns64.exe' 'Autoruns'
Read-Host "`nPress Enter to finish" | Out-Null
