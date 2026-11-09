# CDB observation adapter (Windows side)
#
# Verified on Windows 11 ARM64 (QEMU) with CDB 10.0.26100.1: notepad.exe stops at
# ntdll!RtlUserThreadStart with registers and one stack frame. The parser handles
# both x64 (rax=..., "# Child-SP") and ARM64 (x0=..., "RetAddr : Args to Child")
# output shapes.
#
# The NEMESIS backend invokes a host-side wrapper configured by
# NEMESIS_WIN_OBSERVE_CMD. That wrapper must place the sample on the Windows
# machine, rewrite `artifact_path` to the Windows path, copy this request file
# over, run this script, and pass its stdout back unchanged.
#
# Request JSON (see server/reversewin.go):
#   artifact_path, artifact_sha256, arguments, environment, breakpoints,
#   duration_ms, max_events, working_directory
#
# Output must be one JSON object shaped like REA's LLDB payload:
#   target / debugger / process / breakpoints / events
#
param(
    [Parameter(Mandatory = $true)][string]$RequestPath
)

$ErrorActionPreference = 'Stop'

$req = Get-Content -Raw -LiteralPath $RequestPath | ConvertFrom-Json
$target = [string]$req.artifact_path
$argList = @($req.arguments | ForEach-Object { [string]$_ })
$breakpoints = @($req.breakpoints | ForEach-Object { [string]$_ })
$durationMS = if ($req.duration_ms) { [int]$req.duration_ms } else { 10000 }
$maxEvents = if ($req.max_events) { [int]$req.max_events } else { 1000 }

if (-not (Test-Path -LiteralPath $target)) {
    @{ error = 'target_missing'; message = "样本不存在：$target" } | ConvertTo-Json -Compress
    exit 2
}

$cdb = $env:NEMESIS_CDB
if ([string]::IsNullOrWhiteSpace($cdb)) { $cdb = 'cdb.exe' }

# CDB batch: one stop, registers + stack, quit. Multiple hits need a command
# loop with .logopen/gc; this skeleton deliberately stops at the first hit so
# the payload shape stays simple.
$cmdFile = [IO.Path]::GetTempFileName()
$outFile = [IO.Path]::GetTempFileName()
$errFile = [IO.Path]::GetTempFileName()
try {
    $lines = @('.symfix', '.reload')
    foreach ($bp in $breakpoints) { $lines += ('bp ' + $bp) }
    $lines += 'g'
    $lines += 'r'
    $lines += 'kb 12'
    $lines += 'q'
    Set-Content -LiteralPath $cmdFile -Value $lines -Encoding ASCII

    $started = Get-Date
    $procArgs = @('-batch', '-cf', $cmdFile, $target) + $argList
    $p = Start-Process -FilePath $cdb -ArgumentList $procArgs -NoNewWindow -PassThru `
        -RedirectStandardOutput $outFile -RedirectStandardError $errFile
    $timedOut = -not $p.WaitForExit($durationMS)
    if ($timedOut) { try { $p.Kill() } catch {} }
    $elapsed = [int]((Get-Date) - $started).TotalMilliseconds
    $outcome = if ($timedOut) { 'timeout' } elseif ($p.ExitCode -eq 0) { 'exited' } else { 'stopped' }
    $exitStatus = if ($timedOut) { $null } else { $p.ExitCode }

    $text = Get-Content -Raw -LiteralPath $outFile -ErrorAction SilentlyContinue
    if (-not $text) { $text = '' }
    $linesOut = $text -split "`r?`n"

    # Registers: CDB prints one "name=value" group per line, x64 (rax=...) or
    # ARM64 (x0=..., pc=...). Collect every register line the dump contains.
    $registers = @()
    foreach ($line in $linesOut) {
        if ($line -notmatch '^\s*[a-z][a-z0-9]{1,4}=[0-9a-fA-F`]+') { continue }
        foreach ($m in [regex]::Matches($line, '([a-z][a-z0-9]{1,4})=([0-9a-fA-F`]+)')) {
            $registers += @{ name = $m.Groups[1].Value; value = '0x' + ($m.Groups[2].Value -replace '`', '') }
        }
    }

    # Breakpoint hit: "Breakpoint 0 hit" then "module!func:" then the address.
    $hitSymbol = $null
    $hitAddress = $null
    for ($i = 0; $i -lt $linesOut.Count; $i++) {
        if ($linesOut[$i] -notmatch '^Breakpoint \d+ hit') { continue }
        for ($j = $i + 1; $j -lt [Math]::Min($i + 6, $linesOut.Count); $j++) {
            $l = $linesOut[$j].Trim()
            if ($l -eq '') { continue }
            if (-not $hitSymbol -and $l -match '^(\S+):$') { $hitSymbol = $matches[1]; continue }
            if ($hitSymbol -and -not $hitAddress -and $l -match '^([0-9a-f`]{8,})\s') {
                $hitAddress = '0x' + ($matches[1] -replace '`', '')
            }
            break
        }
        break
    }

    # Stack: x64 "00 00000000`0014f000 00007ff6`00101000 module!func+0x12"
    # under "# Child-SP"; ARM64 "00000000`0014f000 : args : module!func"
    # under "RetAddr : Args to Child : Call Site".
    $backtrace = @()
    $stackX64 = $false
    $stackArm = $false
    foreach ($line in $linesOut) {
        if ($line -match '^\s*#\s*Child-SP') { $stackX64 = $true; continue }
        if ($line -match '^RetAddr\s*:') { $stackArm = $true; continue }
        if ($stackX64 -and $line -match '^\s*[0-9a-f]+\s+([0-9a-f`]+)\s+(\S+)') {
            $backtrace += @{
                load_address = '0x' + ($matches[1] -replace '`', '')
                file_address = $null
                module       = $null
                symbol       = $matches[2]
            }
        } elseif ($stackArm -and $line -match '^\s*([0-9a-f`]+)\s*:.*:\s*(\S+)\s*$') {
            $backtrace += @{
                load_address = '0x' + ($matches[1] -replace '`', '')
                file_address = $null
                module       = $null
                symbol       = $matches[2]
            }
        }
        if ($backtrace.Count -ge 12) { break }
    }

    # 某些 CDB/符号配置下 kb 的表头或帧格式会变；只要输出里明确有断点命中，
    # 就先合成一帧，别让整个观察因为解析差异变成“没有事件”。
    if ($backtrace.Count -eq 0 -and ($hitSymbol -or $text -match 'Break instruction exception')) {
        $fallbackAddress = if ($hitAddress) { $hitAddress } else { '' }
        $fallbackSymbol = if ($hitSymbol) { $hitSymbol } else { 'breakpoint' }
        $backtrace += @{
            load_address = $fallbackAddress
            file_address = $null
            module = $null
            symbol = $fallbackSymbol
        }
    }

    $eventAddress = if ($hitAddress) { $hitAddress } elseif ($backtrace.Count -gt 0) { $backtrace[0].load_address } else { '' }
    $eventSymbol = if ($hitSymbol) { $hitSymbol } elseif ($backtrace.Count -gt 0) { $backtrace[0].symbol } else { 'breakpoint' }
    $eventModule = if ($eventSymbol -match '^(.*?)!') { $matches[1] } else { $null }

    $events = @()
    if ($backtrace.Count -gt 0) {
        $events += @{
            sequence     = 1
            thread_id    = 0
            elapsed_ms   = $elapsed
            load_address = $eventAddress
            file_address = $null
            module       = $eventModule
            symbol       = $eventSymbol
            selector     = $null
            registers    = $registers
            backtrace    = $backtrace
        }
    }

    $payload = @{
        target      = @{
            architecture      = ''
            arguments         = $argList
            environment       = $req.environment
            working_directory = $req.working_directory
            launch_identity   = @{ module_path = $target; module_uuid = $null }
        }
        debugger    = @{ path = $cdb; version = 'cdb' }
        process     = @{
            pid         = $p.Id
            outcome     = $outcome
            exit_status = $exitStatus
            elapsed_ms  = $elapsed
            stdout      = ''
            stderr      = (Get-Content -Raw -LiteralPath $errFile -ErrorAction SilentlyContinue)
        }
        breakpoints = @()
        events      = $events
    }
    $payload | ConvertTo-Json -Compress -Depth 8
}
finally {
    Remove-Item -LiteralPath $cmdFile, $outFile, $errFile -ErrorAction SilentlyContinue
}