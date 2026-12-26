#Requires -Version 5.1
# Time everyday `wot` commands on several volumes and print a Markdown table (DECISIONS.md Q12).
# Times include process start. They are reported, never used as a pass/fail limit.
param(
    [Parameter(Mandatory = $true)][string]$WotBin,
    # `label=path` pairs, for example `NTFS=N:\`, `ReFS=R:\`.
    [Parameter(Mandatory = $true)][string[]]$Volume,
    [int]$Files = 2000,
    [int]$Runs = 15
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$env:WOT_USER_ID = "volume-timing"
$env:WOT_USER_NAME = "Volume Timing"
$env:WOT_USER_EMAIL = "volume-timing@example.com"

# Run `$Body` `$Count` times, with `$Before` outside the timed part. Returns sorted milliseconds.
function Measure-Runs([int]$Count, [scriptblock]$Before, [scriptblock]$Body) {
    $times = foreach ($i in 1..$Count) {
        & $Before $i | Out-Null
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        & $Body $i | Out-Null
        $sw.Stop()
        if ($LASTEXITCODE -ne 0) { throw "command failed with exit code $LASTEXITCODE`: $Body" }
        $sw.Elapsed.TotalMilliseconds
    }
    return @($times | Sort-Object)
}

function Format-Times([double[]]$Sorted) {
    if ($Sorted.Count -eq 1) { return "{0:N0} ms" -f $Sorted[0] }
    $median = $Sorted[[int][Math]::Floor(($Sorted.Count - 1) / 2)]
    return "{0:N0} / {1:N0} ms" -f $median, $Sorted[-1]
}

$rows = [ordered]@{}
$labels = @()
foreach ($entry in $Volume) {
    $label, $root = $entry -split "=", 2
    $labels += $label
    $runId = [System.Guid]::NewGuid().ToString("N").Substring(0, 8)
    $base = Join-Path $root "wot-timing-$runId"
    New-Item -ItemType Directory -Path $base | Out-Null
    try {
        $env:WOT_STATE_DIR = Join-Path $base "state"
        $ws = Join-Path $base "ws"
        & $WotBin open --plain $ws | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "wot open failed on $label" }
        $created = 0
        $d = 0
        while ($created -lt $Files) {
            $dir = Join-Path $ws "dir$d"
            New-Item -ItemType Directory -Path $dir | Out-Null
            $batch = [Math]::Min(100, $Files - $created)
            for ($f = 0; $f -lt $batch; $f++) {
                [System.IO.File]::WriteAllText((Join-Path $dir "f$f.txt"), "file $d/$f`n" * 40)
                $created++
            }
            $d++
        }
        Push-Location $ws
        try {
            $edit = { param($i) [System.IO.File]::WriteAllText((Join-Path $ws "dir0\f0.txt"), "edit $i`n") }
            $none = { }
            $results = [ordered]@{
                "First ``wot st`` ($Files new files)" = Measure-Runs 1 $none { & $WotBin st }
                "``wot st``, nothing changed"         = Measure-Runs $Runs $none { & $WotBin st }
                "``wot st``, one file edited"         = Measure-Runs $Runs $edit { & $WotBin st }
                "``wot diff``, one file edited"       = Measure-Runs $Runs $edit { & $WotBin diff }
                "``wot graph``"                       = Measure-Runs $Runs $none { & $WotBin graph }
            }
        } finally {
            Pop-Location
        }
        foreach ($name in $results.Keys) {
            if (-not $rows.Contains($name)) { $rows[$name] = @() }
            $rows[$name] += Format-Times $results[$name]
        }
    } finally {
        Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Output "| ``wot`` command (median / slowest of $Runs) | $($labels -join ' | ') |"
Write-Output "|---$('|---' * $labels.Count)|"
foreach ($name in $rows.Keys) {
    Write-Output "| $name | $($rows[$name] -join ' | ') |"
}
