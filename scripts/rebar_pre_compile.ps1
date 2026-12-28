$ErrorActionPreference = 'Stop'

function Copy-AtomicBinary([string]$SourcePath, [string]$DestPath) {
    $parentDir = Split-Path -Parent $DestPath
    $leafName = Split-Path -Leaf $DestPath
    Get-ChildItem -LiteralPath $parentDir -Filter "$leafName.*.old" -File -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
    }

    $tag = [System.Guid]::NewGuid().ToString('N')
    $tmpPath = "$DestPath.$tag.tmp.exe"
    $resolvedTmp = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($tmpPath)
    $resolvedDest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DestPath)
    try {
        Copy-Item -LiteralPath $SourcePath -Destination $tmpPath -Force
        if (-not (Test-Path -LiteralPath $DestPath -PathType Leaf)) {
            Move-Item -LiteralPath $tmpPath -Destination $DestPath -Force
        } else {
            try {
                [System.IO.File]::Replace($resolvedTmp, $resolvedDest, $null)
            } catch {
                $oldPath = "$DestPath.$tag.old"
                $movedAside = $false
                if (Test-Path -LiteralPath $DestPath -PathType Leaf) {
                    Move-Item -LiteralPath $DestPath -Destination $oldPath -Force
                    $movedAside = $true
                }
                try {
                    Move-Item -LiteralPath $tmpPath -Destination $DestPath -Force
                } catch {
                    if ($movedAside -and (-not (Test-Path -LiteralPath $DestPath -PathType Leaf)) -and (Test-Path -LiteralPath $oldPath -PathType Leaf)) {
                        Move-Item -LiteralPath $oldPath -Destination $DestPath -Force -ErrorAction SilentlyContinue
                    }
                    throw
                }
                if ($movedAside) {
                    Remove-Item -LiteralPath $oldPath -Force -ErrorAction SilentlyContinue
                }
            }
        }
    } finally {
        if (Test-Path -LiteralPath $tmpPath -PathType Leaf) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
    }
}

# Only server-side port binaries belong in apps/wot_core/priv/bin for rebar3 compile / release.
$bins = @('wot-engine', 'wot-git')
$destDir = Join-Path 'apps' (Join-Path 'wot_core' (Join-Path 'priv' 'bin'))
$missing = @($bins | Where-Object { -not (Test-Path -LiteralPath (Join-Path $destDir "$_.exe") -PathType Leaf) })
if (($missing.Count -eq 0) -and ($env:WOT_REBUILD_NATIVE -ne '1')) {
    exit 0
}

Push-Location 'native'
try {
    & cargo build --release -p wot_engine -p wot_git
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
} finally {
    Pop-Location
}

New-Item -ItemType Directory -Force -Path $destDir | Out-Null
# Cargo ran inside `native\`, so a relative CARGO_TARGET_DIR is relative to that directory.
$targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
if (-not [System.IO.Path]::IsPathRooted($targetDir)) {
    $targetDir = Join-Path 'native' $targetDir
}
foreach ($b in $bins) {
    $src = Join-Path $targetDir (Join-Path 'release' "$b.exe")
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
        throw "Expected compiled binary missing: $src"
    }
    Copy-AtomicBinary $src (Join-Path $destDir "$b.exe")
}
