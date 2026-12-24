$ErrorActionPreference = 'Stop'

$bins = @('wot-engine', 'wot-git', 'wot-node', 'wot-sandbox-exec', 'wot', 'wot-git-shim')
$destDir = Join-Path 'apps' (Join-Path 'wot_core' (Join-Path 'priv' 'bin'))
$missing = @($bins | Where-Object { -not (Test-Path (Join-Path $destDir "$_.exe")) })
if (($missing.Count -eq 0) -and ($env:WOT_REBUILD_NATIVE -ne '1')) {
    exit 0
}

Push-Location 'native'
try {
    & cargo build --release --bins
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
    if (-not (Test-Path $src)) {
        throw "Expected compiled binary missing: $src"
    }
    Copy-Item $src (Join-Path $destDir "$b.exe") -Force
}
