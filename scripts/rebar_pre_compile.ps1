$ErrorActionPreference = 'Stop'

$engineBin = Join-Path 'apps' (Join-Path 'wot_core' (Join-Path 'priv' (Join-Path 'bin' 'wot-engine.exe')))
if ((Test-Path $engineBin) -and ($env:WOT_REBUILD_NATIVE -ne '1')) {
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

$destDir = Join-Path 'apps' (Join-Path 'wot_core' (Join-Path 'priv' 'bin'))
New-Item -ItemType Directory -Force -Path $destDir | Out-Null
foreach ($b in @('wot-engine', 'wot-git', 'wot-node', 'wot-sandbox-exec', 'wot', 'wot-git-shim')) {
    Copy-Item (Join-Path 'native' (Join-Path 'target' (Join-Path 'release' "$b.exe"))) (Join-Path $destDir "$b.exe") -Force
}
