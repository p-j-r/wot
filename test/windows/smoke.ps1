#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

# Cargo resolves a relative CARGO_TARGET_DIR against `native\`, where the build runs.
$TargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "target" }
if (-not [System.IO.Path]::IsPathRooted($TargetDir)) {
    $TargetDir = Join-Path (Join-Path $RepoRoot "native") $TargetDir
}

function Resolve-Bin([string]$Name) {
    $privBin = Join-Path $RepoRoot "apps\wot_core\priv\bin\$Name.exe"
    $relBin = Join-Path $TargetDir "release\$Name.exe"
    $dbgBin = Join-Path $TargetDir "debug\$Name.exe"
    $candidates = if ($env:WOT_USE_PRIV_BIN -eq "1") {
        @($privBin, $relBin, $dbgBin)
    } else {
        @($relBin, $privBin, $dbgBin)
    }
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c -PathType Leaf) {
            return $c
        }
    }
    throw "Required Windows binary '$Name.exe' not found in $TargetDir\{release,debug} or apps/wot_core/priv/bin."
}

$WotBin = Resolve-Bin "wot"
$ShimBin = Resolve-Bin "wot-git-shim"
$Scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("wot-win-smoke-" + [System.Guid]::NewGuid().ToString("N"))

Write-Output "Using wot:          $WotBin"
Write-Output "Using wot-git-shim: $ShimBin"
Write-Output "Scratch workspace:  $Scratch"

try {
    New-Item -ItemType Directory -Force -Path $Scratch | Out-Null
    $StateDir = Join-Path $Scratch "state"
    $env:WOT_STATE_DIR = $StateDir
    $env:WOT_USER_ID = "win-smoke"
    $env:WOT_USER_NAME = "Windows Smoke"
    $env:WOT_USER_EMAIL = "win-smoke@example.com"

    # 1. Version, byte-identical --help vs -h, schema, and PowerShell completions
    $verOut = & $WotBin --version
    if ($LASTEXITCODE -ne 0 -or ($verOut -notmatch '^wot ')) {
        throw "wot --version failed (exit=$LASTEXITCODE): $verOut"
    }

    $helpText = (& $WotBin --help | Out-String)
    $hText = (& $WotBin -h | Out-String)
    if ($helpText -ne $hText) {
        throw "wot --help and wot -h output differed!"
    }

    $schemaJson = (& $WotBin schema --json | Out-String | ConvertFrom-Json)
    if ($schemaJson.schema_version -ne 1 -or $schemaJson.tool -ne "wot") {
        throw "Unexpected wot schema payload"
    }

    $psComp = (& $WotBin completions powershell | Out-String)
    if (-not $psComp -or -not $psComp.Contains("wot")) {
        throw "wot completions powershell output invalid"
    }

    # 2. Standalone --plain workspace, Windows backslash normalization, stack ops, undo/redo, recover, verify, bundles
    $WsParent = Join-Path $Scratch "work"
    New-Item -ItemType Directory -Force -Path $WsParent | Out-Null
    Push-Location $WsParent
    try {
        & $WotBin open --plain demo
        if ($LASTEXITCODE -ne 0) { throw "wot open --plain demo failed" }
        $WsDir = Join-Path $WsParent "demo"
        Set-Location $WsDir

        if (Test-Path -LiteralPath ".git") {
            throw ".git must never exist in a Wot workspace"
        }
        if (-not (Test-Path -LiteralPath ".wot-ws\workspace.toml")) {
            throw "missing .wot-ws\workspace.toml"
        }

        New-Item -ItemType Directory -Force -Path "src" | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $WsDir "src\lib.rs"), "pub fn win_ok() -> u32 { 1 }`n")

        $stObj = (& $WotBin --json st | Out-String | ConvertFrom-Json)
        if (-not ($stObj.files | Where-Object { $_.path -eq "src/lib.rs" })) {
            throw "src/lib.rs missing from wot --json st"
        }

        & $WotBin desc -m "feat: add win_ok helper"
        if ($LASTEXITCODE -ne 0) { throw "wot desc failed" }

        & $WotBin start -m "feat: second stacked change"
        if ($LASTEXITCODE -ne 0) { throw "wot start failed" }

        [System.IO.File]::WriteAllText((Join-Path $WsDir "src\lib.rs"), "pub fn win_ok() -> u32 { 2 }`n")

        # Exercise backslash path normalization on Windows (`.\src\lib.rs`)
        $diffOut = (& $WotBin diff --path .\src\lib.rs | Out-String)
        if ($LASTEXITCODE -ne 0 -or -not $diffOut.Contains("win_ok")) {
            throw "wot diff --path .\src\lib.rs failed: $diffOut"
        }

        & $WotBin graph | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "wot graph failed" }

        & $WotBin undo --dry-run | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "wot undo --dry-run failed" }

        & $WotBin undo
        if ($LASTEXITCODE -ne 0) { throw "wot undo failed" }

        & $WotBin redo
        if ($LASTEXITCODE -ne 0) { throw "wot redo failed" }

        & $WotBin recover --list | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "wot recover --list failed" }

        & $WotBin verify --local | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "wot verify --local failed" }

        $bundlePath = Join-Path $Scratch "demo.wotbundle"
        & $WotBin bundle create "@" -o $bundlePath
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $bundlePath)) {
            throw "wot bundle create failed"
        }
        & $WotBin bundle import $bundlePath
        if ($LASTEXITCODE -ne 0) { throw "wot bundle import failed" }

        # 3. Read-only wot-git-shim inside Wot workspace; mutating git command must fail with exit 1
        & $WotBin st | Out-Null
        $shimRev = (& $ShimBin rev-parse HEAD | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or $shimRev.Length -ne 40) {
            throw "wot-git-shim rev-parse HEAD failed (exit=$LASTEXITCODE, out=$shimRev)"
        }
        $ErrorActionPreference = "Continue"
        & $ShimBin commit -m "forbidden" 2>$null | Out-Null
        $mutCode = $LASTEXITCODE
        $ErrorActionPreference = "Stop"
        if ($mutCode -ne 1) {
            throw "expected wot-git-shim commit to exit 1, got $mutCode"
        }
    } finally {
        Pop-Location
    }

    # 4. Offline archive test for install.ps1
    $StageRoot = Join-Path $Scratch "pkg\wot-client-smoke-x86_64-pc-windows-msvc"
    New-Item -ItemType Directory -Force -Path (Join-Path $StageRoot "bin"), (Join-Path $StageRoot "completions"), (Join-Path $StageRoot "config") | Out-Null
    Copy-Item -LiteralPath $WotBin -Destination (Join-Path $StageRoot "bin\wot.exe") -Force
    Copy-Item -LiteralPath $ShimBin -Destination (Join-Path $StageRoot "bin\wot-git-shim.exe") -Force
    [System.IO.File]::WriteAllText((Join-Path $StageRoot "completions\wot.ps1"), $psComp, [System.Text.UTF8Encoding]::new($false))
    Copy-Item -LiteralPath (Join-Path $RepoRoot "config\workstation.toml.example") -Destination (Join-Path $StageRoot "config\workstation.toml.example") -Force

    $ZipPath = Join-Path $Scratch "wot-client-smoke-x86_64-pc-windows-msvc.zip"
    Compress-Archive -Path $StageRoot -DestinationPath $ZipPath -Force
    $Hash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $ZipName = Split-Path -Leaf $ZipPath
    [System.IO.File]::WriteAllText("$ZipPath.sha256", "$Hash  $ZipName`n", [System.Text.UTF8Encoding]::new($false))

    $PrefixDir = Join-Path $Scratch "installed-client"
    $Installer = Join-Path $RepoRoot "install.ps1"

    & $Installer -FromArchive $ZipPath -Prefix $PrefixDir -NoPath -DryRun | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "install.ps1 -DryRun failed" }

    $instOut = (& $Installer -FromArchive $ZipPath -Prefix $PrefixDir -NoPath | Out-String)
    if ($LASTEXITCODE -ne 0 -or -not $instOut.Contains("Verified SHA-256 checksum")) {
        throw "install.ps1 real archive install failed: $instOut"
    }
    $InstWot = Join-Path $PrefixDir "bin\wot.exe"
    $InstShim = Join-Path $PrefixDir "bin\wot-git-shim.exe"
    $InstPs1 = Join-Path $PrefixDir "completions\wot.ps1"
    if (-not (Test-Path -LiteralPath $InstWot) -or -not (Test-Path -LiteralPath $InstShim) -or -not (Test-Path -LiteralPath $InstPs1)) {
        throw "Installed files missing under $PrefixDir"
    }
    & $InstWot --version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Installed wot.exe --version failed" }
    & $InstShim --version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Installed wot-git-shim.exe --version failed" }

    # Verify atomic rename-aside upgrade while wot.exe is held open with FILE_SHARE_READ | FILE_SHARE_DELETE
    # (simulating a running background `wot.exe _daemon` on Windows).
    $lockStream = [System.IO.File]::Open(
        $InstWot,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        ([System.IO.FileShare]::Read -bor [System.IO.FileShare]::Delete)
    )
    try {
        & $Installer -FromArchive $ZipPath -Prefix $PrefixDir -NoPath | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "install.ps1 atomic upgrade failed while wot.exe handle was open (exit=$LASTEXITCODE)"
        }
        & $InstWot --version | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Upgraded wot.exe --version failed while previous handle remained open" }
    } finally {
        $lockStream.Dispose()
    }

    # 5. Single-entry User PATH under Set-StrictMode -Version Latest (PS 5.1 + pwsh)
    $origUserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $origProcPath = $env:Path
    try {
        $existingSingle = Join-Path $Scratch "single-existing-bin"
        $PrefixWithPath = Join-Path $Scratch "installed-with-path"
        $expectedBin = Join-Path $PrefixWithPath "bin"

        # Case A: Current shell (pwsh)
        [Environment]::SetEnvironmentVariable("Path", $existingSingle, "User")
        & $Installer -FromArchive $ZipPath -Prefix $PrefixWithPath | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "install.ps1 with single-entry User PATH failed ($LASTEXITCODE)" }
        $updatedUserPath = [Environment]::GetEnvironmentVariable("Path", "User")
        if ($updatedUserPath -ne "$existingSingle;$expectedBin") {
            throw "Expected User PATH '$existingSingle;$expectedBin', got '$updatedUserPath'"
        }

        # Case B: Windows PowerShell 5.1 if installed (regression guard for DI-01 StrictMode array unwrapping)
        $ps51 = Get-Command "powershell.exe" -ErrorAction SilentlyContinue
        if ($ps51) {
            $PrefixPs51 = Join-Path $Scratch "installed-ps51"
            $expectedPs51Bin = Join-Path $PrefixPs51 "bin"
            [Environment]::SetEnvironmentVariable("Path", $existingSingle, "User")
            & $ps51.Source -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Installer -FromArchive $ZipPath -Prefix $PrefixPs51 | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "install.ps1 under PowerShell 5.1 failed ($LASTEXITCODE)" }
            $updatedPs51Path = [Environment]::GetEnvironmentVariable("Path", "User")
            if ($updatedPs51Path -ne "$existingSingle;$expectedPs51Bin") {
                throw "Expected PS 5.1 User PATH '$existingSingle;$expectedPs51Bin', got '$updatedPs51Path'"
            }
        }
    } finally {
        [Environment]::SetEnvironmentVariable("Path", $origUserPath, "User")
        $env:Path = $origProcPath
    }

    Write-Output "Windows smoke suite PASSED."
} finally {
    Remove-Item Env:WOT_STATE_DIR -ErrorAction SilentlyContinue
    Remove-Item Env:WOT_USER_ID -ErrorAction SilentlyContinue
    Remove-Item Env:WOT_USER_NAME -ErrorAction SilentlyContinue
    Remove-Item Env:WOT_USER_EMAIL -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $Scratch) {
        Remove-Item -LiteralPath $Scratch -Recurse -Force -ErrorAction SilentlyContinue
    }
}
