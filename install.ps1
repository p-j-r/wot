#Requires -Version 5.1
<#
.SYNOPSIS
    Client-only installer for Project Wot (`wot.exe` and `wot-git-shim.exe`) on Windows.
.DESCRIPTION
    Downloads a prebuilt `wot-client` release ZIP archive (or installs from `-FromArchive`),
    verifies SHA-256 checksums, and installs `wot.exe`, `wot-git-shim.exe`, PowerShell completions,
    and sample workstation config without requiring git clone, Rust, Erlang/OTP, or server binaries.
#>
[CmdletBinding()]
param(
    [string]$Version = $env:WOT_VERSION,
    [string]$Prefix = $env:WOT_PREFIX,
    [string]$Repo = $(if ($env:WOT_REPO) { $env:WOT_REPO } else { "p-j-r/wot" }),
    [string]$FromArchive = "",
    [switch]$NoCompletions,
    [switch]$NoPath,
    [switch]$DryRun,
    [switch]$Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Help) {
    @"
Usage: install.ps1 [OPTIONS]

Install the Wot client CLI (wot.exe, wot-git-shim.exe) and PowerShell completions on Windows.

Options:
  -Version <tag>        Release version or tag to install (default: latest; env: WOT_VERSION)
  -Prefix <dir>         Installation root (default: %LOCALAPPDATA%\wot; env: WOT_PREFIX)
  -Repo <owner/name>    GitHub repository slug (default: p-j-r/wot; env: WOT_REPO)
  -FromArchive <path>   Install offline from a local wot-client-*.zip archive
                        (verifies <path>.sha256 if present alongside the archive)
  -NoCompletions        Skip installing PowerShell completion script (completions\wot.ps1)
  -NoPath               Do not add <Prefix>\bin to the user PATH
  -DryRun               Show resolved target, URLs, and install paths without modifying disk
  -Help                 Show this help message and exit
"@
    exit 0
}

function Fail([string]$Message) {
    [Console]::Error.WriteLine("error: $Message")
    exit 1
}

function Resolve-Target {
    $arch = $env:PROCESSOR_ARCHITECTURE
    $arch6432 = $env:PROCESSOR_ARCHITEW6432
    if ($arch -eq "ARM64" -or $arch6432 -eq "ARM64") {
        Write-Warning "Detected ARM64 Windows; installing x86_64-pc-windows-msvc client binaries (runs via Windows x64 emulation)."
    }
    return "x86_64-pc-windows-msvc"
}

function Resolve-LatestTag([string]$RepoSlug) {
    $apiUrl = "https://api.github.com/repos/$RepoSlug/releases/latest"
    try {
        $resp = Invoke-RestMethod -Uri $apiUrl -Headers @{ "Accept" = "application/vnd.github+json"; "User-Agent" = "wot-installer" }
    } catch {
        Fail "Failed to query latest release from $apiUrl (try -Version <tag> or -FromArchive): $_"
    }
    if (-not ($resp.PSObject.Properties['tag_name']) -or -not $resp.tag_name) {
        Fail "Could not determine latest release tag from $apiUrl."
    }
    return [string]$resp.tag_name
}

function Verify-Sha256([string]$ArchivePath, [string]$ShaPath) {
    if (-not (Test-Path -LiteralPath $ShaPath -PathType Leaf)) {
        Fail "Missing checksum file: $ShaPath"
    }
    $raw = (Get-Content -LiteralPath $ShaPath -Raw).Trim()
    if (-not $raw) {
        Fail "Empty checksum file: $ShaPath"
    }
    $firstToken = ($raw -split '\s+')[0].ToLowerInvariant()
    if ($firstToken -notmatch '^[0-9a-f]{64}$') {
        Fail "Invalid SHA-256 checksum format in $ShaPath"
    }
    $actual = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $firstToken) {
        Fail "SHA-256 checksum mismatch for $ArchivePath (expected $firstToken, got $actual)"
    }
    Write-Output "Verified SHA-256 checksum: $actual"
}

function Find-ArchiveRoot([string]$ExtractDir) {
    if (Test-Path -LiteralPath (Join-Path $ExtractDir "bin\wot.exe") -PathType Leaf) {
        return $ExtractDir
    }
    foreach ($dir in Get-ChildItem -LiteralPath $ExtractDir -Directory) {
        if (Test-Path -LiteralPath (Join-Path $dir.FullName "bin\wot.exe") -PathType Leaf) {
            return $dir.FullName
        }
    }
    return $null
}

function Ensure-UserPath([string]$BinDir) {
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @()
    if ($current) {
        $parts = @($current -split ';' | Where-Object { $_ -and $_.Trim().Length -gt 0 })
    }
    $normTarget = $BinDir.Trim().TrimEnd('\').ToLowerInvariant()
    foreach ($p in $parts) {
        if ($p.Trim().TrimEnd('\').ToLowerInvariant() -eq $normTarget) {
            return $false
        }
    }
    $newPath = if ($parts.Count -gt 0) { ($parts + $BinDir) -join ';' } else { $BinDir }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    $sessionParts = if ($env:Path) { $env:Path -split ';' } else { @() }
    $sessionMatches = @($sessionParts | Where-Object { $_ -and $_.Trim().TrimEnd('\').ToLowerInvariant() -eq $normTarget })
    if ($sessionMatches.Count -eq 0) {
        $env:Path = if ($env:Path) { "$BinDir;$env:Path" } else { $BinDir }
    }
    return $true
}

if (-not $Prefix -or $Prefix.Trim().Length -eq 0) {
    $localApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME "AppData\Local" }
    $Prefix = Join-Path $localApp "wot"
}

$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wot-install-" + [System.Guid]::NewGuid().ToString("N"))

try {
    if ($FromArchive -and $FromArchive.Trim().Length -gt 0) {
        if (-not (Test-Path -LiteralPath $FromArchive -PathType Leaf)) {
            Fail "Archive not found: $FromArchive"
        }
        $shaSidecar = "$FromArchive.sha256"
        if (Test-Path -LiteralPath $shaSidecar -PathType Leaf) {
            if (-not $DryRun) {
                Verify-Sha256 $FromArchive $shaSidecar
            } else {
                Write-Output "[dry-run] Would verify SHA-256 checksum from $shaSidecar"
            }
        } else {
            Write-Warning "No $shaSidecar found alongside local archive; skipping checksum verification."
        }
        $archiveToInstall = $FromArchive
    } else {
        $target = Resolve-Target
        if (-not $Version -or $Version.Trim().Length -eq 0) {
            $Version = Resolve-LatestTag $Repo
        }
        if ($Version.StartsWith("v")) {
            $tag = $Version
            $ver = $Version.Substring(1)
        } else {
            $tag = "v$Version"
            $ver = $Version
        }
        $archiveName = "wot-client-$ver-$target.zip"
        $baseUrl = "https://github.com/$Repo/releases/download/$tag"
        $archiveUrl = "$baseUrl/$archiveName"
        $shaUrl = "$archiveUrl.sha256"

        if ($DryRun) {
            Write-Output "[dry-run] Target:      $target"
            Write-Output "[dry-run] Release tag: $tag (version $ver)"
            Write-Output "[dry-run] Archive URL: $archiveUrl"
            Write-Output "[dry-run] SHA-256 URL: $shaUrl"
            Write-Output "[dry-run] Prefix:      $Prefix"
            Write-Output "[dry-run] Binaries:    $(Join-Path $Prefix 'bin\wot.exe'), $(Join-Path $Prefix 'bin\wot-git-shim.exe')"
            if (-not $NoCompletions) {
                Write-Output "[dry-run] Completions: $(Join-Path $Prefix 'completions\wot.ps1')"
            } else {
                Write-Output "[dry-run] Completions: skipped (-NoCompletions)"
            }
            if (-not $NoPath) {
                Write-Output "[dry-run] PATH update: would add $(Join-Path $Prefix 'bin') to User PATH"
            }
            exit 0
        }

        New-Item -ItemType Directory -Force -Path $workDir | Out-Null
        $archiveToInstall = Join-Path $workDir $archiveName
        $shaFile = Join-Path $workDir "$archiveName.sha256"
        Write-Output "Downloading $archiveUrl"
        try {
            Invoke-WebRequest -Uri $archiveUrl -OutFile $archiveToInstall -Headers @{ "User-Agent" = "wot-installer" }
            Invoke-WebRequest -Uri $shaUrl -OutFile $shaFile -Headers @{ "User-Agent" = "wot-installer" }
        } catch {
            Fail "Prebuilt release archive unavailable at $archiveUrl. Install from source with: cargo install --git https://github.com/$Repo wot_cli ($_)"
        }
        Verify-Sha256 $archiveToInstall $shaFile
    }

    if ($DryRun) {
        Write-Output "[dry-run] Would extract $archiveToInstall -> $Prefix"
        Write-Output "[dry-run] Would install $(Join-Path $Prefix 'bin\wot.exe') and $(Join-Path $Prefix 'bin\wot-git-shim.exe')"
        if (-not $NoCompletions) {
            Write-Output "[dry-run] Would install completions -> $(Join-Path $Prefix 'completions\wot.ps1')"
        }
        exit 0
    }

    $extractDir = Join-Path $workDir "extract"
    New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
    Expand-Archive -LiteralPath $archiveToInstall -DestinationPath $extractDir -Force

    $rootDir = Find-ArchiveRoot $extractDir
    if (-not $rootDir) {
        Fail "Could not find bin\wot.exe inside $archiveToInstall"
    }
    $srcWot = Join-Path $rootDir "bin\wot.exe"
    $srcShim = Join-Path $rootDir "bin\wot-git-shim.exe"
    if (-not (Test-Path -LiteralPath $srcShim -PathType Leaf)) {
        Fail "Archive is missing bin\wot-git-shim.exe"
    }

    $binDir = Join-Path $Prefix "bin"
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    Copy-Item -LiteralPath $srcWot -Destination (Join-Path $binDir "wot.exe") -Force
    Copy-Item -LiteralPath $srcShim -Destination (Join-Path $binDir "wot-git-shim.exe") -Force
    Write-Output "Installed wot.exe and wot-git-shim.exe to $binDir"

    if (-not $NoCompletions) {
        $srcPs1 = Join-Path $rootDir "completions\wot.ps1"
        $compDir = Join-Path $Prefix "completions"
        $destPs1 = Join-Path $compDir "wot.ps1"
        New-Item -ItemType Directory -Force -Path $compDir | Out-Null
        if (Test-Path -LiteralPath $srcPs1 -PathType Leaf) {
            Copy-Item -LiteralPath $srcPs1 -Destination $destPs1 -Force
        } else {
            & (Join-Path $binDir "wot.exe") completions powershell | Set-Content -LiteralPath $destPs1 -Encoding UTF8
        }
        Write-Output "Installed PowerShell completions to $destPs1"
    }

    $srcExample = Join-Path $rootDir "config\workstation.toml.example"
    if (Test-Path -LiteralPath $srcExample -PathType Leaf) {
        $cfgOutDir = Join-Path $Prefix "config"
        New-Item -ItemType Directory -Force -Path $cfgOutDir | Out-Null
        Copy-Item -LiteralPath $srcExample -Destination (Join-Path $cfgOutDir "workstation.toml.example") -Force
    }

    if (-not $NoPath) {
        if (Ensure-UserPath $binDir) {
            Write-Output "Added $binDir to your User PATH (open a new shell for existing terminals to see it)."
        }
    }

    Write-Output "Enable PowerShell completions in `$PROFILE: . `"$(Join-Path $Prefix 'completions\wot.ps1')`""
    Write-Output "Run 'wot --help' or 'cd <your-project>; wot open --plain .' to get started."
} finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
