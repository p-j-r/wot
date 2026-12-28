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
    [switch]$NoManpages,
    [switch]$NoPath,
    [switch]$DryRun,
    [switch]$Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Help) {
    @"
Usage: install.ps1 [OPTIONS]

Install the Wot client CLI (wot.exe, wot-git-shim.exe), shell completions, and manpages on Windows.

Options:
  -Version <tag>        Release version or tag to install (default: latest; env: WOT_VERSION)
  -Prefix <dir>         Installation root (default: %LOCALAPPDATA%\wot; env: WOT_PREFIX)
  -Repo <owner/name>    GitHub repository slug (default: p-j-r/wot; env: WOT_REPO)
  -FromArchive <path>   Install offline from a local wot-client-*.zip archive
                        (verifies <path>.sha256 if present alongside the archive)
  -NoCompletions        Skip installing shell completion scripts (completions\*)
  -NoManpages           Skip installing roff manpages (share\man\man1\*.1)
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

# Stage to a sibling .tmp(.exe) file and atomically replace DestPath. If a background process
# (such as an auto-spawned `wot.exe _daemon`) holds an open image handle on DestPath, Windows
# blocks direct overwrite/ReplaceFileW but allows renaming the running .exe aside to `.old`
# before moving the newly staged `.tmp.exe` into place.
function Install-AtomicFile([string]$SourcePath, [string]$DestPath) {
    $parentDir = Split-Path -Parent $DestPath
    New-Item -ItemType Directory -Force -Path $parentDir | Out-Null
    $leafName = Split-Path -Leaf $DestPath

    Get-ChildItem -LiteralPath $parentDir -Filter "$leafName.*.old" -File -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
    }

    $tag = [System.Guid]::NewGuid().ToString("N")
    $tmpSuffix = if ($DestPath.EndsWith(".exe", [System.StringComparison]::OrdinalIgnoreCase)) { ".tmp.exe" } else { ".tmp" }
    $tmpPath = "$DestPath.$tag$tmpSuffix"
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
                Write-Output "[dry-run] Completions: $(Join-Path $Prefix 'completions')"
            } else {
                Write-Output "[dry-run] Completions: skipped (-NoCompletions)"
            }
            if (-not $NoManpages) {
                Write-Output "[dry-run] Manpages:    $(Join-Path $Prefix 'share\man\man1')"
            } else {
                Write-Output "[dry-run] Manpages:    skipped (-NoManpages)"
            }
            Write-Output "[dry-run] Config:      $(Join-Path $Prefix 'config\workstation.toml.example')"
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
            Write-Output "[dry-run] Would install completions -> $(Join-Path $Prefix 'completions')"
        }
        if (-not $NoManpages) {
            Write-Output "[dry-run] Would install manpages -> $(Join-Path $Prefix 'share\man\man1')"
        }
        Write-Output "[dry-run] Would install config template -> $(Join-Path $Prefix 'config\workstation.toml.example')"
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
    Install-AtomicFile $srcWot (Join-Path $binDir "wot.exe")
    Install-AtomicFile $srcShim (Join-Path $binDir "wot-git-shim.exe")
    Write-Output "Installed wot.exe and wot-git-shim.exe to $binDir"

    if (-not $NoCompletions) {
        $compDir = Join-Path $Prefix "completions"
        New-Item -ItemType Directory -Force -Path $compDir | Out-Null
        $srcPs1 = Join-Path $rootDir "completions\wot.ps1"
        $destPs1 = Join-Path $compDir "wot.ps1"
        if (Test-Path -LiteralPath $srcPs1 -PathType Leaf) {
            Install-AtomicFile $srcPs1 $destPs1
        } else {
            $genPs1 = Join-Path $workDir "wot.ps1"
            $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
            [System.IO.File]::WriteAllText($genPs1, (& (Join-Path $binDir "wot.exe") completions powershell | Out-String), $utf8NoBom)
            Install-AtomicFile $genPs1 $destPs1
        }
        foreach ($extraComp in @("wot.bash", "_wot", "wot.fish")) {
            $srcComp = Join-Path $rootDir (Join-Path "completions" $extraComp)
            if (Test-Path -LiteralPath $srcComp -PathType Leaf) {
                Install-AtomicFile $srcComp (Join-Path $compDir $extraComp)
            }
        }
        Write-Output "Installed completions to $compDir"
    }

    if (-not $NoManpages) {
        $srcManDir = Join-Path $rootDir "man\man1"
        if (Test-Path -LiteralPath $srcManDir -PathType Container) {
            $manFiles = @(Get-ChildItem -LiteralPath $srcManDir -Filter "*.1" -File)
            if ($manFiles.Count -gt 0) {
                $destManDir = Join-Path $Prefix "share\man\man1"
                New-Item -ItemType Directory -Force -Path $destManDir | Out-Null
                foreach ($mf in $manFiles) {
                    Install-AtomicFile $mf.FullName (Join-Path $destManDir $mf.Name)
                }
                Write-Output "Installed $($manFiles.Count) manpage(s) to $destManDir"
            }
        }
    }

    $srcExample = Join-Path $rootDir "config\workstation.toml.example"
    if (Test-Path -LiteralPath $srcExample -PathType Leaf) {
        $cfgOutDir = Join-Path $Prefix "config"
        Install-AtomicFile $srcExample (Join-Path $cfgOutDir "workstation.toml.example")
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
