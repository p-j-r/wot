#Requires -Version 5.1
# Create a virtual disk with the given filesystem and print its root (for example `V:\`).
# Needs administrator rights and the Hyper-V PowerShell module, as on GitHub's Windows runners.
param(
    [Parameter(Mandatory = $true)][ValidateSet("NTFS", "ReFS")][string]$FileSystem,
    [Parameter(Mandatory = $true)][string]$VhdPath,
    [uint64]$SizeBytes = 60GB
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (Test-Path -LiteralPath $VhdPath) {
    throw "$VhdPath already exists; refusing to reuse it."
}
$disk = New-VHD -Path $VhdPath -SizeBytes $SizeBytes -Dynamic |
    Mount-VHD -Passthru |
    Initialize-Disk -PartitionStyle GPT -PassThru
$partition = $disk | New-Partition -AssignDriveLetter -UseMaximumSize
if ($FileSystem -eq "ReFS") {
    # A Dev Drive is ReFS with a reduced set of filesystem filters. Its minimum size is 50 GB.
    $partition | Format-Volume -DevDrive -Confirm:$false -Force | Out-Null
} else {
    $partition | Format-Volume -FileSystem NTFS -Confirm:$false -Force | Out-Null
}
$actual = (Get-Volume -DriveLetter $partition.DriveLetter).FileSystem
if ($actual -ne $FileSystem) {
    throw "Expected a $FileSystem volume, got $actual."
}
Write-Output "$($partition.DriveLetter):\"
