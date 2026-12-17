[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,

    [string]$SourceDir = (Join-Path (Get-Location) 'staging'),
    [string]$OutputDir = (Join-Path (Get-Location) 'dist\windows'),
    [string]$IsccPath = $env:ISCC_PATH
)

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$issPath = Join-Path $scriptDir 'netrust.iss'
if (-not (Test-Path -LiteralPath $issPath)) {
    throw "Inno Setup script was not found: $issPath"
}

$sourcePath = (Resolve-Path -LiteralPath $SourceDir).Path
foreach ($requiredFile in @('netrust.exe', 'wintun.dll', 'SPEC.md')) {
    $requiredPath = Join-Path $sourcePath $requiredFile
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "staging is missing ${requiredFile}: $sourcePath"
    }
    if ((Get-Item -LiteralPath $requiredPath).Length -le 0) {
        throw "staging file is empty: $requiredPath"
    }
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$outputPath = (Resolve-Path -LiteralPath $OutputDir).Path

function Find-Iscc {
    $candidates = @()
    if ($IsccPath) {
        $candidates += $IsccPath
    }
    $command = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($command) {
        $candidates += $command.Source
    }
    $programFilesX86 = ${env:ProgramFiles(x86)}
    if ($programFilesX86) {
        $candidates += (Join-Path $programFilesX86 'Inno Setup 6\ISCC.exe')
    }
    if ($env:ProgramFiles) {
        $candidates += (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
    }
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) {
            return $candidate
        }
    }
    return $null
}

$iscc = Find-Iscc
if (-not $iscc) {
    if (-not (Get-Command choco.exe -ErrorAction SilentlyContinue)) {
        throw 'ISCC.exe was not found and Chocolatey is unavailable to install Inno Setup.'
    }
    & choco.exe install innosetup --no-progress -y
    if ($LASTEXITCODE -ne 0) {
        throw "choco install innosetup failed with exit code $LASTEXITCODE"
    }
    $iscc = Find-Iscc
}
if (-not $iscc) {
    throw 'ISCC.exe was not found after installing Inno Setup.'
}

& $iscc "/DAppVersion=$Version" "/DSourceDir=$sourcePath" "/DOutputDir=$outputPath" $issPath
if ($LASTEXITCODE -ne 0) {
    throw "ISCC failed with exit code $LASTEXITCODE"
}

$expected = Join-Path $outputPath "netrust-$Version-desktop-windows-x86_64-setup.exe"
if (-not (Test-Path -LiteralPath $expected)) {
    throw "Installer was not created: $expected"
}
$item = Get-Item -LiteralPath $expected
if ($item.Length -le 0) {
    throw "Installer is empty: $expected"
}
Write-Host "Built $($item.FullName) ($($item.Length) bytes)"
