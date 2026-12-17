param(
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$InstallerUrl,
    [Parameter(Mandatory)][string]$InstallerSha256,
    [Parameter(Mandatory)][string]$OutDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$PackageIdentifier = 'symonsCU.RustTaskStorage'
$HashUpper = $InstallerSha256.ToUpperInvariant()

$VersionManifest = @"
PackageIdentifier: $PackageIdentifier
PackageVersion: $Version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.6.0
"@

$InstallerManifest = @"
PackageIdentifier: $PackageIdentifier
PackageVersion: $Version
InstallerType: inno
Scope: user
InstallModes:
  - interactive
  - silent
  - silentWithProgress
UpgradeBehavior: install
Installers:
  - Architecture: x64
    Scope: user
    InstallerUrl: $InstallerUrl
    InstallerSha256: $HashUpper
  - Architecture: x64
    Scope: machine
    InstallerUrl: $InstallerUrl
    InstallerSha256: $HashUpper
ManifestType: installer
ManifestVersion: 1.6.0
"@

$LocaleManifest = @"
PackageIdentifier: $PackageIdentifier
PackageVersion: $Version
PackageLocale: en-US
Publisher: symonsCU
PublisherUrl: https://github.com/symonsCU/rust-task-storage
PublisherSupportUrl: https://github.com/symonsCU/rust-task-storage/issues
PackageName: rust-task-storage
PackageUrl: https://github.com/symonsCU/rust-task-storage
License: MIT
LicenseUrl: https://github.com/symonsCU/rust-task-storage/blob/main/LICENSE
ShortDescription: High-performance Windows disk space analyzer and process monitor.
Description: >-
  rust-task-storage is a native Windows desktop application and CLI (rts-cli)
  for fast NTFS and filesystem scanning, interactive treemap visualization,
  duplicate file detection, file lock inspection, and CPU/RAM culprit analysis.
Tags:
  - disk-usage
  - treemap
  - storage
  - process-monitor
  - windows
ManifestType: defaultLocale
ManifestVersion: 1.6.0
"@

Set-Content -Path (Join-Path $OutDir "$PackageIdentifier.yaml") -Value $VersionManifest -Encoding UTF8
Set-Content -Path (Join-Path $OutDir "$PackageIdentifier.installer.yaml") -Value $InstallerManifest -Encoding UTF8
Set-Content -Path (Join-Path $OutDir "$PackageIdentifier.locale.en-US.yaml") -Value $LocaleManifest -Encoding UTF8

Write-Host "Generated WinGet manifests in $OutDir for $PackageIdentifier v$Version"
