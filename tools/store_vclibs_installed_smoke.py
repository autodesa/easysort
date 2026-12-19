#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Record and verify the installed-MSIX NumPy/VCLibs smoke test.

The development certificate used by CI is deliberately not a release
certificate.  This module never creates a certificate, signs a package, or
publishes an artifact.  Its ``record`` CLI owns the live Windows Appx query,
package-context launch, and log creation, then binds that execution transcript
to the exact worker, Store transform, Microsoft framework, and workflow run.
Later offline verification proves transcript consistency; it is not an
independent attestation that the historical installation occurred.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Callable
from xml.etree import ElementTree

try:
    from tools import prepare_store_vclibs
    from tools import sign_msix
except ImportError:  # Direct execution from the tools directory.
    import prepare_store_vclibs  # type: ignore[no-redef]
    import sign_msix  # type: ignore[no-redef]


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY = PROJECT_ROOT / 'release' / 'windows_numpy_toolchain.json'
DEFAULT_TRUSTED_SOURCE_MANIFEST = (
    PROJECT_ROOT / 'release' / 'third_party_sources.json')
BLOCKER_ID = 'numpy-toolchain-runtime-review-incomplete'
ATTACHMENT_DIR_NAME = 'vclibs-installed-smoke'
EVIDENCE_NAME = 'INSTALLED-MSIX-VCLIBS-SMOKE.json'
LOG_NAME = 'installed-msix-vclibs-smoke.log'
MICROSOFT_PUBLISHER_ID = '8wekyb3d8bbwe'
FOUNDATION_NAMESPACE = (
    'http://schemas.microsoft.com/appx/manifest/foundation/windows10')
APPLICATION_ID = 'EasySort'
LAUNCH_METHOD = 'Invoke-CommandInDesktopPackage'
EXIT_CAPTURE_METHOD = 'powershell-wrapper-process-exit-record'
SMOKE_ARGUMENTS = [
    '--numpy-vclibs-smoke-test',
    '--require-store-framework',
]
HEX_SHA256 = re.compile(r'[0-9a-f]{64}')
HEX_THUMBPRINT = re.compile(r'[0-9A-F]{40}')
SOURCE_COMMIT = re.compile(r'[0-9a-f]{40}')
REPOSITORY = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+')
ANSI_CSI_ESCAPE = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')

LIVE_CAPTURE_METHOD = 'windows-appx-live-query-and-package-context-launch'
LIVE_CAPTURE_TIMEOUT_SECONDS = 300
DEVELOPMENT_SIGNATURE_TIMEOUT_SECONDS = 300
DEVELOPMENT_UNTRUSTED_ROOT_ERROR = (
    'SignTool Error: A certificate chain processed, but terminated in a root '
    'certificate which is not trusted by the trust provider.')
DEVELOPMENT_SIGNATURE_POLICY = (
    'exact-ephemeral-certificate-signtool-integrity-only')
DEVELOPMENT_TRUST_RESULT = 'expected-untrusted-self-signed-root'
DEVELOPMENT_REGISTRATION_MODE = 'developer-mode-loose-registration'
DEVELOPMENT_REGISTRATION_SOURCE = (
    'roundtrip-verified-unpacked-unsigned-msix')
LIVE_CAPTURE_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$packageContextResultTimeoutSeconds = 240
$packageContextPollMilliseconds = 100
$packageContextOutputMaxBytes = 2 * 1024 * 1024
$packageContextStatusMaxBytes = 4096
trap {
  [Console]::Error.WriteLine($_.Exception.Message)
  exit 1
}
$request = ([Console]::In.ReadToEnd() | ConvertFrom-Json)
$packages = @(
  Get-AppxPackage -Name $request.identity_name -ErrorAction Stop |
  Where-Object {
    $_.Name -eq $request.identity_name -and
    $_.Publisher -eq $request.publisher
  }
)
if ($packages.Count -ne 1) {
  throw 'The exact EasySort package is not registered exactly once.'
}
$package = $packages[0]
$isDevelopmentLoose = -not [string]::IsNullOrWhiteSpace(
  [string]$request.expected_install_location)
if ($isDevelopmentLoose) {
  if (-not $package.IsDevelopmentMode) {
    throw 'The EasySort package was not registered in development mode.'
  }
  if ("$($package.SignatureKind)" -ne 'None') {
    throw 'The loose EasySort package unexpectedly has a signature kind.'
  }
  $trimChars = [char[]]@(
    [IO.Path]::DirectorySeparatorChar,
    [IO.Path]::AltDirectorySeparatorChar)
  $expectedInstallLocation = [IO.Path]::GetFullPath(
    [string]$request.expected_install_location).TrimEnd($trimChars)
  $actualInstallLocation = [IO.Path]::GetFullPath(
    [string]$package.InstallLocation).TrimEnd($trimChars)
  if (-not [string]::Equals(
      $actualInstallLocation, $expectedInstallLocation,
      [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The package was not registered from the verified loose layout.'
  }
}
$allFrameworks = @(
  Get-AppxPackage -Name $request.framework_name `
    -PackageTypeFilter Framework -ErrorAction Stop
)
$minimumFrameworkVersion = [Version]$request.framework_min_version
$frameworks = @($allFrameworks | Where-Object {
  $_.Name -eq $request.framework_name -and
  $_.Publisher -eq $request.framework_publisher -and
  $_.PublisherId -eq $request.framework_publisher_id -and
  $_.PackageFamilyName -eq $request.framework_family_name -and
  "$($_.Architecture)" -eq 'X64' -and
  [Version]$_.Version -ge $minimumFrameworkVersion -and
  $_.IsDevelopmentMode -is [bool] -and
  $_.IsDevelopmentMode -eq $false -and
  "$($_.SignatureKind)" -eq 'Store'
})
if ($frameworks.Count -ne 1) {
  throw 'The resolved VCLibs framework is missing, ambiguous, or untrusted.'
}
$framework = $frameworks[0]
$worker = Join-Path $package.InstallLocation $request.worker_relative_path
if (-not (Test-Path -LiteralPath $worker -PathType Leaf)) {
  throw 'The installed package has no EasySortWorker.exe.'
}
$workerItem = Get-Item -LiteralPath $worker -Force
if (($workerItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
  throw 'The installed worker must not be a reparse point.'
}
$workerHash = (Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash.ToLowerInvariant()
$captureParentValue = [string]$request.capture_parent
if (-not [IO.Path]::IsPathRooted($captureParentValue)) {
  throw 'The package-context capture parent must be absolute.'
}
$captureParent = [IO.Path]::GetFullPath($captureParentValue)
if (-not (Test-Path -LiteralPath $captureParent -PathType Container)) {
  throw 'The package-context capture parent is missing.'
}
$captureParentItem = Get-Item -LiteralPath $captureParent -Force
if (($captureParentItem.Attributes -band
    [IO.FileAttributes]::ReparsePoint) -ne 0) {
  throw 'The package-context capture parent is unsafe.'
}
$pathTrimChars = [char[]]@(
  [IO.Path]::DirectorySeparatorChar,
  [IO.Path]::AltDirectorySeparatorChar)
$captureParentComparable = $captureParent.TrimEnd($pathTrimChars)
$virtualizedProfileRoots = @(
  [string]$env:LOCALAPPDATA,
  [string]$env:APPDATA,
  [IO.Path]::GetTempPath())
foreach ($rootValue in $virtualizedProfileRoots) {
  if ([string]::IsNullOrWhiteSpace($rootValue)) {
    continue
  }
  $rootComparable = (
    [IO.Path]::GetFullPath($rootValue)).TrimEnd($pathTrimChars)
  if ([string]::Equals(
      $captureParentComparable, $rootComparable,
      [StringComparison]::OrdinalIgnoreCase) -or
      $captureParentComparable.StartsWith(
        $rootComparable + [IO.Path]::DirectorySeparatorChar,
        [StringComparison]::OrdinalIgnoreCase)) {
    throw (
      'The package-context capture parent must be outside virtualized ' +
      'profile locations.')
  }
}
$captureRoot = Join-Path $captureParent `
  ('EasySort-Appx-Smoke-' + [Guid]::NewGuid().ToString('N'))
$smokeOutput = @()
$smokeExitCode = -1
$captureFailure = $null
try {
  if (Test-Path -LiteralPath $captureRoot) {
    throw 'The private package-context capture directory already exists.'
  }
  New-Item -ItemType Directory -Path $captureRoot -ErrorAction Stop |
    Out-Null
  $captureRootItem = Get-Item -LiteralPath $captureRoot -Force
  if (($captureRootItem.Attributes -band
      [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'The private package-context capture directory is unsafe.'
  }
  $outputFile = Join-Path $captureRoot 'worker-output.log'
  $errorFile = Join-Path $captureRoot 'worker-error.log'
  $statusFile = Join-Path $captureRoot 'wrapper-status.json'
  $startedFile = Join-Path $captureRoot 'wrapper-started.txt'
  $wrapperNonce = [Guid]::NewGuid().ToString('N')
  $innerRequest = @{
    schema_version = 1
    nonce = $wrapperNonce
    worker = $worker
    stdout_path = $outputFile
    stderr_path = $errorFile
    status_path = $statusFile
    started_path = $startedFile
    worker_timeout_milliseconds = 180000
  }
  $innerRequestJson = $innerRequest | ConvertTo-Json -Depth 3 -Compress
  $innerRequestEncoded = [Convert]::ToBase64String(
    [Text.Encoding]::UTF8.GetBytes($innerRequestJson))
  $innerScript = @'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$requestJson = [Text.Encoding]::UTF8.GetString(
  [Convert]::FromBase64String('__REQUEST_BASE64__'))
$request = $requestJson | ConvertFrom-Json -ErrorAction Stop
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
function Write-AtomicJson {
  param([string]$Path, [object]$Value)
  $temporary = $Path + '.tmp'
  $json = $Value | ConvertTo-Json -Depth 4 -Compress
  [IO.File]::WriteAllText($temporary, $json, $utf8NoBom)
  [IO.File]::Move($temporary, $Path)
}
if ($request.schema_version -ne 1 -or
    [string]::IsNullOrWhiteSpace([string]$request.nonce)) {
  throw 'The package-context wrapper request is invalid.'
}
$started = [ordered]@{
  schema_version = 1
  nonce = [string]$request.nonce
  wrapper_pid = [int]$PID
}
Write-AtomicJson -Path ([string]$request.started_path) -Value $started
$status = [ordered]@{
  schema_version = 1
  nonce = [string]$request.nonce
  wrapper_pid = [int]$PID
  worker_pid = $null
  worker_exit_code = $null
  timed_out = $false
  error = $null
}
try {
  $workerArguments = @(
    '--numpy-vclibs-smoke-test',
    '--require-store-framework')
  $process = Start-Process `
    -FilePath ([string]$request.worker) `
    -ArgumentList $workerArguments `
    -RedirectStandardOutput ([string]$request.stdout_path) `
    -RedirectStandardError ([string]$request.stderr_path) `
    -NoNewWindow -PassThru -ErrorAction Stop
  $status.worker_pid = [int]$process.Id
  if (-not $process.WaitForExit(
      [int]$request.worker_timeout_milliseconds)) {
    $status.timed_out = $true
    $status.error = 'The installed worker timed out.'
    try {
      $process.Kill()
      if (-not $process.WaitForExit(10000)) {
        $status.error += ' The worker did not exit after termination.'
      }
    } catch {
      $status.error += ' Worker termination failed: ' + $_.Exception.Message
    }
  } else {
    $process.WaitForExit()
    $status.worker_exit_code = [int]$process.ExitCode
  }
} catch {
  $status.error = (
    'Worker launch failed: ' + $_.Exception.GetType().FullName + ': ' +
    $_.Exception.Message)
} finally {
  if ($null -ne $status.error -and $status.error.Length -gt 500) {
    $status.error = $status.error.Substring(0, 500)
  }
  Write-AtomicJson -Path ([string]$request.status_path) -Value $status
}
exit 0
'@
  $innerScript = $innerScript.Replace(
    '__REQUEST_BASE64__', $innerRequestEncoded)
  $innerCommand = [Convert]::ToBase64String(
    [Text.Encoding]::Unicode.GetBytes($innerScript))
  $innerPowerShell = Join-Path $PSHOME 'powershell.exe'
  if (-not (Test-Path -LiteralPath $innerPowerShell -PathType Leaf)) {
    throw 'The package-context PowerShell executable is missing.'
  }
  $innerArgs = (
    '-NoLogo -NoProfile -NonInteractive -EncodedCommand ' + $innerCommand)

  # Invoke-CommandInDesktopPackage launches a debugging process; its child
  # stdout and exit code are not a PowerShell pipeline contract.  A package-
  # context PowerShell wrapper therefore owns the child process handle and
  # writes an atomic result, matching Microsoft's file-based test pattern.
  Invoke-CommandInDesktopPackage `
    -PackageFamilyName $package.PackageFamilyName `
    -AppId 'EasySort' `
    -Command $innerPowerShell `
    -Args $innerArgs `
    -PreventBreakaway `
    -ErrorAction Stop |
  Out-Null
  $statusDeadline = [DateTime]::UtcNow.AddSeconds(
    $packageContextResultTimeoutSeconds)
  while (-not (Test-Path -LiteralPath $statusFile -PathType Leaf)) {
    if ([DateTime]::UtcNow -ge $statusDeadline) {
      $startedObserved = Test-Path -LiteralPath $startedFile -PathType Leaf
      $outputObserved = Test-Path -LiteralPath $outputFile -PathType Leaf
      $errorObserved = Test-Path -LiteralPath $errorFile -PathType Leaf
      $statusTempObserved = Test-Path `
        -LiteralPath ($statusFile + '.tmp') -PathType Leaf
      throw (
        'The package-context wrapper result timed out ' +
        "(started=$startedObserved; output=$outputObserved; " +
        "error=$errorObserved; status_temp=$statusTempObserved).")
    }
    Start-Sleep -Milliseconds $packageContextPollMilliseconds
  }
  $startedItem = Get-Item -LiteralPath $startedFile -Force -ErrorAction Stop
  if (($startedItem.Attributes -band
      [IO.FileAttributes]::ReparsePoint) -ne 0 -or
      $startedItem.Length -le 0 -or
      $startedItem.Length -gt $packageContextStatusMaxBytes) {
    throw 'The package-context wrapper start file is unsafe.'
  }
  try {
    $startedValue = [IO.File]::ReadAllText($startedFile) |
      ConvertFrom-Json -ErrorAction Stop
  } catch {
    throw 'The package-context wrapper start record is invalid.'
  }
  $startedFields = @(
    $startedValue.PSObject.Properties.Name | Sort-Object)
  $wrapperPid = 0
  if (($startedFields -join ',') -ne 'nonce,schema_version,wrapper_pid' -or
      $startedValue.schema_version -ne 1 -or
      [string]$startedValue.nonce -ne $wrapperNonce -or
      -not [int]::TryParse(
        "$($startedValue.wrapper_pid)", [ref]$wrapperPid) -or
      $wrapperPid -le 0) {
    throw 'The package-context wrapper start record is invalid.'
  }
  $statusItem = Get-Item -LiteralPath $statusFile -Force
  if (($statusItem.Attributes -band
      [IO.FileAttributes]::ReparsePoint) -ne 0 -or
      $statusItem.Length -le 0 -or
      $statusItem.Length -gt $packageContextStatusMaxBytes) {
    throw 'The package-context wrapper status file is unsafe.'
  }
  try {
    $statusValue = [IO.File]::ReadAllText($statusFile) |
      ConvertFrom-Json -ErrorAction Stop
  } catch {
    throw 'The package-context wrapper status record is invalid.'
  }
  $statusFields = @($statusValue.PSObject.Properties.Name | Sort-Object)
  if (($statusFields -join ',') -ne (
      'error,nonce,schema_version,timed_out,worker_exit_code,' +
      'worker_pid,wrapper_pid') -or
      $statusValue.schema_version -ne 1 -or
      [string]$statusValue.nonce -ne $wrapperNonce -or
      $statusValue.timed_out -isnot [bool] -or
      "$($statusValue.wrapper_pid)" -ne "$wrapperPid") {
    throw 'The package-context wrapper status record is invalid.'
  }
  $wrapperError = [string]$statusValue.error
  if ($statusValue.timed_out) {
    throw 'The installed worker timed out in package context.'
  }
  if (-not [string]::IsNullOrWhiteSpace($wrapperError)) {
    throw "The package-context PowerShell wrapper failed: $wrapperError"
  }
  $workerPid = 0
  if (-not [int]::TryParse(
      "$($statusValue.worker_pid)", [ref]$workerPid) -or
      $workerPid -le 0 -or
      -not [int]::TryParse(
        "$($statusValue.worker_exit_code)", [ref]$smokeExitCode)) {
    throw 'The package-context wrapper returned invalid worker process data.'
  }
  $outputItem = Get-Item -LiteralPath $outputFile -Force -ErrorAction Stop
  $errorItem = Get-Item -LiteralPath $errorFile -Force -ErrorAction Stop
  if (($outputItem.Attributes -band
      [IO.FileAttributes]::ReparsePoint) -ne 0 -or
      ($errorItem.Attributes -band
      [IO.FileAttributes]::ReparsePoint) -ne 0 -or
      $outputItem.Length -gt $packageContextOutputMaxBytes -or
      $errorItem.Length -gt $packageContextOutputMaxBytes) {
    throw 'The package-context worker output files are unsafe.'
  }
  $stdoutLines = @([IO.File]::ReadAllLines($outputFile))
  $stderrLines = @([IO.File]::ReadAllLines($errorFile))
  if ($smokeExitCode -ne 0) {
    $workerDetail = ($stderrLines -join ' ').Trim()
    if ($workerDetail.Length -gt 500) {
      $workerDetail = $workerDetail.Substring(0, 500)
    }
    throw (
      "The installed worker returned exit code $smokeExitCode" +
      $(if ($workerDetail) { ": $workerDetail" } else { '.' }))
  }
  if ($outputItem.Length -le 0) {
    throw 'The package-context worker output file is empty.'
  }
  $smokeOutput = @($stdoutLines + $stderrLines)
} catch {
  $captureFailure = $_
  throw
} finally {
  for ($cleanupAttempt = 0;
       $cleanupAttempt -lt 50 -and
       (Test-Path -LiteralPath $captureRoot);
       $cleanupAttempt++) {
    Remove-Item -LiteralPath $captureRoot -Recurse -Force `
      -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $captureRoot) {
      Start-Sleep -Milliseconds $packageContextPollMilliseconds
    }
  }
  if ((Test-Path -LiteralPath $captureRoot) -and
      $null -eq $captureFailure) {
    throw 'Could not remove the private package-context capture directory.'
  }
}
$response = @{
  package_full_name = $package.PackageFullName
  package_family_name = $package.PackageFamilyName
  package_publisher = $package.Publisher
  package_install_location = $package.InstallLocation
  worker_path = $worker
  worker_sha256 = $workerHash
  worker_size = [int64]$workerItem.Length
  framework_name = $framework.Name
  framework_version = "$($framework.Version)"
  framework_architecture = "$($framework.Architecture)"
  framework_package_full_name = $framework.PackageFullName
  framework_package_family_name = $framework.PackageFamilyName
  framework_publisher = $framework.Publisher
  framework_publisher_id = $framework.PublisherId
  framework_install_location = $framework.InstallLocation
  framework_is_development_mode = [bool]$framework.IsDevelopmentMode
  framework_signature_kind = "$($framework.SignatureKind)"
  smoke_exit_code = [int]$smokeExitCode
  smoke_output = @($smokeOutput)
}
if ($isDevelopmentLoose) {
  $response['package_is_development_mode'] = [bool]$package.IsDevelopmentMode
  $response['package_signature_kind'] = "$($package.SignatureKind)"
}
$response | ConvertTo-Json -Depth 4 -Compress
'''.strip()


class InstalledSmokeError(RuntimeError):
    """Installed-package evidence is missing, stale, or unsafe."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _is_indirection(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, 'is_junction', None)
    return bool(callable(is_junction) and is_junction())


def _regular(path: Path, label: str) -> Path:
    path = path.absolute()
    if not path.is_file() or _is_indirection(path):
        raise InstalledSmokeError(f'{label} is missing or unsafe: {path}')
    return path


def _directory(path: Path, label: str) -> Path:
    path = path.absolute()
    if not path.is_dir() or _is_indirection(path):
        raise InstalledSmokeError(f'{label} is missing or unsafe: {path}')
    return path


def _read_json(path: Path, label: str) -> dict:
    _regular(path, label)
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise InstalledSmokeError(f'{label} is invalid JSON: {path}') from exc
    if not isinstance(value, dict):
        raise InstalledSmokeError(f'{label} must contain a JSON object.')
    return value


def _file_record(path: Path, *, stored_name: str | None = None) -> dict:
    _regular(path, 'Evidence input')
    return {
        'name': stored_name or path.name,
        'sha256': sha256_file(path),
        'size': path.stat().st_size,
    }


def _member_match(
        inventory: dict[str, dict], name: str) -> tuple[str, dict]:
    relative = PurePosixPath(name)
    if (not name or not relative.parts or relative.is_absolute() or '\\' in name
            or relative.as_posix() != name
            or any(part in ('', '.', '..') for part in relative.parts)):
        raise InstalledSmokeError(f'Unsafe logical MSIX member name: {name!r}')
    try:
        package_name = sign_msix.encode_opc_file_name(name)
    except sign_msix.SigningError as exc:
        raise InstalledSmokeError(str(exc)) from exc
    matches = [
        (path, value) for path, value in inventory.items()
        if path == package_name
    ]
    if len(matches) != 1:
        raise InstalledSmokeError(
            f'MSIX must contain exactly one {name}.')
    return matches[0]


def _member_record(inventory: dict[str, dict], name: str) -> dict:
    _package_path, value = _member_match(inventory, name)
    return {
        'path': name,
        'sha256': value['sha256'],
        'size': value['size'],
    }


def _member_bytes(
        package: Path, inventory: dict[str, dict], name: str) -> bytes:
    package_path, value = _member_match(inventory, name)
    try:
        with zipfile.ZipFile(package) as archive:
            data = archive.read(package_path)
    except (OSError, KeyError, RuntimeError, zipfile.BadZipFile) as exc:
        raise InstalledSmokeError(
            f'Cannot read {name} from MSIX: {package}') from exc
    if (len(data) != value['size']
            or hashlib.sha256(data).hexdigest() != value['sha256']):
        raise InstalledSmokeError(f'MSIX member changed while reading: {name}')
    return data


def _json_member(
        package: Path, inventory: dict[str, dict], name: str) -> dict:
    try:
        value = json.loads(_member_bytes(package, inventory, name))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise InstalledSmokeError(f'MSIX member is invalid JSON: {name}') from exc
    if not isinstance(value, dict):
        raise InstalledSmokeError(f'MSIX member must be a JSON object: {name}')
    return value


def _parse_manifest(data: bytes) -> tuple[dict, dict, dict]:
    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError as exc:
        raise InstalledSmokeError('AppxManifest.xml is invalid XML.') from exc
    identity_element = root.find(f'{{{FOUNDATION_NAMESPACE}}}Identity')
    if identity_element is None:
        raise InstalledSmokeError('AppxManifest.xml has no Identity.')
    identity = {
        key: identity_element.attrib.get(key, '').strip()
        for key in ('Name', 'Publisher', 'Version', 'ProcessorArchitecture')
    }
    if any(not value for value in identity.values()):
        raise InstalledSmokeError('MSIX package identity is incomplete.')
    dependencies = [
        element for element in root.iter()
        if str(element.tag).rsplit('}', 1)[-1] == 'PackageDependency'
    ]
    if len(dependencies) != 1:
        raise InstalledSmokeError(
            'MSIX must declare exactly one framework PackageDependency.')
    dependency = {
        key: dependencies[0].attrib.get(key, '').strip()
        for key in ('Name', 'Publisher', 'MinVersion')
    }
    applications = [
        element for element in root.iter()
        if str(element.tag).rsplit('}', 1)[-1] == 'Application'
        and element.attrib.get('Id') == APPLICATION_ID
    ]
    if len(applications) != 1:
        raise InstalledSmokeError(
            f'MSIX must contain exactly one {APPLICATION_ID} application.')
    application = {
        key: applications[0].attrib.get(key, '').strip()
        for key in ('Id', 'Executable', 'EntryPoint')
    }
    if (application['Executable'].casefold() != 'easysort.exe'
            or application['EntryPoint'] != 'Windows.FullTrustApplication'):
        raise InstalledSmokeError('MSIX full-trust application changed.')
    return identity, dependency, application


def _build_info_source_commit(data: bytes) -> str:
    try:
        lines = data.decode('utf-8-sig').splitlines()
    except UnicodeError as exc:
        raise InstalledSmokeError('BUILD-INFO.txt is not valid UTF-8.') from exc
    values = [
        line.split(':', 1)[1].strip().casefold()
        for line in lines if line.casefold().startswith('source-commit:')
    ]
    if len(values) != 1 or not SOURCE_COMMIT.fullmatch(values[0]):
        raise InstalledSmokeError(
            'BUILD-INFO.txt has no unique Git source commit.')
    return values[0]


def _package_inventory(path: Path, *, signed: bool) -> dict[str, dict]:
    try:
        return sign_msix._safe_zip_inventory(path, signed=signed)
    except sign_msix.SigningError as exc:
        raise InstalledSmokeError(str(exc)) from exc


def _validate_source_identity(
        repository: str, source_commit: str, run_id: str,
        run_attempt: str) -> dict:
    if not REPOSITORY.fullmatch(repository):
        raise InstalledSmokeError('Workflow repository is invalid.')
    source_commit = source_commit.casefold()
    if not SOURCE_COMMIT.fullmatch(source_commit):
        raise InstalledSmokeError('Workflow source commit must be a Git SHA-1.')
    try:
        numeric_run_id = int(run_id)
        numeric_attempt = int(run_attempt)
    except (TypeError, ValueError) as exc:
        raise InstalledSmokeError('Workflow run identity is invalid.') from exc
    if numeric_run_id <= 0 or numeric_attempt <= 0:
        raise InstalledSmokeError('Workflow run identity must be positive.')
    return {
        'repository': repository,
        'source_commit': source_commit,
        'workflow_run_id': numeric_run_id,
        'workflow_run_attempt': numeric_attempt,
    }


def _validate_installed_package_names(
        identity: dict, package_full_name: str,
        package_family_name: str) -> dict:
    if identity.get('ProcessorArchitecture') != 'x64':
        raise InstalledSmokeError('Installed smoke requires an x64 MSIX.')
    prefix = (
        f'{identity["Name"]}_{identity["Version"]}_x64__')
    if (not package_full_name.startswith(prefix)
            or not re.fullmatch(r'[A-Za-z0-9_.-]+', package_full_name)):
        raise InstalledSmokeError('Installed package full name is invalid.')
    publisher_id = package_full_name[len(prefix):]
    if (not re.fullmatch(r'[a-z0-9]{13}', publisher_id)
            or package_family_name
            != f'{identity["Name"]}_{publisher_id}'):
        raise InstalledSmokeError('Installed package family name is invalid.')
    return {
        'package_full_name': package_full_name,
        'package_family_name': package_family_name,
        'application_id': APPLICATION_ID,
        'worker_relative_path': 'EasySortWorker.exe',
        'launch_method': LAUNCH_METHOD,
    }


def _windows_absolute(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InstalledSmokeError(f'{label} is missing from live Appx state.')
    path = PureWindowsPath(value.strip())
    if (not path.is_absolute() or not path.drive
            or any(part in ('', '.', '..') for part in path.parts[1:])):
        raise InstalledSmokeError(f'{label} is not an absolute Windows path.')
    return str(path)


def _validate_live_capture(
        value: dict, *, identity: dict, worker: dict, policy: dict,
        package_full_name: str, package_family_name: str,
        framework_package_full_name: str,
        development_loose: bool = False,
        expected_install_location: str | None = None) -> dict:
    """Validate the canonical transcript produced from live Windows state."""
    expected_keys = {
        'capture_method', 'package', 'installed_worker', 'framework', 'launch'}
    if not isinstance(value, dict) or set(value) != expected_keys:
        raise InstalledSmokeError('Live Appx capture structure is invalid.')
    package = value.get('package')
    installed_worker = value.get('installed_worker')
    framework = value.get('framework')
    launch = value.get('launch')
    if (value.get('capture_method') != LIVE_CAPTURE_METHOD
            or not all(isinstance(item, dict) for item in (
                package, installed_worker, framework, launch))):
        raise InstalledSmokeError('Live Appx capture header is invalid.')
    expected_package_keys = {
        'full_name', 'family_name', 'publisher', 'install_location'}
    if development_loose:
        expected_package_keys.update(
            {'is_development_mode', 'signature_kind'})
    if set(package) != expected_package_keys:
        raise InstalledSmokeError('Live package state is invalid.')
    if (package.get('full_name') != package_full_name
            or package.get('family_name') != package_family_name
            or package.get('publisher') != identity.get('Publisher')):
        raise InstalledSmokeError(
            'Live package state differs from the signed MSIX identity.')
    if (development_loose
            and (package.get('is_development_mode') is not True
                 or package.get('signature_kind') != 'None')):
        raise InstalledSmokeError(
            'Live package state is not an unsigned loose registration.')
    install_location = _windows_absolute(
        package.get('install_location'), 'Package install location')
    if expected_install_location is not None:
        expected_location = _windows_absolute(
            expected_install_location, 'Expected loose install location')
        if install_location.casefold() != expected_location.casefold():
            raise InstalledSmokeError(
                'Live package is not registered from the verified loose layout.')
    if set(installed_worker) != {'path', 'sha256', 'size'}:
        raise InstalledSmokeError('Live installed-worker state is invalid.')
    worker_path = _windows_absolute(
        installed_worker.get('path'), 'Installed worker path')
    expected_worker_path = str(
        PureWindowsPath(install_location) / 'EasySortWorker.exe')
    if (worker_path.casefold() != expected_worker_path.casefold()
            or installed_worker.get('sha256') != worker.get('sha256')
            or installed_worker.get('size') != worker.get('size')):
        raise InstalledSmokeError(
            'Live installed worker differs from the signed MSIX member.')
    expected_framework_keys = {
        'name', 'version', 'architecture', 'package_full_name',
        'package_family_name', 'publisher', 'publisher_id',
        'install_location', 'is_development_mode', 'signature_kind'}
    if set(framework) != expected_framework_keys:
        raise InstalledSmokeError('Live framework state is invalid.')
    framework_location = _windows_absolute(
        framework.get('install_location'), 'Framework install location')
    resolved_framework = _validate_resolved_framework(
        framework, policy, framework_package_full_name)
    if (PureWindowsPath(framework_location).name.casefold()
            != framework_package_full_name.casefold()):
        raise InstalledSmokeError(
            'Live framework install location differs from its package identity.')
    if resolved_framework['package_full_name'] != framework_package_full_name:
        raise InstalledSmokeError('Resolved VCLibs framework identity changed.')
    if set(launch) != {
            'method', 'application_id', 'arguments', 'exit_code',
            'exit_capture'}:
        raise InstalledSmokeError('Live package-context launch state is invalid.')
    if (launch.get('method') != LAUNCH_METHOD
            or launch.get('application_id') != APPLICATION_ID
            or launch.get('arguments') != list(SMOKE_ARGUMENTS)
            or launch.get('exit_code') != 0
            or launch.get('exit_capture') != EXIT_CAPTURE_METHOD):
        raise InstalledSmokeError(
            'Live package-context launch did not complete successfully.')
    return value


def capture_live_installed_smoke(
        *, signed_msix: Path, policy_path: Path,
        smoke_log: Path, framework_package_full_name: str | None = None,
        loose_layout: Path | None = None,
        powershell: Path | None = None,
        process_runner: Callable[..., object] = subprocess.run,
        platform: str | None = None) -> dict:
    """Query the installed Appx state and own the package-context launch.

    The returned object is an execution transcript. Its later byte-only
    verification proves internal consistency, not historical OS state by
    itself; the live query must run inside the trusted Windows workflow.
    """
    current_platform = sys.platform if platform is None else platform
    if current_platform != 'win32':
        raise InstalledSmokeError(
            'Live installed-MSIX capture requires Windows.')
    signed_msix = _regular(signed_msix, 'Signed installed MSIX')
    capture_parent = _directory(
        signed_msix.parent, 'Package-context capture parent')
    development_loose = loose_layout is not None
    if loose_layout is not None:
        loose_layout = _directory(
            loose_layout, 'Roundtrip-verified loose development layout')
        _regular(loose_layout / 'AppxManifest.xml', 'Loose Appx manifest')
    policy_path = _regular(policy_path, 'NumPy toolchain policy')
    smoke_log = smoke_log.absolute()
    if smoke_log.exists() or smoke_log.is_symlink():
        raise InstalledSmokeError(
            f'Refusing caller-provided or existing smoke log: {smoke_log}')
    inventory = _package_inventory(signed_msix, signed=True)
    identity, _dependency, _application = _parse_manifest(
        _member_bytes(signed_msix, inventory, 'AppxManifest.xml'))
    worker = _member_record(inventory, 'EasySortWorker.exe')
    try:
        policy = prepare_store_vclibs.load_policy(policy_path)
    except prepare_store_vclibs.VCLibsError as exc:
        raise InstalledSmokeError(str(exc)) from exc
    if framework_package_full_name is None:
        framework_package_full_name = _expected_framework_full_name(policy)
    _validate_resolved_framework_full_name(
        policy, framework_package_full_name)
    executable = powershell
    if executable is None:
        discovered = shutil.which('powershell.exe') or shutil.which('pwsh.exe')
        if not discovered:
            raise InstalledSmokeError('PowerShell was not found on Windows.')
        executable = Path(discovered)
    executable = _regular(executable, 'PowerShell executable')
    request = {
        'identity_name': identity['Name'],
        'publisher': identity['Publisher'],
        'framework_name': policy['store_framework']['name'],
        'framework_publisher': policy['store_framework']['publisher'],
        'framework_publisher_id': MICROSOFT_PUBLISHER_ID,
        'framework_family_name': (
            f'{policy["store_framework"]["name"]}_'
            f'{MICROSOFT_PUBLISHER_ID}'),
        'framework_min_version': policy['store_framework']['min_version'],
        'worker_relative_path': 'EasySortWorker.exe',
        'capture_parent': str(capture_parent),
    }
    if loose_layout is not None:
        request['expected_install_location'] = str(loose_layout)
    temporary_script: Path | None = None
    descriptor = -1
    operation_error: BaseException | None = None
    try:
        try:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix='.easysort-live-capture-', suffix='.ps1',
                dir=capture_parent)
            temporary_script = Path(temporary_name)
            script_bytes = (
                b'\xef\xbb\xbf' + LIVE_CAPTURE_SCRIPT.encode('utf-8'))
            stream = os.fdopen(descriptor, 'wb')
            descriptor = -1
            with stream:
                stream.write(script_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            temporary_script = _regular(
                temporary_script, 'Temporary live-capture PowerShell script')
            expected_script_hash = hashlib.sha256(script_bytes).hexdigest()
            if (temporary_script.stat().st_size != len(script_bytes)
                    or sha256_file(temporary_script) != expected_script_hash):
                raise InstalledSmokeError(
                    'Temporary live-capture PowerShell script changed.')
            completed = process_runner(
                [str(executable), '-NoLogo', '-NoProfile', '-NonInteractive',
                 '-ExecutionPolicy', 'Bypass', '-File', str(temporary_script)],
                input=json.dumps(request, ensure_ascii=False),
                capture_output=True, text=True, shell=False, check=False,
                timeout=LIVE_CAPTURE_TIMEOUT_SECONDS)
            temporary_script = _regular(
                temporary_script, 'Temporary live-capture PowerShell script')
            if (temporary_script.stat().st_size != len(script_bytes)
                    or sha256_file(temporary_script) != expected_script_hash):
                raise InstalledSmokeError(
                    'Temporary live-capture PowerShell script changed.')
        except subprocess.TimeoutExpired as exc:
            raise InstalledSmokeError(
                'Live installed-MSIX query or package-context launch timed '
                f'out after {LIVE_CAPTURE_TIMEOUT_SECONDS} seconds.') from exc
        except OSError as exc:
            raise InstalledSmokeError(
                f'Could not start live installed-MSIX capture: {exc}') from exc
    except BaseException as exc:
        operation_error = exc
        raise
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary_script is not None:
            try:
                temporary_script.unlink(missing_ok=True)
            except OSError as exc:
                if operation_error is None:
                    raise InstalledSmokeError(
                        'Could not remove the temporary live-capture '
                        f'PowerShell script: {exc}') from exc
    returncode = getattr(completed, 'returncode', None)
    stdout = getattr(completed, 'stdout', '')
    stderr = getattr(completed, 'stderr', '')
    if returncode != 0:
        detail = str(stderr).strip()[:500]
        raise InstalledSmokeError(
            'Live installed-MSIX query or package-context launch failed'
            + (f': {detail}' if detail else '.'))
    try:
        raw = json.loads(str(stdout).strip())
    except (TypeError, json.JSONDecodeError) as exc:
        raise InstalledSmokeError(
            'Live installed-MSIX capture returned invalid JSON.') from exc
    required = {
        'package_full_name', 'package_family_name', 'package_publisher',
        'package_install_location', 'worker_path', 'worker_sha256',
        'worker_size', 'framework_name', 'framework_version',
        'framework_architecture', 'framework_package_full_name',
        'framework_package_family_name', 'framework_publisher',
        'framework_publisher_id', 'framework_install_location',
        'framework_is_development_mode', 'framework_signature_kind',
        'smoke_exit_code', 'smoke_output'}
    if development_loose:
        required.update(
            {'package_is_development_mode', 'package_signature_kind'})
    if not isinstance(raw, dict) or set(raw) != required:
        raise InstalledSmokeError(
            'Live installed-MSIX capture returned an invalid field set.')
    output = raw.get('smoke_output')
    if not isinstance(output, list) or not all(
            isinstance(line, str) for line in output):
        raise InstalledSmokeError('Live smoke output is invalid.')
    if raw.get('smoke_exit_code') != 0:
        raise InstalledSmokeError('Live installed worker did not exit cleanly.')
    package_state = {
        'full_name': raw['package_full_name'],
        'family_name': raw['package_family_name'],
        'publisher': raw['package_publisher'],
        'install_location': raw['package_install_location'],
    }
    if development_loose:
        package_state.update({
            'is_development_mode': raw['package_is_development_mode'],
            'signature_kind': raw['package_signature_kind'],
        })
    framework_state = {
        'name': raw['framework_name'],
        'version': raw['framework_version'],
        'architecture': str(raw['framework_architecture']).casefold(),
        'package_full_name': raw['framework_package_full_name'],
        'package_family_name': raw['framework_package_family_name'],
        'publisher': raw['framework_publisher'],
        'publisher_id': str(raw['framework_publisher_id']).casefold(),
        'install_location': raw['framework_install_location'],
        'is_development_mode': raw['framework_is_development_mode'],
        'signature_kind': raw['framework_signature_kind'],
    }
    canonical = {
        'capture_method': LIVE_CAPTURE_METHOD,
        'package': package_state,
        'installed_worker': {
            'path': raw['worker_path'],
            'sha256': str(raw['worker_sha256']).casefold(),
            'size': raw['worker_size'],
        },
        'framework': framework_state,
        'launch': {
            'method': LAUNCH_METHOD,
            'application_id': APPLICATION_ID,
            'arguments': list(SMOKE_ARGUMENTS),
            'exit_code': raw['smoke_exit_code'],
            'exit_capture': EXIT_CAPTURE_METHOD,
        },
    }
    _validate_live_capture(
        canonical, identity=identity, worker=worker, policy=policy,
        package_full_name=str(raw['package_full_name']),
        package_family_name=str(raw['package_family_name']),
        framework_package_full_name=framework_package_full_name,
        development_loose=development_loose,
        expected_install_location=(
            str(loose_layout) if loose_layout is not None else None))
    smoke_log.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{smoke_log.name}.', suffix='.tmp', dir=smoke_log.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            for line in output:
                stream.write(line.rstrip('\r\n') + '\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, smoke_log)
    finally:
        temporary.unlink(missing_ok=True)
    try:
        _parse_smoke_log(
            smoke_log, policy, framework_package_full_name,
            canonical['framework']['install_location'])
    except Exception:
        smoke_log.unlink(missing_ok=True)
        raise
    return canonical


def _expected_framework_full_name(policy: dict) -> str:
    framework = policy['store_framework']
    reference = framework['reference_appx']
    return (
        f'{framework["name"]}_{reference["identity_version"]}'
        f'_x64__{MICROSOFT_PUBLISHER_ID}')


def _version_tuple(value: object, label: str) -> tuple[int, int, int, int]:
    if (not isinstance(value, str)
            or re.fullmatch(r'(?:0|[1-9][0-9]*)'
                            r'(?:\.(?:0|[1-9][0-9]*)){3}', value) is None):
        raise InstalledSmokeError(f'{label} is not a four-part version.')
    parts = tuple(int(item) for item in value.split('.'))
    if any(item > 65535 for item in parts):
        raise InstalledSmokeError(f'{label} contains an invalid component.')
    return parts  # type: ignore[return-value]


def _validate_resolved_framework_full_name(
        policy: dict, package_full_name: str) -> dict:
    framework = policy['store_framework']
    name = framework['name']
    pattern = re.compile(
        rf'^{re.escape(name)}_'
        rf'((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){{3}})'
        rf'_x64__{MICROSOFT_PUBLISHER_ID}$')
    match = pattern.fullmatch(package_full_name)
    if match is None:
        raise InstalledSmokeError(
            'Resolved VCLibs package full name is invalid.')
    version = match.group(1)
    if (_version_tuple(version, 'Resolved VCLibs version')
            < _version_tuple(
                framework['min_version'], 'VCLibs minimum version')):
        raise InstalledSmokeError(
            'Resolved VCLibs version is below the package minimum.')
    return {
        'name': name,
        'version': version,
        'architecture': 'x64',
        'package_full_name': package_full_name,
        'package_family_name': f'{name}_{MICROSOFT_PUBLISHER_ID}',
        'publisher': framework['publisher'],
        'publisher_id': MICROSOFT_PUBLISHER_ID,
    }


def _validate_resolved_framework(
        value: dict, policy: dict, package_full_name: str) -> dict:
    expected = _validate_resolved_framework_full_name(
        policy, package_full_name)
    for field, expected_value in expected.items():
        if value.get(field) != expected_value:
            raise InstalledSmokeError(
                f'Live VCLibs framework {field} differs from policy.')
    if (value.get('is_development_mode') is not False
            or value.get('signature_kind') != 'Store'):
        raise InstalledSmokeError(
            'Live VCLibs framework is not the Microsoft Store-signed package.')
    return expected


def _parse_smoke_log(
        path: Path, policy: dict, framework_package_full_name: str,
        framework_install_location: str | None = None) -> dict:
    _regular(path, 'Installed smoke log')
    if path.stat().st_size <= 0 or path.stat().st_size > 2 * 1024 * 1024:
        raise InstalledSmokeError('Installed smoke log size is invalid.')
    try:
        lines = path.read_text(encoding='utf-8-sig').splitlines()
    except (OSError, UnicodeError) as exc:
        raise InstalledSmokeError('Installed smoke log is not UTF-8.') from exc
    expected_pass = (
        'NumPy VCLibs smoke test passed: NumPy '
        + str(policy['numpy_distribution']['version']))
    pass_lines = [line.strip() for line in lines if line.strip() == expected_pass]
    if len(pass_lines) != 1:
        raise InstalledSmokeError(
            'Installed smoke log has no unique NumPy matrix/FFT success line.')
    prefix = 'Loaded msvcp140.dll:'
    loaded = [
        line.strip()[len(prefix):].strip()
        for line in lines if line.strip().startswith(prefix)
    ]
    if not loaded or len(loaded) != len(set(path.casefold() for path in loaded)):
        raise InstalledSmokeError(
            'Installed smoke log has no unique msvcp140.dll path inventory.')
    expected_suffix = (
        '\\windowsapps\\' + framework_package_full_name
        + '\\msvcp140.dll').casefold()
    matching = [
        value for value in loaded
        if value.replace('/', '\\').casefold().endswith(expected_suffix)
    ]
    if not matching:
        raise InstalledSmokeError(
            'Smoke log did not load msvcp140.dll from the resolved '
            'Microsoft VCLibs package.')
    bytes_prefix = 'Loaded msvcp140.dll bytes:'
    byte_records = []
    byte_pattern = re.compile(
        r'^Loaded msvcp140\.dll bytes: SHA256=([0-9a-f]{64}) '
        r'Size=([1-9][0-9]*) Path=(.+)$')
    for line in lines:
        stripped = line.strip()
        if not stripped.startswith(bytes_prefix):
            continue
        match = byte_pattern.fullmatch(stripped)
        if match is None:
            raise InstalledSmokeError(
                'Installed smoke log has an invalid runtime byte record.')
        byte_records.append({
            'path': match.group(3),
            'sha256': match.group(1),
            'size': int(match.group(2)),
        })
    loaded_keys = {value.casefold() for value in loaded}
    byte_keys = [item['path'].casefold() for item in byte_records]
    if (len(byte_records) != len(loaded)
            or len(byte_keys) != len(set(byte_keys))
            or set(byte_keys) != loaded_keys):
        raise InstalledSmokeError(
            'Installed smoke log runtime byte records are incomplete.')
    matching_files = [
        item for item in byte_records
        if item['path'].replace('/', '\\').casefold().endswith(expected_suffix)
    ]
    reference = policy['store_framework']['reference_appx']
    if not matching_files:
        raise InstalledSmokeError(
            'Smoke log has no resolved VCLibs runtime byte evidence.')
    reference_runtime = (
        framework_package_full_name == _expected_framework_full_name(policy))
    if (reference_runtime
            and any(item['sha256'] != reference['msvcp140_sha256']
                    or item['size'] != reference['msvcp140_size']
                    for item in matching_files)):
        raise InstalledSmokeError(
            'Loaded reference VCLibs runtime bytes differ from policy.')
    if framework_install_location is not None:
        framework_location = _windows_absolute(
            framework_install_location, 'Framework install location')
        expected_runtime_path = str(
            PureWindowsPath(framework_location) / 'msvcp140.dll')
        if (len(matching_files) != 1
                or matching_files[0]['path'].casefold()
                != expected_runtime_path.casefold()):
            raise InstalledSmokeError(
                'Loaded VCLibs runtime path differs from live Appx state.')
    return {
        'log': _file_record(path, stored_name=LOG_NAME),
        'arguments': list(SMOKE_ARGUMENTS),
        'exit_code': 0,
        'numpy_matrix_fft_passed': True,
        'strict_framework_required': True,
        'loaded_msvcp140_paths': loaded,
        'matching_framework_paths': matching,
        'loaded_msvcp140_files': byte_records,
        'matching_framework_files': matching_files,
        'resolved_runtime_matches_reference': reference_runtime,
    }


def _framework_evidence(
        framework_appx: Path, verified_reference: dict, policy: dict,
        live_capture: dict, smoke: dict) -> dict:
    reference_full_name = _expected_framework_full_name(policy)
    reference = {
        'appx': _file_record(framework_appx),
        'identity': verified_reference['identity'],
        'package_full_name': reference_full_name,
        'msvcp140_sha256': verified_reference['msvcp140_sha256'],
        'msvcp140_size': verified_reference['msvcp140_size'],
    }
    live_framework = live_capture.get('framework')
    matching = smoke.get('matching_framework_files')
    if (not isinstance(live_framework, dict)
            or not isinstance(matching, list) or len(matching) != 1
            or not isinstance(matching[0], dict)):
        raise InstalledSmokeError(
            'Resolved VCLibs runtime evidence is incomplete.')
    resolved = dict(live_framework)
    resolved['msvcp140_sha256'] = matching[0].get('sha256')
    resolved['msvcp140_size'] = matching[0].get('size')
    resolved['matches_reference_appx'] = (
        resolved.get('package_full_name') == reference_full_name)
    if (not HEX_SHA256.fullmatch(str(resolved['msvcp140_sha256']))
            or not isinstance(resolved['msvcp140_size'], int)
            or resolved['msvcp140_size'] <= 0):
        raise InstalledSmokeError(
            'Resolved VCLibs runtime byte evidence is invalid.')
    return {'reference': reference, 'resolved_runtime': resolved}


def _validate_roundtrip(
        path: Path, unsigned_msix: Path, identity: dict) -> dict:
    value = _read_json(path, 'MSIX roundtrip evidence')
    expected_keys = {
        'schema_version', 'unsigned', 'msix', 'msix_sha256', 'msix_size',
        'identity', 'staged_file_count', 'unpacked_file_count',
        'makeappx_generated_files', 'strict_release_gates',
    }
    if (set(value) != expected_keys
            or value.get('schema_version') != 1
            or value.get('unsigned') is not True
            or value.get('strict_release_gates') is not False
            or value.get('msix') != unsigned_msix.name
            or value.get('msix_sha256') != sha256_file(unsigned_msix)
            or value.get('msix_size') != unsigned_msix.stat().st_size
            or value.get('identity') != identity
            or not isinstance(value.get('staged_file_count'), int)
            or value['staged_file_count'] <= 0
            or not isinstance(value.get('unpacked_file_count'), int)
            or not isinstance(value.get('makeappx_generated_files'), list)
            or value['unpacked_file_count']
            != value['staged_file_count']
            + len(value['makeappx_generated_files'])):
        raise InstalledSmokeError(
            'Development MSIX does not match its roundtrip evidence.')
    return _file_record(path)


def _inspect_package(
        unsigned_msix: Path, signed_msix: Path, policy_path: Path) \
        -> tuple[dict, dict, dict]:
    try:
        derivation = sign_msix.verify_signed_derivation(
            unsigned_msix, signed_msix)
    except sign_msix.SigningError as exc:
        raise InstalledSmokeError(str(exc)) from exc
    unsigned = _package_inventory(unsigned_msix, signed=False)
    identity, dependency, application = _parse_manifest(
        _member_bytes(unsigned_msix, unsigned, 'AppxManifest.xml'))
    policy_member = _member_record(unsigned, 'windows_numpy_toolchain.json')
    if (policy_member['sha256'] != sha256_file(policy_path)
            or policy_member['size'] != policy_path.stat().st_size):
        raise InstalledSmokeError(
            'Packaged NumPy policy differs from the trusted policy input.')
    transform = _json_member(
        unsigned_msix, unsigned, 'STORE-VCLIBS-EVIDENCE.json')
    if (transform.get('schema_version') != 1
            or transform.get('transform')
            != 'numpy-msvcp140-to-store-vclibs'
            or transform.get('policy_sha256') != policy_member['sha256']):
        raise InstalledSmokeError(
            'Packaged Store VCLibs transform evidence is invalid.')
    inventory = _json_member(
        unsigned_msix, unsigned, 'WINDOWS-BINARY-INVENTORY.json')
    worker = _member_record(unsigned, 'EasySortWorker.exe')
    binary_entries = inventory.get('binaries')
    worker_entries = [
        item for item in binary_entries or []
        if isinstance(item, dict)
        and str(item.get('path', '')).casefold() == 'easysortworker.exe'
    ]
    if (inventory.get('schema_version') != 1
            or inventory.get('complete') is not True
            or inventory.get('errors') != []
            or not isinstance(binary_entries, list)
            or inventory.get('binary_count') != len(binary_entries)
            or len(worker_entries) != 1
            or worker_entries[0].get('sha256') != worker['sha256']
            or worker_entries[0].get('size') != worker['size']):
        raise InstalledSmokeError(
            'Packaged Windows binary inventory does not bind the worker.')
    source_manifest = _json_member(
        unsigned_msix, unsigned, 'Third-Party Sources/manifest.json')
    blockers = [
        item for item in source_manifest.get('release_blockers', [])
        if isinstance(item, dict) and item.get('id') == BLOCKER_ID
    ]
    if len(blockers) != 1 or blockers[0].get('resolved') is not False:
        raise InstalledSmokeError(
            'Development MSIX must begin with the VCLibs blocker unresolved.')
    content = {
        'worker': worker,
        'build_info': _member_record(unsigned, 'BUILD-INFO.txt'),
        'numpy_policy': policy_member,
        'transform_evidence': _member_record(
            unsigned, 'STORE-VCLIBS-EVIDENCE.json'),
        'binary_inventory': _member_record(
            unsigned, 'WINDOWS-BINARY-INVENTORY.json'),
        'source_manifest_before_resolution': _member_record(
            unsigned, 'Third-Party Sources/manifest.json'),
    }
    return ({
        'unsigned_msix': _file_record(unsigned_msix),
        'development_signed_msix': _file_record(signed_msix),
        'logical_derivation': derivation,
        'identity': identity,
        'source_commit': _build_info_source_commit(
            _member_bytes(unsigned_msix, unsigned, 'BUILD-INFO.txt')),
        'framework_dependency': dependency,
        'application': application,
        'content': content,
    }, transform, source_manifest)


def verify_development_package_signature(
        signed_msix: Path, signtool: Path | None,
        certificate_thumbprint: str, *,
        process_runner: Callable[..., subprocess.CompletedProcess] =
        subprocess.run) -> None:
    """Fail closed on every SignTool result except the expected trust error.

    The development certificate deliberately stays only in the current
    user's My store and is never added to a trust store. SignTool must prove
    the package digest and exact signer, and fail for one reason only: that
    this short-lived self-signed certificate is not a trusted root. Runtime
    validation is recorded separately from this signature-integrity proof by
    registering the roundtrip-verified loose development layout.
    """
    signed_msix = _regular(signed_msix, 'Signed development MSIX')
    normalized_thumbprint = re.sub(
        r'\s+', '', certificate_thumbprint).upper()
    if not HEX_THUMBPRINT.fullmatch(normalized_thumbprint):
        raise InstalledSmokeError(
            'Development certificate thumbprint is invalid.')
    try:
        tool = sign_msix.find_signtool(signtool)
        verified = process_runner(
            [str(tool), 'verify', '/pa', '/v', '/all', str(signed_msix)],
            check=False, shell=False, capture_output=True, text=True,
            encoding='utf-8', errors='replace',
            timeout=DEVELOPMENT_SIGNATURE_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        raise InstalledSmokeError(
            'Development SignTool verification timed out after '
            f'{DEVELOPMENT_SIGNATURE_TIMEOUT_SECONDS} seconds.') from exc
    except (OSError, sign_msix.SigningError) as exc:
        raise InstalledSmokeError(
            f'Could not run development SignTool verification: {exc}') from exc

    stdout = verified.stdout if isinstance(verified.stdout, str) else ''
    stderr = verified.stderr if isinstance(verified.stderr, str) else ''
    output = ANSI_CSI_ESCAPE.sub('', f'{stdout}\n{stderr}')
    flattened = re.sub(r'\s+', ' ', output).strip()
    expected_error_count = flattened.count(DEVELOPMENT_UNTRUSTED_ROOT_ERROR)
    error_headers = len(re.findall(r'(?i)\bSignTool Error:', output))
    signer_thumbprints = [
        value.upper() for value in re.findall(
            r'(?i)\bSHA1 hash:\s*([0-9a-f]{40})\b', output)
    ]
    # The /all success-summary label varies between Windows SDK releases.
    # The exact trust error plus signer, hash, signature, timestamp, warning,
    # and error checks below are the stable fail-closed security boundary.
    exact_markers = {
        'primary signature': 'Signature Index: 0 (Primary Signature)',
        'package SHA-256': 'Hash of file (sha256):',
        'no timestamp': 'File is not timestamped.',
        'zero warnings': 'Number of warnings: 0',
        'one error': 'Number of errors: 1',
    }
    marker_failures = [
        label for label, marker in exact_markers.items()
        if output.count(marker) != 1
    ]
    if (verified.returncode != 1
            or expected_error_count != 1
            or error_headers != 1
            or signer_thumbprints != [normalized_thumbprint]
            or marker_failures):
        details = ', '.join(marker_failures) or 'none'
        raise InstalledSmokeError(
            'Development SignTool result was not the exact permitted '
            'self-signed trust failure '
            f'(exit={verified.returncode}, trust_errors='
            f'{expected_error_count}, error_headers={error_headers}, '
            f'signer_count={len(signer_thumbprints)}, marker_failures='
            f'{details}).')


def _live_signature_verifier(
        signed_msix: Path, signtool: Path | None,
        certificate_thumbprint: str) -> None:
    verify_development_package_signature(
        signed_msix, signtool, certificate_thumbprint)


def build_evidence(
        *, unsigned_msix: Path, signed_msix: Path,
        roundtrip_evidence: Path, framework_appx: Path, policy_path: Path,
        smoke_log: Path, package_full_name: str, package_family_name: str,
        framework_package_full_name: str, certificate_thumbprint: str,
        repository: str, source_commit: str, run_id: str, run_attempt: str,
        signtool: Path | None = None,
        live_capture: dict | None = None,
        signature_verifier: Callable[[Path, Path | None, str], None] =
        _live_signature_verifier) -> dict:
    """Recompute complete evidence from files and live platform state."""
    unsigned_msix = _regular(unsigned_msix, 'Unsigned development MSIX')
    signed_msix = _regular(signed_msix, 'Signed development MSIX')
    policy_path = _regular(policy_path, 'NumPy toolchain policy')
    workflow = _validate_source_identity(
        repository, source_commit, run_id, run_attempt)
    try:
        policy = prepare_store_vclibs.load_policy(policy_path)
        framework = prepare_store_vclibs.verify_framework(
            framework_appx, policy)
    except prepare_store_vclibs.VCLibsError as exc:
        raise InstalledSmokeError(str(exc)) from exc
    _validate_resolved_framework_full_name(
        policy, framework_package_full_name)
    package, transform, _source_manifest = _inspect_package(
        unsigned_msix, signed_msix, policy_path)
    if package['source_commit'] != workflow['source_commit']:
        raise InstalledSmokeError(
            'Tested MSIX Source-Commit differs from the workflow commit.')
    expected_dependency = {
        'Name': policy['store_framework']['name'],
        'Publisher': policy['store_framework']['publisher'],
        'MinVersion': policy['store_framework']['min_version'],
    }
    if package['framework_dependency'] != expected_dependency:
        raise InstalledSmokeError(
            'MSIX framework dependency differs from the reviewed policy.')
    expected_reference = transform.get('framework_reference')
    if (not isinstance(expected_reference, dict)
            or expected_reference.get('sha256') != framework['sha256']
            or expected_reference.get('size') != framework['size']
            or expected_reference.get('identity') != framework['identity']):
        raise InstalledSmokeError(
            'Packaged transform does not reference the installed framework.')
    installed = _validate_installed_package_names(
        package['identity'], package_full_name, package_family_name)
    if live_capture is None:
        raise InstalledSmokeError(
            'Installed-MSIX evidence requires a live Appx deployment capture.')
    installed['live_capture'] = _validate_live_capture(
        live_capture, identity=package['identity'],
        worker=package['content']['worker'], policy=policy,
        package_full_name=package_full_name,
        package_family_name=package_family_name,
        framework_package_full_name=framework_package_full_name,
        development_loose=True)
    smoke = _parse_smoke_log(
        smoke_log, policy, framework_package_full_name,
        live_capture['framework']['install_location'])
    normalized_thumbprint = re.sub(
        r'\s+', '', certificate_thumbprint).upper()
    if not HEX_THUMBPRINT.fullmatch(normalized_thumbprint):
        raise InstalledSmokeError('Development certificate thumbprint is invalid.')
    signature_verifier(signed_msix, signtool, normalized_thumbprint)
    package['roundtrip_evidence'] = _validate_roundtrip(
        roundtrip_evidence, unsigned_msix, package['identity'])
    package['installed_identity'] = installed
    return {
        'schema_version': 5,
        'evidence_type': 'installed-msix-vclibs-smoke',
        'development_only': True,
        'official_release_signature': False,
        'public_release_ready': False,
        'workflow': workflow,
        'package': package,
        'framework': _framework_evidence(
            framework_appx, framework, policy, live_capture, smoke),
        'runtime_registration': {
            'mode': DEVELOPMENT_REGISTRATION_MODE,
            'source': DEVELOPMENT_REGISTRATION_SOURCE,
            'signed_package_installed': False,
            'windows_package_context_verified': True,
        },
        'signature': {
            'signtool_integrity_verified': True,
            'signtool_trust_result': DEVELOPMENT_TRUST_RESULT,
            'chain_trusted': False,
            'verification_policy': DEVELOPMENT_SIGNATURE_POLICY,
            'trust_store': 'none',
            'certificate_thumbprint': normalized_thumbprint,
            'certificate_purpose': 'ephemeral-ci-development-only',
            'private_key_exported': False,
            'timestamped': False,
        },
        'smoke_test': smoke,
    }


def _atomic_new_json(path: Path, value: dict) -> None:
    path = path.absolute()
    if path.exists() or path.is_symlink():
        raise InstalledSmokeError(f'Refusing to overwrite evidence: {path}')
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write('\n')
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def record_evidence(output: Path, **inputs) -> dict:
    value = build_evidence(**inputs)
    _atomic_new_json(output, value)
    return value


def record_live_evidence(
        output: Path, *, smoke_log: Path, loose_layout: Path,
        powershell: Path | None = None,
        process_runner: Callable[..., object] = subprocess.run,
        platform: str | None = None, **inputs) -> dict:
    """Capture Windows state, own the launch/log, and record its transcript."""
    output = output.absolute()
    smoke_log = smoke_log.absolute()
    if output.exists() or output.is_symlink():
        raise InstalledSmokeError(f'Refusing to overwrite evidence: {output}')
    live_capture = capture_live_installed_smoke(
        signed_msix=inputs['signed_msix'],
        loose_layout=loose_layout,
        framework_package_full_name=inputs['framework_package_full_name'],
        policy_path=inputs['policy_path'], smoke_log=smoke_log,
        powershell=powershell, process_runner=process_runner,
        platform=platform)
    package_state = live_capture['package']
    inputs = dict(inputs)
    selected_framework = str(
        inputs.get('framework_package_full_name', ''))
    if selected_framework != str(
            live_capture['framework'].get('package_full_name', '')):
        raise InstalledSmokeError(
            'Selected VCLibs runtime differs from retained live capture.')
    for untrusted_claim in (
            'package_full_name', 'package_family_name',
            'live_capture'):
        inputs.pop(untrusted_claim, None)
    try:
        value = build_evidence(
            smoke_log=smoke_log,
            package_full_name=package_state['full_name'],
            package_family_name=package_state['family_name'],
            live_capture=live_capture, **inputs)
        _atomic_new_json(output, value)
    except Exception:
        smoke_log.unlink(missing_ok=True)
        output.unlink(missing_ok=True)
        raise
    return value


def verify_evidence(evidence_path: Path, **inputs) -> dict:
    actual = _read_json(evidence_path, 'Installed-MSIX VCLibs evidence')
    expected = build_evidence(**inputs)
    if actual != expected:
        raise InstalledSmokeError(
            'Installed-MSIX VCLibs evidence does not reproduce from inputs.')
    return actual


def verify_evidence_from_record(
        evidence_path: Path, *, smoke_log: Path, **inputs) -> dict:
    """Recheck a trusted live-capture transcript after package removal.

    This validates every retained byte and claim for consistency. It does not
    independently recreate the historical installation; that fact is trusted
    only when ``record_live_evidence`` runs in the protected Windows workflow.
    """
    actual = _read_json(evidence_path, 'Installed-MSIX VCLibs evidence')
    package = actual.get('package')
    framework = actual.get('framework')
    installed = (
        package.get('installed_identity') if isinstance(package, dict) else None)
    live_capture = (
        installed.get('live_capture') if isinstance(installed, dict) else None)
    resolved = (
        framework.get('resolved_runtime')
        if isinstance(framework, dict) else None)
    if (not isinstance(installed, dict) or not isinstance(framework, dict)
            or not isinstance(resolved, dict)
            or not isinstance(live_capture, dict)):
        raise InstalledSmokeError(
            'Installed-MSIX evidence has no trusted live-capture transcript.')
    inputs = dict(inputs)
    selected_framework = str(
        inputs.get('framework_package_full_name', ''))
    if selected_framework != str(resolved.get('package_full_name', '')):
        raise InstalledSmokeError(
            'Selected VCLibs runtime differs from retained live capture.')
    for untrusted_claim in (
            'package_full_name', 'package_family_name',
            'framework_package_full_name', 'live_capture'):
        inputs.pop(untrusted_claim, None)
    return verify_evidence(
        evidence_path, smoke_log=smoke_log,
        package_full_name=str(installed.get('package_full_name', '')),
        package_family_name=str(installed.get('package_family_name', '')),
        framework_package_full_name=str(
            resolved.get('package_full_name', '')),
        live_capture=live_capture, **inputs)


def _blocker(manifest: dict) -> dict:
    matches = [
        item for item in manifest.get('release_blockers', [])
        if isinstance(item, dict) and item.get('id') == BLOCKER_ID
    ]
    if len(matches) != 1:
        raise InstalledSmokeError(
            f'Source manifest must contain exactly one {BLOCKER_ID} blocker.')
    blocker = matches[0]
    if (not isinstance(blocker.get('resolved'), bool)
            or not isinstance(blocker.get('description'), str)
            or not blocker['description'].strip()):
        raise InstalledSmokeError('VCLibs release blocker is invalid.')
    return blocker


def _resolution_suffix(evidence_digest: str) -> str:
    return (
        ' Automatically verified the hash-bound installed development-MSIX '
        f'VCLibs smoke attachment {EVIDENCE_NAME} (SHA-256 '
        f'{evidence_digest}); see {ATTACHMENT_DIR_NAME}/.')


def _validate_attached_evidence(value: dict, log_path: Path, bundle: Path) -> None:
    expected_top = {
        'schema_version', 'evidence_type', 'development_only',
        'official_release_signature', 'public_release_ready', 'workflow',
        'package', 'framework', 'runtime_registration', 'signature',
        'smoke_test',
    }
    if (set(value) != expected_top
            or value.get('schema_version') != 5
            or value.get('evidence_type') != 'installed-msix-vclibs-smoke'
            or value.get('development_only') is not True
            or value.get('official_release_signature') is not False
            or value.get('public_release_ready') is not False):
        raise InstalledSmokeError('Installed smoke evidence header is invalid.')
    workflow = value.get('workflow')
    if not isinstance(workflow, dict):
        raise InstalledSmokeError('Installed smoke workflow binding is invalid.')
    expected_workflow = _validate_source_identity(
        str(workflow.get('repository', '')),
        str(workflow.get('source_commit', '')),
        str(workflow.get('workflow_run_id', '')),
        str(workflow.get('workflow_run_attempt', '')))
    if workflow != expected_workflow:
        raise InstalledSmokeError('Installed smoke workflow fields changed.')
    signature = value.get('signature')
    if (not isinstance(signature, dict)
            or set(signature) != {
                'signtool_integrity_verified', 'signtool_trust_result',
                'chain_trusted', 'certificate_thumbprint',
                'certificate_purpose', 'private_key_exported', 'timestamped',
                'verification_policy', 'trust_store'}
            or signature.get('signtool_integrity_verified') is not True
            or signature.get('signtool_trust_result')
            != DEVELOPMENT_TRUST_RESULT
            or signature.get('chain_trusted') is not False
            or signature.get('verification_policy')
            != DEVELOPMENT_SIGNATURE_POLICY
            or signature.get('trust_store')
            != 'none'
            or not HEX_THUMBPRINT.fullmatch(
                str(signature.get('certificate_thumbprint', '')))
            or signature.get('certificate_purpose')
            != 'ephemeral-ci-development-only'
            or signature.get('private_key_exported') is not False
            or signature.get('timestamped') is not False):
        raise InstalledSmokeError(
            'Development signature statement is invalid.')
    expected_registration = {
        'mode': DEVELOPMENT_REGISTRATION_MODE,
        'source': DEVELOPMENT_REGISTRATION_SOURCE,
        'signed_package_installed': False,
        'windows_package_context_verified': True,
    }
    if value.get('runtime_registration') != expected_registration:
        raise InstalledSmokeError(
            'Development runtime registration statement is invalid.')
    policy_path = bundle / 'windows_numpy_toolchain.json'
    try:
        policy = prepare_store_vclibs.load_policy(policy_path)
    except prepare_store_vclibs.VCLibsError as exc:
        raise InstalledSmokeError(str(exc)) from exc
    framework = value.get('framework')
    reference = policy['store_framework']['reference_appx']
    expected_reference = {
        'appx': {
            'name': reference['filename'],
            'sha256': reference['sha256'],
            'size': reference['size'],
        },
        'identity': {
            'name': policy['store_framework']['name'],
            'publisher': policy['store_framework']['publisher'],
            'version': reference['identity_version'],
            'architecture': 'x64',
        },
        'package_full_name': _expected_framework_full_name(policy),
        'msvcp140_sha256': reference['msvcp140_sha256'],
        'msvcp140_size': reference['msvcp140_size'],
    }
    smoke = value.get('smoke_test')
    if not isinstance(smoke, dict):
        raise InstalledSmokeError('Attached smoke result is invalid.')
    attached_package = value.get('package')
    attached_installed = (
        attached_package.get('installed_identity')
        if isinstance(attached_package, dict) else None)
    attached_live_capture = (
        attached_installed.get('live_capture')
        if isinstance(attached_installed, dict) else None)
    attached_live_framework = (
        attached_live_capture.get('framework')
        if isinstance(attached_live_capture, dict) else None)
    framework_install_location = (
        attached_live_framework.get('install_location')
        if isinstance(attached_live_framework, dict) else None)
    resolved_full_name = (
        attached_live_framework.get('package_full_name')
        if isinstance(attached_live_framework, dict) else '')
    expected_smoke = _parse_smoke_log(
        log_path, policy, str(resolved_full_name),
        framework_install_location)
    if smoke != expected_smoke:
        raise InstalledSmokeError('Attached smoke log does not reproduce.')
    matching_files = expected_smoke['matching_framework_files']
    expected_resolved = (
        dict(attached_live_framework)
        if isinstance(attached_live_framework, dict) else {})
    if len(matching_files) == 1:
        expected_resolved.update({
            'msvcp140_sha256': matching_files[0]['sha256'],
            'msvcp140_size': matching_files[0]['size'],
            'matches_reference_appx': (
                resolved_full_name == _expected_framework_full_name(policy)),
        })
    expected_framework = {
        'reference': expected_reference,
        'resolved_runtime': expected_resolved,
    }
    if framework != expected_framework:
        raise InstalledSmokeError(
            'Attached evidence framework binding differs from policy.')
    package = value.get('package')
    content = package.get('content') if isinstance(package, dict) else None
    identity = package.get('identity') if isinstance(package, dict) else None
    installed = (
        package.get('installed_identity') if isinstance(package, dict) else None)
    live_capture = (
        installed.get('live_capture') if isinstance(installed, dict) else None)
    if (not isinstance(content, dict) or not isinstance(identity, dict)
            or not isinstance(installed, dict)
            or not isinstance(live_capture, dict)
            or installed.get('launch_method') != LAUNCH_METHOD
            or installed.get('application_id') != APPLICATION_ID
            or installed.get('worker_relative_path') != 'EasySortWorker.exe'):
        raise InstalledSmokeError('Attached package context is invalid.')
    _validate_installed_package_names(
        identity, str(installed.get('package_full_name', '')),
        str(installed.get('package_family_name', '')))
    _validate_live_capture(
        live_capture, identity=identity, worker=content.get('worker', {}),
        policy=policy,
        package_full_name=str(installed.get('package_full_name', '')),
        package_family_name=str(installed.get('package_family_name', '')),
        framework_package_full_name=str(resolved_full_name),
        development_loose=True)
    current_paths = {
        'worker': (bundle / 'EasySortWorker.exe', 'EasySortWorker.exe'),
        'numpy_policy': (
            bundle / 'windows_numpy_toolchain.json',
            'windows_numpy_toolchain.json'),
        'transform_evidence': (
            bundle / 'STORE-VCLIBS-EVIDENCE.json',
            'STORE-VCLIBS-EVIDENCE.json'),
        'binary_inventory': (
            bundle / 'WINDOWS-BINARY-INVENTORY.json',
            'WINDOWS-BINARY-INVENTORY.json'),
    }
    for key, (path, stored_path) in current_paths.items():
        expected = _file_record(path, stored_name=stored_path)
        expected['path'] = expected.pop('name')
        if content.get(key) != expected:
            raise InstalledSmokeError(
                f'Current bundle differs from installed smoke content: {key}')
    if (_build_info_source_commit((bundle / 'BUILD-INFO.txt').read_bytes())
            != workflow['source_commit']
            or package.get('source_commit') != workflow['source_commit']):
        raise InstalledSmokeError(
            'Installed smoke workflow commit differs from current BUILD-INFO.')
    inventory = _read_json(
        bundle / 'WINDOWS-BINARY-INVENTORY.json', 'Windows binary inventory')
    if (inventory.get('complete') is not True or inventory.get('errors') != []):
        raise InstalledSmokeError(
            'Installed smoke attachment requires a complete binary inventory.')


def verify_attachment(
        bundle: Path, *, source_manifest: Path | None = None,
        attachment_dir: Path | None = None) -> dict:
    """Verify the small evidence attachment against the current bundle."""
    bundle = bundle.absolute()
    source_manifest = source_manifest or (
        bundle / 'Third-Party Sources' / 'manifest.json')
    attachment_dir = attachment_dir or (
        source_manifest.parent / ATTACHMENT_DIR_NAME)
    if (not attachment_dir.is_dir() or _is_indirection(attachment_dir)):
        raise InstalledSmokeError(
            f'Installed smoke attachment is missing or unsafe: {attachment_dir}')
    actual_files = {
        path.name for path in attachment_dir.iterdir()
        if path.is_file() and not _is_indirection(path)
    }
    if (actual_files != {EVIDENCE_NAME, LOG_NAME}
            or any(not path.is_file() or _is_indirection(path)
                   for path in attachment_dir.iterdir())):
        raise InstalledSmokeError(
            'Installed smoke attachment file set is invalid.')
    evidence_path = attachment_dir / EVIDENCE_NAME
    log_path = attachment_dir / LOG_NAME
    value = _read_json(evidence_path, 'Installed smoke attachment evidence')
    _validate_attached_evidence(value, log_path, bundle)
    manifest = _read_json(source_manifest, 'Resolved source manifest')
    blocker = _blocker(manifest)
    suffix = _resolution_suffix(sha256_file(evidence_path))
    if (blocker.get('resolved') is not True
            or not blocker['description'].endswith(suffix)):
        raise InstalledSmokeError(
            'Source manifest is not bound to the installed smoke attachment.')
    before = value['package']['content']['source_manifest_before_resolution']
    if (not isinstance(before, dict)
            or set(before) != {'path', 'sha256', 'size'}
            or before.get('path') != 'Third-Party Sources/manifest.json'
            or not HEX_SHA256.fullmatch(str(before.get('sha256', '')))
            or not isinstance(before.get('size'), int)
            or before['size'] <= 0
            or sha256_file(source_manifest) == before['sha256']):
        raise InstalledSmokeError(
            'Resolved source manifest lacks its pre-resolution package binding.')
    return value


def _atomic_replace_json(path: Path, value: dict) -> None:
    path = _regular(path, 'Generated source manifest')
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write('\n')
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _atomic_replace_bytes(path: Path, data: bytes) -> None:
    path = _regular(path, 'Generated source manifest')
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def resolve_blocker(
        *, evidence_path: Path, source_manifest: Path, trusted_manifest: Path,
        bundle: Path, attachment_dir: Path, smoke_log: Path, **verify_inputs) \
        -> dict:
    """Resolve only the generated blocker after full live verification."""
    evidence = verify_evidence_from_record(
        evidence_path, smoke_log=smoke_log, **verify_inputs)
    generated = _read_json(source_manifest, 'Generated source manifest')
    trusted = _read_json(trusted_manifest, 'Trusted source manifest')
    try:
        from tools import build_msix
    except ImportError:
        import build_msix  # type: ignore[no-redef]
    try:
        build_msix.verify_manifest_matches_trusted(generated, trusted)
    except build_msix.MsixBuildError as exc:
        raise InstalledSmokeError(str(exc)) from exc
    before = evidence['package']['content']['source_manifest_before_resolution']
    if (sha256_file(source_manifest) != before['sha256']
            or source_manifest.stat().st_size != before['size']):
        raise InstalledSmokeError(
            'Generated source manifest is not from the tested development MSIX.')
    blocker = _blocker(generated)
    if blocker.get('resolved') is not False:
        raise InstalledSmokeError(
            'VCLibs blocker is already resolved; refusing replacement.')
    trusted_blocker = _blocker(trusted)
    if (trusted_blocker.get('resolved') is not False
            or blocker['description'] != trusted_blocker['description']):
        raise InstalledSmokeError(
            'Generated VCLibs blocker differs from the trusted manifest.')
    attachment_dir = attachment_dir.absolute()
    if attachment_dir.exists() or attachment_dir.is_symlink():
        raise InstalledSmokeError(
            f'Refusing to replace installed smoke attachment: {attachment_dir}')
    updated = copy.deepcopy(generated)
    updated_blocker = _blocker(updated)
    updated_blocker['resolved'] = True
    updated_blocker['description'] += _resolution_suffix(
        sha256_file(evidence_path))
    try:
        build_msix.verify_manifest_matches_trusted(updated, trusted)
    except build_msix.MsixBuildError as exc:
        raise InstalledSmokeError(str(exc)) from exc

    original = source_manifest.read_bytes()
    attachment_dir.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(
        prefix=f'.{ATTACHMENT_DIR_NAME}.', dir=attachment_dir.parent))
    installed_attachment = False
    try:
        shutil.copyfile(evidence_path, temporary / EVIDENCE_NAME)
        shutil.copyfile(smoke_log, temporary / LOG_NAME)
        os.replace(temporary, attachment_dir)
        installed_attachment = True
        _atomic_replace_json(source_manifest, updated)
        verify_attachment(
            bundle, source_manifest=source_manifest,
            attachment_dir=attachment_dir)
        if temporary.exists():
            shutil.rmtree(temporary)
    except Exception as exc:
        rollback_errors: list[str] = []
        try:
            _atomic_replace_bytes(source_manifest, original)
            if source_manifest.read_bytes() != original:
                raise InstalledSmokeError(
                    'Restored source manifest bytes do not match the input.')
        except Exception as rollback_exc:
            rollback_errors.append(
                f'manifest restore failed: {rollback_exc}')
        if installed_attachment:
            try:
                shutil.rmtree(attachment_dir)
                if attachment_dir.exists() or attachment_dir.is_symlink():
                    raise InstalledSmokeError(
                        'Installed smoke attachment still exists.')
            except Exception as rollback_exc:
                rollback_errors.append(
                    f'attachment removal failed: {rollback_exc}')
        if temporary.exists() or temporary.is_symlink():
            try:
                shutil.rmtree(temporary)
                if temporary.exists() or temporary.is_symlink():
                    raise InstalledSmokeError(
                        'Temporary installed-smoke directory still exists.')
            except Exception as rollback_exc:
                rollback_errors.append(
                    f'temporary cleanup failed: {rollback_exc}')
        if rollback_errors:
            raise InstalledSmokeError(
                f'Installed-smoke resolution failed: {exc}; rollback '
                f'incomplete: {"; ".join(rollback_errors)}') from exc
        raise
    return updated


def _common_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument('--unsigned-msix', type=Path, required=True)
    parser.add_argument('--signed-msix', type=Path, required=True)
    parser.add_argument('--roundtrip-evidence', type=Path, required=True)
    parser.add_argument('--framework-appx', type=Path, required=True)
    parser.add_argument('--framework-package-full-name', required=True)
    parser.add_argument('--policy', dest='policy_path', type=Path,
                        default=DEFAULT_POLICY)
    parser.add_argument('--smoke-log', type=Path, required=True)
    parser.add_argument('--certificate-thumbprint', required=True)
    parser.add_argument('--repository', required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--run-attempt', required=True)
    parser.add_argument('--signtool', type=Path, required=True)


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Verify installed EasySort MSIX VCLibs smoke evidence')
    subparsers = parser.add_subparsers(dest='command', required=True)
    development_signature = subparsers.add_parser(
        'verify-development-signature')
    development_signature.add_argument(
        '--signed-msix', type=Path, required=True)
    development_signature.add_argument(
        '--certificate-thumbprint', required=True)
    development_signature.add_argument(
        '--signtool', type=Path, required=True)
    record = subparsers.add_parser('record')
    _common_arguments(record)
    record.add_argument('--output', type=Path, required=True)
    record.add_argument('--loose-layout', type=Path, required=True)
    record.add_argument('--powershell', type=Path)
    verify = subparsers.add_parser('verify')
    _common_arguments(verify)
    verify.add_argument('--evidence', type=Path, required=True)
    resolve = subparsers.add_parser('resolve-blocker')
    _common_arguments(resolve)
    resolve.add_argument('--evidence', type=Path, required=True)
    resolve.add_argument('--source-manifest', type=Path, required=True)
    resolve.add_argument(
        '--trusted-manifest', type=Path,
        default=DEFAULT_TRUSTED_SOURCE_MANIFEST)
    resolve.add_argument('--bundle', type=Path, required=True)
    resolve.add_argument('--attachment-dir', type=Path, required=True)
    attachment = subparsers.add_parser('verify-resolution')
    attachment.add_argument('--bundle', type=Path, required=True)
    attachment.add_argument('--source-manifest', type=Path, required=True)
    attachment.add_argument('--attachment-dir', type=Path, required=True)
    attachment.add_argument(
        '--trusted-manifest', type=Path,
        default=DEFAULT_TRUSTED_SOURCE_MANIFEST)
    return parser.parse_args(argv)


def _input_kwargs(args) -> dict:
    return {
        'unsigned_msix': args.unsigned_msix,
        'signed_msix': args.signed_msix,
        'roundtrip_evidence': args.roundtrip_evidence,
        'framework_appx': args.framework_appx,
        'framework_package_full_name': args.framework_package_full_name,
        'policy_path': args.policy_path,
        'smoke_log': args.smoke_log,
        'certificate_thumbprint': args.certificate_thumbprint,
        'repository': args.repository,
        'source_commit': args.source_commit,
        'run_id': args.run_id,
        'run_attempt': args.run_attempt,
        'signtool': args.signtool,
    }


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == 'verify-development-signature':
            verify_development_package_signature(
                args.signed_msix, args.signtool,
                args.certificate_thumbprint)
            print(
                'Development MSIX integrity verified with the exact '
                'expected self-signed trust result.')
        elif args.command == 'record':
            value = record_live_evidence(
                args.output, loose_layout=args.loose_layout,
                powershell=args.powershell,
                **_input_kwargs(args))
            print(
                'Installed-MSIX VCLibs evidence recorded for '
                f'{value["package"]["installed_identity"]["package_full_name"]}: '
                f'{args.output}')
        elif args.command == 'verify':
            inputs = _input_kwargs(args)
            smoke_log = inputs.pop('smoke_log')
            value = verify_evidence_from_record(
                args.evidence, smoke_log=smoke_log, **inputs)
            print(
                'Installed-MSIX VCLibs evidence verified for workflow run '
                f'{value["workflow"]["workflow_run_id"]}/'
                f'{value["workflow"]["workflow_run_attempt"]}.')
        elif args.command == 'resolve-blocker':
            inputs = _input_kwargs(args)
            smoke_log = inputs.pop('smoke_log')
            resolve_blocker(
                evidence_path=args.evidence,
                source_manifest=args.source_manifest,
                trusted_manifest=args.trusted_manifest,
                bundle=args.bundle,
                attachment_dir=args.attachment_dir,
                smoke_log=smoke_log,
                **inputs)
            print(
                f'Resolved {BLOCKER_ID} in {args.source_manifest} with '
                'verified installed-MSIX evidence.')
        else:
            generated = _read_json(
                args.source_manifest, 'Generated source manifest')
            trusted = _read_json(args.trusted_manifest, 'Trusted source manifest')
            try:
                from tools import build_msix
            except ImportError:
                import build_msix  # type: ignore[no-redef]
            build_msix.verify_manifest_matches_trusted(generated, trusted)
            verify_attachment(
                args.bundle, source_manifest=args.source_manifest,
                attachment_dir=args.attachment_dir)
            print('Installed-MSIX blocker resolution attachment verified.')
    except (InstalledSmokeError, OSError) as exc:
        print(f'Installed-MSIX VCLibs smoke verification failed: {exc}',
              file=os.sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
