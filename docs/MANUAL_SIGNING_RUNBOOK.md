# Manual Store signing and Windows 11 WACK testing

This runbook supersedes the final job in
[`protected-store-release.yml`](../.github/workflows/protected-store-release.yml).
**Do not dispatch that workflow.** Register no GitHub runner anywhere and
create no GitHub Environment. The public repository is the source of truth.
Keep private signing work and evidence off GitHub.

Use the isolated, temporary OCI Windows Server 2022 x64 instance for the
build and signing. Start clean with a dedicated local `easysort-runner`
account, Git, the reviewed Windows SDK (MakeAppx and SignTool), Appx
package-context support and a trusted bootstrap Python.
Use an interactive session. Run the examples from the clean public checkout
in PowerShell 7.4+ unless directed otherwise. Use Windows PowerShell for the
Appx cmdlets. Stop on any failure, discrepancy, missing evidence or unexpected
existing output. Go through cleanup even after interruption. Never set or
simulate `GITHUB_*` variables.

There are two dependencies in the sequence below.

- Approval covers an **actual strict unsigned MSIX**. Step 3 uses a separate
  key-free preparation pass of steps 6–9. The post-approval pass independently
  checks the same inputs. Only the frozen bytes may be signed.
- Step 11 records the signed package and WACK result so step 13 can verify
  them. Step 12 captures the installed smoke and four separate checks before
  uninstalling. Step 14 rechecks the evidence and records the finish time.

## 1. Obtain the same-run candidate and provision Python

Follow [joined run export and coordinator retrieval](STORE_RELEASE_ORCHESTRATION.md#joined-run-export)
for `prepare-store-review-candidate.yml`. The FFmpeg and PDFium exporters
append evidence to the draft before the Windows build. The candidate
exporter adds the remaining sets. Wait for `export-run-evidence` to finish
and select a successful hosted run for the **final public commit** in
`autodesa/easysort`. Use that repository in the retrieval example. Verify
the run ID, attempt, head SHA, all six required sets in `notes.md`, draft
asset names and sizes, per-set checksums and complete `SHA256SUMS.txt`
before reassembly. Verify both native handoffs and retain the coordinator
checks. Reject partial sets, prefix matches, mixed attempts, a
development-repo SHA or a relabeled candidate.
Transfer the verified archives through a controlled channel and repeat the
hash checks on receipt. No GitHub credentials belong on the instance.

Restore the contents of `EasySort-Store-development-candidate-do-not-submit`
under `build/protected-candidate`, including the entire `dist/EasySort` tree,
disk diagnostics and `artifacts/Microsoft.VCLibs.x64.14.00.Desktop.appx`.
Restore `EasySort-Store-profile-Windows-x64-wheelhouse` under
`build/protected-wheelhouse`. Use a fresh checkout with no old artifacts,
runtime, wheel cache or staging tree. Keep the received candidate unchanged
until step 6.

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONOPTIMIZE = '0'
$started = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
$repo = 'autodesa/easysort'
$sha = Read-Host 'Full public commit from the verified hosted run'
if ($sha -cnotmatch '^[0-9a-f]{40}$' -or (git rev-parse HEAD) -cne $sha -or
    (git status --porcelain --untracked-files=normal)) { throw 'Wrong or dirty checkout' }
$inputRoot = 'build/protected-wheelhouse'
$wheelZip = 'EasySort-Store-profile-Windows-x64-wheelhouse.zip'
$runtimeZip = 'python-3.14.10-amd64.zip'
$metadata = 'windows-3.14.10.json'
$expected = @($wheelZip, "$wheelZip.sha256", $runtimeZip, "$runtimeZip.sha256", $metadata)
$items = @(Get-ChildItem -Force -LiteralPath $inputRoot)
if ((Compare-Object $expected $items.Name -CaseSensitive) -or
    ($items | Where-Object { $_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })) {
    throw 'Unsafe or incomplete Python inputs'
}
foreach ($name in @($wheelZip, $runtimeZip)) {
    $lines = @(Get-Content -LiteralPath "$inputRoot/$name.sha256")
    $hash = (Get-FileHash "$inputRoot/$name" -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($lines.Count -ne 1 -or $lines[0] -cne "$hash  $name") { throw "Bad sidecar for $name" }
}
New-Item -ItemType Directory .release-cache/python, artifacts | Out-Null
Copy-Item "$inputRoot/$runtimeZip","$inputRoot/$metadata" .release-cache/python
python tools/prepare_windows_python_runtime.py --output .python-runtime --cache .release-cache/python
$base = (Resolve-Path .python-runtime/python.exe).Path
& $base -c "import sys; assert sys.version_info[:3] == (3,14,10) and sys._is_gil_enabled()"
& $base -m venv .protected-release-venv
$py = (Resolve-Path .protected-release-venv/Scripts/python.exe).Path
& $py -c "import sys; assert sys.prefix != sys.base_prefix and sys.version_info[:3] == (3,14,10)"
```

The bootstrap interpreter only runs the runtime verifier. Require its
complete file, license and python.org metadata checks against
`release/windows_python_runtime_manifest.json`. Before extraction apply the
reference job's wheel archive checks. Require a flat, regular, case-unique
set of exactly the named wheels in `requirements-windows-store.lock`, each
with its locked SHA-256, plus `wheelhouse-manifest.json` (at most 1 MiB).
Reject paths, links and extra entries. Run the PowerShell portion from
`$lockedWheels = @{}` through `$archive.Dispose()` and its closing brace in
the reference job's provisioning step with
`$artifactRoot = (Resolve-Path $inputRoot).Path` and
`$wheelArchiveName = $wheelZip`. Continue only after those checks pass.

```powershell
Expand-Archive -LiteralPath "$inputRoot/$wheelZip" -DestinationPath .windows-store-wheelhouse
& $py -m pip install --disable-pip-version-check --no-index --find-links .windows-store-wheelhouse `
    --require-hashes --only-binary=:all: -r requirements-windows-store.lock
& $py tools/windows_lock.py verify requirements-windows-store.lock `
    --requirements requirements-store.txt requirements-build.txt
& $py tools/prepare_windows_wheelhouse.py --lock requirements-windows-store.lock `
    --output .windows-store-wheelhouse --verify-only
& $py -m pip check
& $py tools/prepare_windows_python_runtime.py --output .python-runtime `
    --cache .release-cache/python --verify-only
```

## 2. Validate the protected inputs

Compare every value with the approved Partner Center listing and local
artwork. Reject blanks, control characters, development identities,
placeholders, a non-HTTPS or credential-bearing RFC 3161 timestamp URL and
any missing or redirected directory. Use the exact assigned Identity Name
and Publisher, a four-part numeric version ending in zero, the final two
display names and description. Review the five images listed in step 8.
There is no certificate or thumbprint input yet.

```powershell
$identity = Read-Host 'Package Identity Name'
$publisher = Read-Host 'Publisher'
$version = Read-Host 'Store version'
$display = Read-Host 'Display name'
$publisherDisplay = Read-Host 'Publisher display name'
$description = Read-Host 'Package description'
$timestamp = Read-Host 'Approved HTTPS timestamp URL'
$operator = Read-Host 'Operator and OCI instance identifier'
$assets = 'C:\easysort-store-assets'
$candidate = 'build/protected-candidate/dist/EasySort'
foreach ($value in @($identity,$publisher,$version,$display,$publisherDisplay,$description,$timestamp,$operator)) {
    if ([string]::IsNullOrWhiteSpace($value) -or $value -match '[\r\n\x00]') { throw 'Invalid input' }
}
if ("$identity $publisher" -match 'development|placeholder' -or
    $timestamp -cnotmatch '^https://' -or !(Test-Path $assets -PathType Container) -or
    !(Test-Path "$candidate/BUILD-INFO.txt" -PathType Leaf)) { throw 'Invalid release inputs' }
@'
import sys
from tools import build_msix, sign_msix
build_msix.validate_identity_name(sys.argv[1])
build_msix.validate_publisher(sys.argv[2])
build_msix.validate_version(sys.argv[3])
sign_msix.validate_timestamp_url(sys.argv[4])
'@ | & $py - $identity $publisher $version $timestamp
```

## 3. Freeze the public source and unsigned package

Match `BUILD-INFO.txt` to the public checkout and both hosted handoffs.
Require exactly one `Source-Commit` equal to `$sha` and one
`Source-Repository` equal to `https://github.com/autodesa/easysort`.
Build a fresh ZIP with no prefix from that exact commit. Verify the candidate's
`EasySort-Source.zip` against the same commit and compare inventories. Never
edit the candidate's source fields or replace its packaged ZIP.

```powershell
$source = 'artifacts/EasySort-Source.zip'
git archive --format=zip --output=$source $sha
@'
import sys
from pathlib import Path
from tools import release_integrity, signing_manifest
root, commit, repo, source = sys.argv[1:]
info = release_integrity.read_build_info(Path(root) / 'BUILD-INFO.txt')
if (info['Source-Commit'] != commit
        or info['Source-Repository'].rstrip('/') != 'https://github.com/' + repo):
    raise SystemExit('Candidate source identity mismatch')
packaged = Path(root) / 'EasySort-Source.zip'
release_integrity.verify_source_archive(Path.cwd(), commit, packaged)
if (signing_manifest.file_inventory_digest(packaged)
        != signing_manifest.file_inventory_digest(Path(source))):
    raise SystemExit('Source inventories disagree')
'@ | & $py - $candidate $sha $repo $source
```

Make a separate working copy of the complete candidate tree solely for
unsigned preparation. Budget for that copy on disk before starting. Run
the command blocks in **6, 7, 8 and 9** once with these variables. Stop at
the end of the first block in 9 and return here. There is no signing key,
certificate, trust entry or signing operation in this pass.

```powershell
$bundle = 'build/unsigned-preparation'
Copy-Item -LiteralPath $candidate -Destination $bundle -Recurse
$out = 'artifacts'
$stage = 'build/msix/preparation-staging'
$unpack = 'build/msix/preparation-unpacked'
```

Keep the strict unsigned MSIX, sidecars and disk report. Remove only this
pass's verified scratch trees to recover space. Keep the original candidate.

```powershell
$manifest = 'artifacts/SIGNING-MANIFEST.json'
$unsigned = 'artifacts/EasySort-unsigned.msix'
$inputs = @('--source-zip',$source,'--unsigned-msix',$unsigned)
& $py tools/signing_manifest.py create --manifest $manifest --repository $repo `
    --commit $sha --operator $operator --started-at $started @inputs
Copy-Item $manifest artifacts/SIGNING-MANIFEST.pre-signing.json
Get-FileHash $manifest -Algorithm SHA256
```

Schema 1 freezes `schema_version`, `public`, `execution` (hostname, operator,
fresh UUID, UTC start) and `unsigned_msix` (name, SHA-256 and byte size).
The pre-signing hash is SHA-256 of the exact file written by `create` using
UTF-8 JSON without a BOM, sorted keys, two-space indentation, unescaped
non-ASCII characters and one trailing LF. Verification reconstructs these
fields, excluding only the later `execution.finished_at` from execution.

`public.source_zip_sha256` hashes the whole ZIP. For
`public.file_inventory_digest`, ignore directory entries and sort exact
ZIP-relative file paths by Unicode code point, preserving case and forward
slashes. Concatenate, for each path in order, its UTF-8 bytes, one NUL byte,
the 64 lowercase ASCII hex digits of SHA-256 of the uncompressed file and
one LF. Hash that byte stream with SHA-256. ZIP order, compression and
timestamps do not affect this inventory.

## 4. External approval gate

**Stop here until Akio explicitly approves both the full public SHA and
the exact pre-signing manifest SHA-256 outside GitHub.** No signing material
may exist on the instance before that approval. Akio independently compares
the public revision, ZIP, inventory, execution identity, listing, artwork
and unsigned package with the frozen file. Retain his dated decision and
both values separately. The JSON records a decision and cannot authenticate
the approver. Enter the values from his decision, never auto-approve by
reading the current file.

```powershell
$approvedCommit = Read-Host 'Public SHA approved by Akio'
$approvedHash = Read-Host 'Pre-signing SHA-256 approved by Akio'
$approval = @('--approved-public-commit',$approvedCommit,'--approved-manifest-sha256',$approvedHash)
& $py tools/signing_manifest.py record-approval --manifest $manifest @approval
& $py tools/signing_manifest.py verify --manifest $manifest @approval @inputs
```

Use lowercase hex. If any frozen input changes, stop, clean up, start a new
execution and obtain new approval. This decision authorizes only test signing.

## 5. Create the non-exportable test certificate

Only after step 4 succeeds, as `easysort-runner`, create a short-lived
self-signed test certificate under `Cert:\CurrentUser\My`. Use the exact
Partner Center Publisher as Subject, Code Signing EKU and a non-exportable
private key. Restrict the key ACL to the minimum needed by the dedicated
account and Windows. Check the resulting Subject, EKU, key policy and ACL
before use. The thumbprint only identifies the certificate.

```powershell
$cert = New-SelfSignedCertificate -Type Custom -Subject $publisher `
    -KeyUsage DigitalSignature -KeyExportPolicy NonExportable `
    -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddDays(7) `
    -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3','2.5.29.19={text}')
$thumb = $cert.Thumbprint
if ($cert.Subject -cne $publisher -or !$cert.HasPrivateKey -or
    $thumb -cnotmatch '^[0-9A-Fa-f]{40}$') { throw 'Wrong test certificate' }
```

Never export the key. No PFX or password in any repository, log, shared log,
artifact or transfer. If needed for live verification and test installation,
transfer only the public `.cer` through the controlled channel. Verify its
fingerprint independently. Record the prior state on both machines and add
only this public certificate temporarily to `LocalMachine\TrustedPeople`
with administrator authorization. Do not change Root trust or weaken
policy. Keep a private cleanup record even if the session is interrupted.

## 6. Promote the bundle

For the post-approval pass only, set the following variables. Skip this
block during preparation and use the variables from step 3.

```powershell
$bundle = $candidate
$out = 'build/roundtrip-check'
$stage = 'build/msix/protected-release-staging'
$unpack = 'build/msix/protected-release-unpacked'
```

Run both commands for each pass.

```powershell
& $py tools/promote_store_release_bundle.py promote --bundle $bundle
& $py tools/promote_store_release_bundle.py verify --bundle $bundle
```

Require resolved source blockers, exactly one generated
`Automated-Release-Content-Verified: false` to `true` transition,
`Public-Release-Ready: false` unchanged, regenerated SPDX SBOM and independent
strict verification. The tool rolls back the metadata and SBOM on failure.
Never hand-edit these files.

## 7. Check disk headroom

```powershell
& $py tools/store_disk_budget.py --workspace . --planned-copy $bundle 3 `
    --reserve-gib 3 --output "$out/protected-store-disk-budget.json"
```

Retain both reports. Stop on inadequate space and keep all source materials.

## 8. Stage final identity and artwork

Require reviewed, non-placeholder PNGs in `C:\easysort-store-assets` named
`StoreLogo.png` (50×50), `Square44x44Logo.png`, `Square150x150Logo.png`,
`Wide310x150Logo.png` and `Square310x310Logo.png` at their named dimensions.

```powershell
& $py tools/build_msix.py --input $bundle --staging $stage --stage-only `
    --identity-name $identity --publisher $publisher --version $version `
    --display-name $display --publisher-display-name $publisherDisplay `
    --description $description --assets-dir $assets
```

## 9. Require the strict MakeAppx pack/unpack roundtrip

```powershell
& $py tools/verify_msix_roundtrip.py package --staging $stage `
    --output "$out/EasySort-unsigned.msix" --unpack-dir $unpack `
    --identity-name $identity --publisher $publisher --version $version --strict-release
```

**Preparation pass ends here. Return to step 3.** On the post-approval
pass the new pack is an independent check only. Remove the verified
comparison unpack directory to free its disk budget. Also unpack the frozen
unsigned package to a fresh directory with the same SDK. Compare every
staged path, size and hash with that unpack, and verify the exact approved
file and source again. This avoids relying on reproducible ZIP metadata.
Never substitute the second pack for the approved MSIX.

```powershell
& $py tools/signing_manifest.py verify --manifest $manifest @approval @inputs
$approvedUnpack = 'build/msix/approved-unpacked'
MakeAppx.exe unpack /p $unsigned /d $approvedUnpack
@'
import sys
from pathlib import Path
from tools.verify_msix_roundtrip import compare_staging_and_unpacked
compare_staging_and_unpacked(Path(sys.argv[1]), Path(sys.argv[2]))
'@ | & $py - $stage $approvedUnpack
```

Remove only the verified staging and unpack directories and the comparison
pack. Retain the disk report and both strict roundtrip records separately.

## 10. Sign the test copy and verify it live

Use SignTool from the reviewed x64 SDK and the current user's store.
Omit `--machine-store`. Keep the approved unsigned file untouched.

```powershell
$signed = 'artifacts/EasySort-signed.msix'
$signTool = (Get-Command SignTool.exe -CommandType Application).Source
& $py tools/signing_manifest.py verify --manifest $manifest @approval @inputs
& $py tools/sign_msix.py $unsigned --output $signed --roundtrip-evidence "$unsigned.roundtrip.json" `
    --certificate-thumbprint $thumb --timestamp-url $timestamp --signtool $signTool
& $signTool verify /pa /v $signed
Get-FileHash $signed -Algorithm SHA256
```

Require strict unsigned validation, unchanged logical payload, verified
signature metadata and successful live verification. Retain both package
sidecars and the signing evidence. Stop on a trust or timestamp failure.

## 11. Split WACK to Akio's Windows 11 PC

Microsoft's [Validate your app package locally](https://learn.microsoft.com/en-us/windows/msix/package/packaging-uwp-apps#validate-your-app-package-locally)
describes the Windows App Certification Kit (WACK) as deprecated and no longer
maintained. Microsoft treats WACK as an optional local pre-submission check.
Official certification runs when you submit to Partner Center. Windows 11 and
an active administrator session are [environment requirements for running
appcert](https://learn.microsoft.com/en-us/windows/uwp/debug-test-perf/windows-app-certification-kit).
Neither is a prerequisite for Store submission.

**EasySort still requires a WACK PASS. Never remove, skip or fake this gate.**
The pre-approved test machine is Akio's own Windows 11 PC. Do not rebuild
or replace the OCI Windows Server 2022 build and signing instance for WACK.
Do not create a new paid Windows 11 VM.
[Oracle Secure Desktops Windows 10/11 images](https://docs.oracle.com/en-us/iaas/secure-desktops/windows-image.htm)
require your own license (BYOL) and are out of scope.

Transfer the exact `EasySort-signed.msix` and its hash to Akio's Windows 11
PC. Check the name, size and SHA-256 against the instance record before and
after testing. Record existing app, VCLibs and trust state first. Use a
clean test context with no prior registration of the target app. **Akio
himself** runs `appcert` in an active, interactive administrator session
with the reviewed script from the same public commit.

```powershell
python tools/run_wack.py test artifacts/EasySort-signed.msix --report artifacts/wack-report.xml
```

**Windows Server 2022 appcert results do NOT satisfy the WACK gate.**
Require a successful exit and explicit overall PASS. Return the original
`wack-report.xml` and `wack-report.xml.evidence.json` without editing or
re-encoding them. Retain Akio's Windows 11 execution record separately.
File hashes alone cannot establish which machine ran WACK. Back on the
instance, check transfer hashes and record the result.

```powershell
$returned = @('--signed-msix',$signed,'--wack-report','artifacts/wack-report.xml',
              '--wack-evidence','artifacts/wack-report.xml.evidence.json')
& $py tools/signing_manifest.py record-wack --manifest $manifest @returned
& $py tools/signing_manifest.py verify --manifest $manifest @approval @inputs @returned
```

## 12. Install and verify the finished signed MSIX on the instance

### Framework availability and installed Worker smoke

Use Windows PowerShell under the same user for Appx operations. Keep
`$ErrorActionPreference = 'Stop'`. Use the final identity and Publisher
from step 2. Refuse an existing registration for this identity. Inventory
the x64 framework registrations with `Get-AppxPackage -PackageTypeFilter Framework`.
Apply the reference job's `Get-CompatibleVclibsFrameworks` checks against
`release/windows_numpy_toolchain.json`. Require the exact Microsoft name,
publisher, publisher ID `8wekyb3d8bbwe`, family, x64 architecture, version
at or above the policy minimum, `IsDevelopmentMode=false` and
`SignatureKind=Store`. Stop on any ineligible x64 registration or ambiguity.

Before installation, atomically save a private recovery record of execution
ID, app identity, publisher, prior state, selected framework full name and
whether this run will add it. Use a temporary file and rename before each
change. Reuse the unique compatible runtime. Only if none is registered,
verify the candidate reference Appx hash and size against the committed
policy, install it with `Add-AppxPackage -Path`, repeat the checks and require
its exact reference full name. Never downgrade an existing runtime.
Install `artifacts/EasySort-signed.msix` with
`Add-AppxPackage -Path .\artifacts\EasySort-signed.msix -ForceApplicationShutdown`.
Record the actual installed app full name and the unique resolved framework
`PackageFullName`.

The manual smoke `record` command never starts capture on an approval-only
manifest. Step 11 must already have recorded WACK. You must pass the external
approval pin using the `$approval` splat from step 4. Take both values
(`--approved-public-commit` and `--approved-manifest-sha256`) from the
separate record of what Akio approved. Never read them from the manifest
file. Before launching the Worker, `record` compares both values with the
approval recorded in the manifest. It checks both MSIX file records, matches
the unsigned package's `BUILD-INFO.txt` public repository and commit SHA to
the manifest, verifies the strict unsigned roundtrip and signed derivation,
and runs live SignTool verification. Capture starts only after every check
passes. While the app is installed, run the following in the original
PowerShell session.

```powershell
$framework = 'artifacts/Microsoft.VCLibs.x64.14.00.Desktop.appx'
Copy-Item "build/protected-candidate/$framework" $framework
$resolved = Read-Host 'Verified full name of the registered VCLibs framework'
$log = 'artifacts/signed-msix-installed-vclibs-smoke.log'
$smoke = 'artifacts/SIGNED-MSIX-INSTALLED-VCLIBS-SMOKE.json'
$common = @('--signing-manifest',$manifest,'--unsigned-msix',$unsigned,'--signed-msix',$signed,
    '--roundtrip-evidence',"$unsigned.roundtrip.json",'--signing-evidence',"$signed.signing.json",
    '--framework-appx',$framework,'--framework-package-full-name',$resolved,
    '--policy','release/windows_numpy_toolchain.json','--smoke-log',$log,'--signtool',$signTool)
& $py tools/store_signed_install_smoke.py record @common @approval --output $smoke
& $py tools/store_signed_install_smoke.py verify @common --evidence $smoke
```

Require the live Appx identity, packaged Worker, strict NumPy matrix/FFT
and framework-load results. Check the observed DLL path, SHA-256 and size.
The evidence's `execution` binds the public repository, commit and manual
`execution_id`. If an offline sideload lacks VCLibs, record the deployment
error and framework inventory separately. Resolve the dependency under the
policy above before testing EasySort. A blocked installation tells you nothing
about the app's Ollama guidance or processing. A successful Worker smoke
also leaves GUI launch and model behavior untested.

### Four checks while the same signed package is installed

Keep the app registered through all four checks. Use the installed app under
the same account. Exclude source runs, loose registrations, development
packages and executables in the build tree. Match the app's live
`PackageFullName` to `package.installed_identity.package_full_name` in the
smoke evidence. Keep the framework's full name in its own record.

In the original PowerShell session, prepare a separate UTF-8 JSON file for
each check. The helper takes the execution ID, signed package SHA-256 and
installed **app** full name from the verified smoke evidence. Call it only
after observing the corresponding result. Describe what actually happened
in one nonempty line, keeping supporting logs or screenshots privately.
On a failure retain the record, stop and clean up. Never supply a pass for
an unperformed check.

```powershell
$capture = Get-Content -LiteralPath $smoke -Raw | ConvertFrom-Json
function Save-EasySortCheck([string]$Check, [hashtable]$Details = @{}) {
    $record = @{
        check = $Check
        execution_id = $capture.execution.execution_id
        signed_msix_sha256 = $capture.package.signed_msix.sha256
        package_full_name = $capture.package.installed_identity.package_full_name
        result = (Read-Host "$Check result (pass or fail)")
        observation = (Read-Host "$Check observation")
    } + $Details
    $record | ConvertTo-Json | Out-File -FilePath "artifacts/$Check.json" -Encoding utf8NoBOM -NoClobber
    if ($record.result -cne 'pass' -or [string]::IsNullOrWhiteSpace($record.observation)) {
        throw "Incomplete or failed check $Check"
    }
}
```

1. **`final_manifest`**. Save the original bytes of the generated
   `AppxManifest.xml` from the signed MSIX. Neither `AppxManifest.template.xml`
   nor a staging copy proves what shipped in the package. Compare identity,
   Publisher, version, architecture, application entry point, capabilities and framework
   dependency with the approved values and the installed registration using
   `Get-AppxPackage` and `Get-AppxPackageManifest` in Windows PowerShell.
   Hash the exact XML bytes, without reformatting them.

   ```powershell
   $xml = Join-Path $PWD 'artifacts/AppxManifest.xml'
   $archive = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $signed).Path)
   try {
       $entries = @($archive.Entries | Where-Object FullName -eq 'AppxManifest.xml')
       if ($entries.Count -ne 1 -or $entries[0].FullName -cne 'AppxManifest.xml') {
           throw 'Missing or ambiguous AppxManifest.xml'
       }
       [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0], $xml, $false)
   } finally { $archive.Dispose() }
   $xmlHash = (Get-FileHash -LiteralPath $xml -Algorithm SHA256).Hash.ToLowerInvariant()
   ```

   After inspecting the generated and installed manifests, run
   `Save-EasySortCheck final_manifest @{appx_manifest_sha256 = $xmlHash}`.

2. **`launch`**. With Ollama still absent, open EasySort from the Start
   menu. Confirm that the registered app opens a responsive main window.
   Record the launch route and result with `Save-EasySortCheck launch`.

3. **`ollama_guidance`**. Verify Ollama is absent and no service is listening
   on `127.0.0.1:11434`. Use a disposable folder with a supported test photo,
   a fresh destination and a model name. Choose **Prepare categories** and
   then **Start sorting**. Require a visible error and actionable guidance
   in the window or log identifying Ollama or the model as unavailable and
   directing the user to check the server and model list. Silence, a crash,
   misleading advice or reported success fails this check. Capture the actual
   message with `Save-EasySortCheck ollama_guidance @{ollama_absent = $true}`.

4. **`real_model`**. Now provide Ollama and a real local vision model with
   cloud features disabled. In the same installed EasySort app, select that
   model and sort a non-sensitive test photo into a fresh destination after
   preparing categories. Confirm actual local inference, successful processing
   in the log and `results.csv`, a categorized copy and an unchanged source.
   A connection check, cached result, mock or unsorted fallback is insufficient.
   Record the input and observed output with
   `Save-EasySortCheck real_model @{local_model = (Read-Host 'Exact local model and tag')}`.

In a finally block close the app and remove only the exact app and reference
framework added by this run. Restore the test environment, including any
Ollama and model changes. Requery and verify cleanup before continuing. Keep
trust in place for the remaining live SignTool checks.

## 13. Require automated readiness

```powershell
& $py tools/release_readiness.py --bundle $candidate --signing-manifest $manifest `
    --msix-roundtrip "$unsigned.roundtrip.json" --signed-msix $signed `
    --signing-evidence "$signed.signing.json" --signtool $signTool `
    --wack-report artifacts/wack-report.xml --wack-evidence artifacts/wack-report.xml.evidence.json `
    --signed-install-smoke-evidence $smoke --signed-install-smoke-log $log `
    --vclibs-framework-appx $framework --require-automated --json `
    --output artifacts/release-readiness.json
$r = Get-Content artifacts/release-readiness.json -Raw | ConvertFrom-Json
$manual = @($r.gates | Where-Object kind -eq 'manual')
if ($r.automated_ready -ne $true -or $r.ready_for_public_store_release -ne $false -or
    $r.manual_approval_required -ne $true -or !$manual.Count -or
    ($manual | Where-Object status -ne 'manual_required')) { throw 'Release gates failed' }
```

Every automated gate must pass. Split mode still runs live SignTool, checks
the signed derivation, reproduces the installed-smoke evidence and verifies
the returned WACK XML PASS, the package and report records and the manifest
without launching appcert locally. All manual gates remain `manual_required`
and `ready_for_public_store_release` stays `false`. Never use `--report-only`
to clear this gate.

Preserve the exact bytes of `artifacts/release-readiness.json`. Step 14
requires this file as input to `finalize`, which validates the gates and
their evidence for this execution and pins the file's SHA-256 in the
manifest's `readiness.evidence_sha256` field.

## 14. Finalize and retain the evidence

After automated readiness passes, supply all four original check files,
the separate installed-smoke evidence and the step 13 readiness JSON.

```powershell
$checks = @('--smoke-evidence',$smoke,
    '--final-manifest-evidence','artifacts/final_manifest.json',
    '--launch-evidence','artifacts/launch.json',
    '--ollama-guidance-evidence','artifacts/ollama_guidance.json',
    '--real-model-evidence','artifacts/real_model.json')
& $py tools/signing_manifest.py finalize --manifest $manifest @inputs @returned @checks `
    --readiness-evidence artifacts/release-readiness.json
(Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
& $py tools/signing_manifest.py verify --manifest $manifest @approval @inputs @returned @checks `
    --readiness-evidence artifacts/release-readiness.json
```

Record the displayed SHA-256 of the **final manifest file** separately
in the privately retained evidence inventory for this run. Keep the
pre-signing approval hash from step 4 as well. Plain `verify` also accepts
intermediate states, so its success alone cannot establish completion.

Where practical, have someone other than the person who ran `finalize`
cross-check completion with `verify-final`. Use the external approval values
from step 4 and enter the final hash from the private inventory. Never derive
the expected hash from the file being checked.

```powershell
$retainedHash = Read-Host 'Final manifest SHA-256 from the private evidence inventory'
& $py tools/signing_manifest.py verify-final --manifest $manifest @approval @inputs @returned @checks `
    --readiness-evidence artifacts/release-readiness.json --final-manifest-sha256 $retainedHash
```

For a lightweight completion check without the evidence tree, `require-final`
checks only the final state, external approval pins and retained file hash.

```powershell
& $py tools/signing_manifest.py require-final --manifest $manifest @approval `
    --final-manifest-sha256 $retainedHash
```

Check the separate `final_manifest`, `launch`, `ollama_guidance` and
`real_model` sections. Each requires `result` equal to `pass` and
`evidence_sha256` over its exact JSON bytes. `final_manifest` also records
`appx_manifest_sha256` and `signed_msix_sha256`. Finalization and full
verification read the XML from the signed MSIX and check the observations
against the installed app and execution. Missing, failed, malformed or
mismatched records block completion.

External approval covers only the pre-signing fields. Full automated
verification establishes the internal consistency of the evidence and
confirms the pinned readiness result. Neither proves what the operator
observed. That remains a human gate. Retain the four files, original XML
and supporting observations privately.

Confirm the recorded signed MSIX, returned report, smoke evidence hash,
resolved VCLibs full name and version, observed `msvcp140.dll` hash and size
when present, and UTC finish time. Privately retain the exact source ZIP,
both manifest snapshots, external approval, hosted run and transfer evidence,
disk reports, both MSIX files and SHA-256 sidecars, strict roundtrip and
signing records, Windows 11 WACK XML and JSON, smoke log and JSON, reference
Appx, readiness JSON and cleanup record. Check the retained copies by hash
before disposal. Keep all legal, privacy, codec, listing and public-source
checks in the [release checklist](../STORE_RELEASE_CHECKLIST.md).

**Only the approved strict `EasySort-unsigned.msix` is a Partner Center
submission candidate.** Submission requires Akio's separate authorization
of its exact SHA-256. The signed copy is test evidence only. Never submit or
publish it. This runbook performs no submission.

## Cleanup on success, failure or interruption

On both machines compare the current state with the recorded baseline.
If interrupted, validate the execution ID, full package names, publisher
and policy before recovery. Use `Remove-AppxPackage -Package` with only the
exact recorded app and fallback framework full names that this run added.
Verify their absence and that pre-existing frameworks are unchanged.
Remove only temporary trust entries added for the recorded thumbprint.
Delete the test certificate and key from `easysort-runner`'s
`CurrentUser\My` using the certificate provider's `Remove-Item -DeleteKey`
on that exact certificate. Confirm removal and clear temporary public
certificate copies and transfers. Keep recovery records until residue checks
succeed. After verifying private evidence retention, terminate and dispose
of the temporary OCI instance and its temporary volumes and snapshots.
Never retain an image containing the signing key.
