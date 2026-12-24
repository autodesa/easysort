# MSIX roundtrip and certification validation

This is the automated validation boundary between an EasySort staging
directory and signing. It does not override any source, license, patent,
privacy, or Partner Center release gate.

## Windows SDK smoke test

The workflow
`.github/workflows/test-msix-toolchain-windows.yml` creates a development-only
fixture and runs the installed Windows SDK through this sequence:

1. render and validate `AppxManifest.xml`;
2. `MakeAppx.exe pack`;
3. SHA-256 the unsigned package;
4. `MakeAppx.exe unpack`;
5. compare every staged file path, size, and SHA-256 with the unpacked copy;
6. reject path collisions, unexpected files, changed files, and unexpected
   `AppxSignature.p7x` or `AppxMetadata/CodeIntegrity.cat` signing footprints;
7. record unsigned roundtrip evidence; and
8. confirm that the Windows App Certification Kit CLI is installed.

The fixture is never uploaded or treated as a release package.

## Strict release roundtrip

On a protected Windows release runner, first create the staging directory with
`tools/build_msix.py --stage-only`. That command refuses unresolved release
blockers and requires `Automated-Release-Content-Verified: true` together with
`Public-Release-Ready: false`; the latter keeps human submission authorization
outside the package. It also requires the `store-no-heif` profile,
`requirements-windows-store.lock`, and
`WINDOWS-STORE-WHEELHOUSE-MANIFEST.json`; standard-profile dependency evidence
is rejected.

Then package and recheck it using the exact Partner Center values:

    .\.python-runtime\python.exe tools\verify_msix_roundtrip.py package `
      --staging build\msix\staging `
      --output artifacts\EasySort-unsigned.msix `
      --unpack-dir build\msix\unpacked `
      --identity-name "IDENTITY_FROM_PARTNER_CENTER" `
      --publisher "PUBLISHER_FROM_PARTNER_CENTER" `
      --version "1.0.0.0" `
      --strict-release

`--strict-release` runs the repository-trusted corresponding-source, binary
inventory, and deterministic SPDX SBOM checks both before packing and after
unpacking. It also recreates the first-party local-network evidence from the
exact packaged source archive, Store lock, reviewed policy, and source commit.
The same pass verifies the packaged NumPy toolchain policy and reversible
Store VCLibs transform evidence; the private renamed MSVC runtime is forbidden.
A manifest contained inside the package cannot resolve its own audit blockers.

The command produces an unsigned `.sha256` file and a
`.msix.roundtrip.json` evidence file only after the unpacked package matches
the staging directory.

The integrated workflows run `tools/store_disk_budget.py` before source-copy
and MSIX-copy peaks. The report records exact tree sizes, planned additional
copies, free bytes, reserve, and any shortfall. A failure means the runner must
be given more disk; required corresponding-source material is not silently
removed. Once roundtrip comparison succeeds, the workflow deletes the now
redundant staging directory but retains the verified unpacked layout through
the development package-context smoke. The layout is removed by exact
workspace-relative path during that step's cleanup.

`test_store_profile_windows.bat` and
`.github/workflows/test-store-profile-windows.yml` exercise the same package
shape as an explicitly blocked development candidate. They use placeholder
identity/assets, keep `Public-Release-Ready: false`, and never set
`Automated-Release-Content-Verified: true`. The GitHub workflow
makes a second MSIX copy and signs it only with a one-day, non-exportable,
self-signed certificate for strict SignTool integrity verification. Its chain
remains untrusted, the certificate stays only in the current user's `My`
store, and that signed copy is not installed. Instead, after a read-only check
that Developer Mode is already enabled, Windows registers the retained
roundtrip layout with `Add-AppxPackage -Register`. Windows reuses exactly one
compatible Microsoft Store-signed, non-development x64 VCLibs runtime at or
above the pinned 14.0.33321.0 minimum. Only when no x64 package with that name
is registered does it install the fixed reference Appx separately; an
ineligible x64 registration fails closed and must be updated outside CI. It
runs the strict Worker smoke through
`Invoke-CommandInDesktopPackage`, records hash-bound evidence, and removes the
package registration, only the exact reference framework registration it
added, loose layout, and certificate in a `finally` block. It never removes or
downgrades a compatible pre-existing runtime, adds `Root` or `TrustedPeople`
trust, uses `-AllowUnsigned`, or changes Appx policy.

The evidence tool—not caller-supplied package names or a prewritten log—queries
the live Appx state, requires the application to report
`IsDevelopmentMode=true` and `SignatureKind=None`, requires the VCLibs
framework to report `IsDevelopmentMode=false` and `SignatureKind=Store`,
the exact Microsoft identity/package family, x64 architecture, and minimum
version, hashes the registered Worker, and owns the package-context launch.
The Worker hashes and sizes the loaded `msvcp140.dll`, whose path must equal
the live framework install location. Reference-version bytes must equal the
pinned policy; for a newer resolved version, the Store signature authenticates
the package and its observed runtime hash/size are retained in evidence.
Later offline replay verifies this trusted workflow transcript for consistency;
it does not independently recreate the historical registration.

That temporary signature is not made by `tools/sign_msix.py`, is not
timestamped, is not an official publisher signature, and is never submitted
or published. The certificate/private key is never uploaded. The run-scoped
`EasySort-Store-development-installed-smoke-evidence` cache, exported to a
draft release in the joined run, includes both MSIX hashes, the fixed reference
Appx and the Store-authenticated runtime Windows resolved, the strict log, and
a source-manifest resolution attachment so the technical
VCLibs blocker can be reproduced without treating it as Store approval.

## Signing and WACK

Create the test-signed copy only from the verified unsigned package, using the
protected signing job and `tools/sign_msix.py`. Signing changes the package
hash. Retain both hashes, but submit the strict roundtrip-verified unsigned
MSIX to Partner Center; do not submit or publicly distribute the self-signed
test copy.
The helper writes `EasySort-signed.msix.signing.json`, which binds the strict
roundtrip evidence, release identity/content hashes, unchanged logical package
files, the canonical `AppxSignature.p7x` and
`AppxMetadata/CodeIntegrity.cat` paths/hashes/sizes, and the input hash to the
SignTool-verified output hash. The content-types record is accepted only when
SignTool added the exact expected signature and catalog `Override` elements;
`AppxBlockMap.xml` and every other existing member remain byte-identical. It
refuses a
development identity, placeholder artwork, a missing
`Automated-Release-Content-Verified: true` marker, or any embedded
`Public-Release-Ready` value other than `false`; there is no
development-signing escape switch.

Run the Windows App Certification Kit against that self-signed test package:

    .\.python-runtime\python.exe tools\run_wack.py test `
      artifacts\EasySort-signed.msix `
      --report artifacts\EasySort-wack-report.xml

The wrapper accepts the result only when `appcert.exe` exits successfully and
the XML report explicitly and unambiguously records `OVERALL_RESULT=PASS`.
It also writes `EasySort-wack-report.xml.evidence.json`, binding the exact
signed package hash to the exact XML report hash. The release-readiness checker
requires the complete roundtrip -> signing -> WACK hash chain and rejects a
PASS report copied from another package. It independently runs the installed
SignTool verifier and App Certification Kit again; copied or hand-written
JSON/XML sidecars cannot substitute for live platform verification. The gate
fails closed on a non-Windows machine or when either SDK tool is unavailable.
Retain both evidence JSON files, the report, and both packages.

Partner Center submission and test-certificate custody remain manual,
authorized release actions. These tools do not contain or request a PFX,
password, private key, Partner Center token, or Store upload credential.

## Protected automation boundary

The manually dispatched
`.github/workflows/protected-store-release.yml` wires these commands together
on a protected self-hosted Windows runner. Its
`microsoft-store-production` GitHub Environment must be configured externally
with required reviewers, reviewed final artwork, a timestamp URL, and an
already protected self-signed test certificate. The repository cannot configure or
self-approve those controls. The runner must be GitHub Actions Runner
`2.327.1` or newer so the workflow's reviewed Node.js 24 actions can start.

Before strict staging, `tools/promote_store_release_bundle.py` accepts only a
complete same-run development bundle whose dedicated source blockers have all
been resolved and reverified. It changes only the generated
`Automated-Release-Content-Verified` field from `false` to `true`, keeps
`Public-Release-Ready: false`, regenerates the SBOM that binds those fields,
and runs the full strict input verifier. A failure restores both owned files.
This promotion is a machine-verification transition; it is not a legal,
submission, or publication approval.

After signing and WACK, the workflow installs the exact self-signed test copy,
reusing a compatible Store-signed VCLibs runtime or installing the fixed
reference Appx only when no x64 package with that name is registered. An
ineligible x64 registration fails closed instead of being replaced. It invokes
the packaged worker in package
context and records the strict framework-load log with
`tools/store_signed_install_smoke.py`. A `finally` path removes the app and
only the exact reference framework registration added by the test; it never
removes an inherited compatible runtime, and cleanup failure fails the job. It
then runs:

    python tools/release_readiness.py --require-automated

That exit mode fails if any automated gate is blocked, while the retained JSON
continues to say `ready_for_public_store_release: false`, keeps every manual
gate as `manual_required`, and requires a separate explicit Partner Center
submission decision. The workflow uploads evidence only; it has no Store or
GitHub Release publication step.
