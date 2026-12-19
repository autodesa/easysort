# Microsoft Store codec profile

Status: implemented and continuously verified by Windows CI; every exact
release candidate must pass the same gates again before publication.

EasySort now has two explicit build profiles:

- `standard` keeps the existing HEIC/HEIF support through `pillow-heif`.
- `store-no-heif` omits `pillow-heif`, libheif, libde265, and x265. HEIC and
  HEIF files are not opened and are skipped.

The Store profile is the current technical mitigation for the unresolved HEVC
patent-distribution question. It does not claim that Microsoft or any patent
pool has granted a license. The standard build remains unchanged.

This profile removes the HEIC/HEIF stack only. EasySort still uses the
OpenCV FFmpeg plugin for supported video files, and that binary may contain
additional patented video decoders, including HEVC decoding code. The separate
FFmpeg/native-binary audit and patent review therefore remain release gates;
passing this profile is not complete patent clearance.

## User-visible behavior

The Store GUI displays a localized notice in English, Japanese, or Simplified
Chinese. The processing log also states in English that HEIC/HEIF is disabled.
Users can convert those files to JPEG, PNG, TIFF, WebP, or another supported
format before sorting them.

## Reproducible dependency boundary

`requirements-windows-store.lock` is the reviewed Windows lock with exactly
`pillow-heif` removed. Its packaged manifest is named
`WINDOWS-STORE-WHEELHOUSE-MANIFEST.json`; the standard lock and standard
manifest name are rejected from Store bundles. `tools/verify_store_profile.py`
rejects:

- `pillow-heif` in the Store lock;
- any other dependency difference from the reviewed standard lock;
- references to pillow-heif, libheif, libde265, or x265 in the top-level
  `THIRD_PARTY_NOTICES.md` or in paths outside `Third-Party Sources/`;
- any app-local `ucrtbase.dll`, `api-ms-win-core-*.dll`, or
  `api-ms-win-crt-*.dll`, including a copy placed under source-evidence
  directories; and
- a worker that does not report `store-no-heif` with HEIC/HEIF disabled.

The generated corresponding-source manifest is separately bound to
`store-no-heif`, the Store lock SHA-256, and its exact package count. Its
source archives are a conservative superset, but the reviewed target wheel set
removes the `pillow-heif` wheel. The nested pydantic-core Cargo bundle is
prepared and verified offline in both build paths.

`EasySortStore.spec` selects the profile, adds a runtime hook that pins it, and
explicitly excludes the `pillow_heif` module from both executables.

## Windows system UCRT boundary

The MSIX targets Windows Desktop `10.0.19041.0` or later. On that target the
Universal C Runtime (UCRT) is a Windows component serviced by Windows Update;
Microsoft documents this deployment boundary in
[Universal CRT deployment](https://learn.microsoft.com/en-us/cpp/windows/universal-crt-deployment).
PyInstaller also collects app-local UCRT/API-set copies for older-Windows
compatibility, which the Store package does not need.

For the Store profile only, `EasySort.spec` removes the exact 44-file UCRT
inventory reviewed for the pinned PyInstaller 6.22.3 and CPython 3.14.10 build
from both GUI and Worker analyses before `MERGE`. The standard profile remains
unchanged. The removal list is intentionally exact, while the final bundle
check uses the broader UCRT/API-set pattern. A future PyInstaller inventory
change therefore remains in the bundle and fails validation for explicit
review instead of being silently removed.

This is a packaging exclusion, not a binary-origin exemption.
`WINDOWS-BINARY-INVENTORY.json` must still hash-classify every PE file that is
actually packaged. The Store verifier fails if an app-local UCRT/API-set copy
reappears, and the existing unpackaged Worker smoke, development loose-
registration smoke, and protected self-signed test-MSIX smoke verify that the
supported Windows runtime loads the application successfully. For development
CI, that proof uses the roundtrip-verified loose registration; only the
protected final gate installs the self-signed test copy derived from the exact
unsigned Store-submission MSIX.

## Developer validation on Windows

Run:

    test_store_profile_windows.bat

This performs unit tests, a PDF smoke test, dependency checks, bundle scanning,
profile-specific notices, corresponding-source/Cargo verification, the
reversible NumPy-to-Store-VCLibs transform, a transformed NumPy calculation
smoke test, rejection of app-local UCRT/API-set copies, a complete binary
inventory, and an unsigned MSIX pack/unpack comparison. The result uses
placeholder identity/assets, is explicitly marked
`Public-Release-Ready: false`, and must not be submitted.

The `Test Windows Store codec profile` GitHub Actions workflow performs the
same validation and retains the unsigned development candidate as short-lived
CI evidence. It registers the already roundtrip-verified unsigned layout with
Developer Mode and reuses one compatible Microsoft Store-signed x64 VCLibs
runtime at or above the pinned 14.0.33321.0 minimum. Only when no x64 package
with that name is registered does it install the fixed reference Appx; an
ineligible x64 registration fails closed. It runs the strict smoke in package
context, records the resolved runtime path/hash/size, and then removes the
registration, layout, and only a reference framework this run added. A
compatible pre-existing newer framework is never downgraded or removed. A
separately signed copy is used only for SignTool integrity checking:
its ephemeral, non-exportable certificate remains untrusted in the current
user's `My` store, and the signed copy is not installed. The workflow does not
add `Root` or `TrustedPeople` trust, weaken Appx policy, use the official
publisher key, timestamp, submit, or publish that development package. A
public Store release remains blocked until all automated and manual protected
test-signing, privacy, Partner Center, patent, and legal release gates are complete.

The build-time NumPy smoke may load a machine-wide runtime and therefore does
not resolve the development package-context VCLibs gate. CI now automates the
development package check documented in
[`NUMPY_WINDOWS_TOOLCHAIN.md`](NUMPY_WINDOWS_TOOLCHAIN.md) and requires the
exact Microsoft WindowsApps framework path. The protected release job must
repeat it by installing the exact self-signed test copy before submission; the
strict roundtrip-verified unsigned MSIX is the file submitted to Partner
Center. That protected path is separate from the development loose registration.

## Future Windows codec option

Windows Imaging Component plus Microsoft's separately installed HEIF/HEVC
extensions may permit HEIC support without redistributing the current native
stack. That path has not been implemented because application access, user
installation requirements, Store behavior, and patent scope still require
Windows testing and written review. Until then, the Store profile fails closed
by skipping HEIC/HEIF.
