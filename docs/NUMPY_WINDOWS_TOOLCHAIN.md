# NumPy Windows toolchain and Microsoft runtime review

Status date: 14 November 2026

This is engineering evidence, not a legal opinion. The reviewed NumPy 2.5.4
Windows wheel contains two independently relevant native components:

- `libscipy_openblas64_*.dll`, built with a pinned Rtools GCC toolchain; and
- a renamed copy of Microsoft's `msvcp140.dll`.

The exact evidence is machine-readable in
[`release/windows_numpy_toolchain.json`](../release/windows_numpy_toolchain.json).

## Rtools and GCC corresponding source

The `scipy-openblas64 0.3.34.106.0` build workflow installs Chocolatey's
`rtools 4.0.0.20220206`. That Chocolatey package selects the signed
`rtools40-x86_64.exe` asset from the 6 February 2022 Rtools release and records
its SHA-512. Both the Chocolatey package and installer are additionally pinned
by SHA-256 in the policy.

The installer's package database identifies UCRT64 GCC and GFortran
`10.3.0-9804`. The exact archived packages are retained by the immutable
`r-windows/mirror` Git commit recorded in the policy. Their `.BUILDINFO` files
both declare PKGBUILD SHA-256
`388dcdcbaac1236f6665b60bd6f68620133e3bdf9d369bdec1ac80234dbf9538`.
That digest exactly matches `mingw-w64-gcc/PKGBUILD` at Rtools UCRT commit
`c5344cc8c7e310ee4eee513b2381af2e75d65cb9`. The complete commit, including
all GCC patches, is packaged as a deterministic Git archive by the main source
preparer. GCC 10.3.0 source and its Runtime Library Exception are already
separately retained in the source manifest.

This closes the prior uncertainty about the exact Rtools patch set. It does not
mean the OpenBLAS DLL has been reproduced bit-for-bit from source; final wheel
and application binary hashes remain separate release gates.

## Microsoft C++ runtime in the upstream wheel

The reviewed NumPy wheel carries
`msvcp140-a4c2229bdc2a2a630acdc095b4d86008.dll`:

- SHA-256 `a4c2229bdc2a2a630acdc095b4d86008e5c3e3bc7773174354f3da4f5beb9cde`;
- file version `14.40.33810.0`;
- original filename `msvcp140.dll`.

Microsoft's hash-addressed Visual C++ 2015–2022 Redistributable
`14.40.33810.0` and its embedded English runtime terms are pinned in the
policy. Those end-user terms establish installation and use rights, but they
do not by themselves establish that an arbitrary downstream recipient of a
NumPy wheel may republish the DLL inside another product. EasySort therefore
must not treat this evidence as a downstream redistribution grant.

The standard ZIP build currently retains the DLL and the exact runtime terms;
it remains subject to the manual Microsoft redistribution review recorded in
the release blocker.

## Microsoft Store profile

For the Store profile, EasySort uses Microsoft's official Desktop Bridge
framework instead of redistributing NumPy's renamed `msvcp140.dll`:

```xml
<PackageDependency
  Name="Microsoft.VCLibs.140.00.UWPDesktop"
  MinVersion="14.0.33321.0"
  Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" />
```

These identity values are from Microsoft's official
[C++ runtime framework packages for Desktop Bridge](https://learn.microsoft.com/en-us/troubleshoot/cpp/c-runtime-packages-desktop-bridge)
guidance. The checked-in policy pins Microsoft's exact x64 14.0.33321.0
reference framework package, raises the manifest minimum to that reviewed
version, and records its package and `msvcp140.dll` hashes. Before removing the
renamed wheel DLL, the Store transform must prove that every imported symbol is
exported by that framework. It then rewrites only the validated PE import name
to `msvcp140.dll`, removes the renamed DLL, and records before/after hashes.

The final Store bundle gate rejects any `msvcp140*.dll` file, any remaining
hashed import, or missing/changed transform evidence. A Windows packaged smoke
test must still prove that both EasySort executables and NumPy load with the
declared framework dependency.

The Store workflow and `test_store_profile_windows.bat` now perform the
deterministic transform immediately after PyInstaller, write
`STORE-VCLIBS-EVIDENCE.json`, reverse the rewritten bytes to the exact NumPy
wheel-member hash, run the complete PE inventory, and execute NumPy matrix and
FFT operations in the transformed worker. The policy and evidence hashes are
also bound into the MSIX gate and SPDX SBOM; the SBOM records the external
`Microsoft.VCLibs.140.00.UWPDesktop` dependency.

That unpackaged worker smoke can still load a machine-wide Visual C++ runtime,
so it is not the final Store proof. The Windows Store candidate workflow keeps
the layout produced by the successful unsigned MSIX pack/unpack comparison and
registers that layout through Windows' Developer Mode `Add-AppxPackage
-Register` path. Developer Mode must already be enabled on the hosted runner;
the workflow only checks that state and never changes Appx policy. It first
looks for exactly one compatible runtime: the expected Microsoft name,
publisher, publisher ID/package family and x64 architecture, version at or
above 14.0.33321.0, `IsDevelopmentMode=false`, and `SignatureKind=Store`. An
existing compatible newer version is reused without being removed or
downgraded. Only when no x64 package with that name is registered does CI
install the fixed 14.0.33321.0 reference Appx as a fallback. An existing x64
package that fails the identity, signature, or minimum-version policy stops
the job and must be updated outside CI. It then runs this command through
`Invoke-CommandInDesktopPackage`, rather than launching an unpackaged worker:

```text
EasySortWorker.exe --numpy-vclibs-smoke-test --require-store-framework
```

The strict form enumerates the process modules and accepts only an exact
`msvcp140.dll` path under the x64
`Microsoft.VCLibs.140.00.UWPDesktop_*__8wekyb3d8bbwe` WindowsApps package.
`tools/store_vclibs_installed_smoke.py` owns this live query and launch: it
rejects caller-created logs and package-name claims, requires the package to
report `IsDevelopmentMode=true` and `SignatureKind=None`, verifies that its
install location is the retained roundtrip layout, hashes the registered
Worker against the signed copy's unchanged MSIX member, requires an
unambiguous compatible framework registration, and rejects a nonzero Worker
exit. The live framework must satisfy every identity, architecture, minimum-
version, development-mode, and Store-signature condition above. Inside the
package context, the Worker hashes and sizes the loaded `msvcp140.dll`; the
evidence tool requires its path to equal the live framework install location.
When Windows resolves the reference version, those bytes must also equal the
policy-pinned hash and size. For a newer Store-signed version, the actual hash
and size are retained as observed runtime evidence and are not described as
policy-pinned bytes. The evidence separately records the fixed reference Appx
and the runtime package Windows actually resolved. It binds the log to both
MSIX hashes, the unsigned roundtrip record,
unchanged logical payload, Worker hash, VCLibs transform, binary inventory,
fixed reference Appx, resolved runtime, development certificate thumbprint,
source commit, repository, workflow run ID, and run attempt.

The workflow still signs a separate MSIX copy with a one-day, non-exportable,
self-signed certificate, but only to prove SignTool integrity and the exact
logical derivation from the unsigned package. The certificate remains only in
the current user's `My` store; its chain is expected to remain untrusted. The
signed copy is not installed, no certificate is imported into `Root` or
`TrustedPeople`, and `-AllowUnsigned` or Appx policy weakening is not used.

After removal, the retained JSON and log can be rechecked for internal and
hash consistency, but that replay alone is not independent proof of the past
Windows installation. The live-execution claim is trusted only as part of the
same protected workflow run in which the tool performed the OS query and
package-context launch.

Only after live SignTool verification and that complete reproduction may the
tool set `numpy-toolchain-runtime-review-incomplete` to `resolved: true` in a
generated source manifest. The small evidence/log attachment is required
whenever the resolved manifest is later consumed; the normal MSIX and release
readiness gates reject a missing, changed, different-commit, or worker-mismatched
attachment. The repository's trusted manifest remains unresolved because it
is policy, not a mutable CI result.

The workflow removes the loose package registration, only the exact reference
framework registration that this run added, the ACL-adjusted loose layout, and
the private certificate in a `finally` block, then verifies that none remain.
It never removes or downgrades a compatible framework that was already
installed. It does not export a private key, timestamp the test signature,
call the protected test-signing helper, or
submit/publish either development package. This development-only path is
separate from the protected release job, which installs the exact self-signed
test copy and repeats the strict smoke before Partner Center submission. The
strict roundtrip-verified unsigned MSIX, not that test copy, is submitted.
Development evidence is not submission approval.

CPython's `vcruntime140*.dll` files are a separate runtime-provenance matter.
They are not removed by the NumPy transform and must stay bound to the pinned
CPython Windows runtime artifact and its applicable Microsoft terms.
