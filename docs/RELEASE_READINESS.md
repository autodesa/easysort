# Machine-readable release readiness report

`tools/release_readiness.py` combines the separate Windows and Store evidence
checks into one deterministic report. It inspects inputs but does not sign,
upload, publish, submit, delete, or modify any release artifact.

Run the development report from the repository root with Python 3.11+
and the `packaging` library available.

```bash
python3 tools/release_readiness.py --report-only --json
```

The default mode returns a nonzero exit code even when every automated gate
passes. Human approvals are recorded outside the checker. `--report-only`
returns success after generating a report, including one with blocked gates.
Use it only for diagnostics. Add `--output artifacts/release-readiness.json`
to save the same report.

The [manual signing runbook](MANUAL_SIGNING_RUNBOOK.md) uses a narrower
exit mode after external approval.

```powershell
python tools/release_readiness.py --require-automated `
  --bundle build/protected-candidate/dist/EasySort `
  --signing-manifest artifacts/SIGNING-MANIFEST.json `
  --output artifacts/release-readiness.json
```

`--require-automated` returns success only when every automated gate passes.
It does **not** alter the report: `ready_for_public_store_release` remains
`false`, every human gate remains `manual_required`, and
`manual_approval_required` remains `true`. The option is mutually exclusive
with `--report-only`.

## Diagnosing a checkout before the Windows build

The report checks the working tree, the staged Store application in
`dist/EasySort/`, and package evidence in `artifacts/`. A clean checkout
alone cannot pass any of the automated gates. Start with the
`required_documents` gate. Its optional `missing` object lists absent or
unsafe files, grouped by origin. Empty groups are omitted.

| Group | Paths relative to | What to check |
| --- | --- | --- |
| `repository` | Project root | Restore the missing original or correct its tracked path. This includes the source of every commit-bound copy. |
| `bundle_copies` | Store application | Check the staging step against `REPOSITORY_BOUND_FILES` in `tools/build_msix.py`. For example, `release/README.md` becomes `Third-Party Sources/README.md`. |
| `bundle_generated` | Store application | Check the build or extraction step. For example, the pinned Windows CPython archive supplies `PYTHON-RUNTIME-LICENSE.txt`. |

Three gates also report their own missing outputs. Once these files exist,
each gate runs its full verifier.

| Gate | Required output and origin |
| --- | --- |
| `third_party_compliance_bundle` | `tools/build_compliance.py` generates `THIRD_PARTY_NOTICES.md` and `Third-Party Licenses/manifest.json` from the installed Store wheels and reviewed Windows runtime. It checks the full `python/` and `runtime/` license trees and requires an application copy of PDFium even when a rebuild attachment is present. |
| `third_party_sources` | `Third-Party Sources/manifest.json` is generated from [the reviewed source inputs](../release/README.md). Keep the generated `archives/`, `licenses/`, Cargo, PDFium, FFmpeg and VCLibs attachments. Only the generated manifest can record successful build checks. The passing report counts downloads in `source_count` and Git archives in `git_source_count`. |
| `spdx_sbom` | `tools/build_spdx_sbom.py` reproduces [`EASYSORT-SPDX-SBOM.spdx.json`](SPDX_SBOM.md) from the exact commit, lock, wheelhouse manifest, generated source materials, VCLibs evidence and complete Windows PE inventory. |

The [Store workflows](STORE_RELEASE_ORCHESTRATION.md) assemble these inputs.
Never copy the trusted manifest over the generated one or fill in a missing
file with a placeholder.

## Automated evidence

The report independently checks:

- required repository and package documents;
- the exact Store-lock/runtime-derived third-party notice and license tree,
  including rejection of missing, changed, additional, or stale files;
- `Automated-Release-Content-Verified: true` together with
  `Public-Release-Ready: false` in `BUILD-INFO.txt`, so machine verification is
  explicit without embedding a claim of human submission authorization; every
  packaged policy document and Store lock must be byte-identical to
  `Source-Commit`, the packaged source ZIP logically identical to `git archive`
  for that commit, and the wheelhouse manifest derived from that exact lock;
- the [local-only source audit](LOCAL_ONLY_NETWORK_AUDIT.md) reproduced from
  the packaged source ZIP, commit, Store lock and policy;
- all trusted third-party source archives, extracted license materials, and
  source-manifest blockers;
- the complete Windows PE inventory, including wheel payloads, transformed
  NumPy binaries, the Windows runtime, and verified rebuilds;
- the regenerated SPDX 2.3 document and its per-PE file records;
- a resolved NumPy/VCLibs source blocker only when its development loose-
  registration smoke attachment matches the current Worker, policy, transform,
  binary inventory, source commit, fixed Microsoft reference framework,
  strictly authenticated resolved runtime, and package-context log, including
  the loaded runtime path, hash, and size;
- the Store dependency/bundle profile that omits the named HEIC/HEIF stack;
- the fixed FFmpeg rebuild and its bound Windows replacement smoke test;
- strict MakeAppx pack/unpack evidence plus an independent inspection of the
  exact unsigned package, final identity/artwork, and complete release tree;
- a single hash-bound chain from the strict unsigned roundtrip through the
  SignTool-verified self-signed test MSIX to that test copy's explicit WACK `PASS`
  report; and
- the self-signed test MSIX's installed-package VCLibs smoke evidence, bound to
  the signed hash, signing evidence, source commit, fixed reference framework
  Appx, Store-authenticated runtime package, package identity, worker,
  matrix/FFT result, and loaded `msvcp140.dll` path/hash/size.

The final chain requires `EasySort-signed.msix.signing.json` from
`tools/sign_msix.py` and `wack-report.xml.evidence.json` from
`tools/run_wack.py`. A signed package, signing record, or PASS XML copied from a
different run cannot satisfy the gate.

For the protected test-signed-package gate, the checker does not trust those JSON/XML
sidecars alone. On Windows it invokes the installed SignTool against the exact
signed bytes, compares every logical signed-package member with the unsigned
input (allowing only the canonical `AppxSignature.p7x` and
`AppxMetadata/CodeIntegrity.cat` files generated by SignTool, while recording
both files' hashes and sizes), and structurally verifies that SignTool changed
`[Content_Types].xml` only by adding those two files' exact expected
`Override` elements. Every other member, including `AppxBlockMap.xml`, remains
byte-identical. By default it also reruns the installed App Certification
Kit into a temporary report. With `--signing-manifest`, it keeps the live
SignTool check and verifies the returned Windows 11 WACK XML PASS, package
and report records against the signed MSIX and approved manifest without
rerunning WACK on the signing instance. Akio runs WACK on his Windows 11
PC. Windows Server 2022 results do not qualify.

The manual runbook additionally installs the exact self-signed test copy.
It reuses exactly one compatible Microsoft Store-signed, non-development x64
VCLibs runtime at or above the pinned 14.0.33321.0 minimum, or installs the
fixed reference Appx only when no x64 package with that name is registered. An
ineligible x64 registration fails closed instead of being replaced. The
evidence tool itself queries the live
Appx registrations, hashes the installed Worker, runs `EasySortWorker.exe`
through `Invoke-CommandInDesktopPackage` with
`--numpy-vclibs-smoke-test --require-store-framework`, records the loaded
framework runtime's exact path, SHA-256, and size in
`SIGNED-MSIX-INSTALLED-VCLIBS-SMOKE.json`. The operator removes only the app
and any reference framework registration added by this run, preserving a
compatible pre-existing runtime. The readiness checker reconstructs this
evidence and live-verifies the signed bytes again. Replaying the retained JSON
and log later proves their byte-level consistency, not the historical Windows
installation by itself. In split mode the tool binds the query and launch to
the approved public revision and manual execution ID. This technical test
does not replace the manual clean-machine Ollama and runtime-network
observation.

Missing evidence is reported as `blocked`; it is never treated as an expected
success merely because a build is labelled development-only.

## Human gates cannot be self-approved

The JSON always keeps legal, patent, privacy, Partner Center, signing custody,
public-URL, listing, market, pricing, and submission decisions as
`manual_required`. There is intentionally no command-line flag or unsigned
attestation file that changes them to `passed`. A locally edited JSON report is
therefore not authorization to publish.

Do not dispatch `.github/workflows/protected-store-release.yml`. Follow the
[manual signing runbook](MANUAL_SIGNING_RUNBOOK.md) on an isolated instance.
Akio approves the exact public SHA and pre-signing manifest hash before signing.
The exact unsigned MSIX still requires separate publisher authorization
before Partner Center submission; the self-signed copy and its evidence are
retained only for WACK and installation validation.
