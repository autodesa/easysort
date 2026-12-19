# Store automated review-candidate orchestration

Status: engineering workflow implemented; public release remains blocked by
the documented automated, manual, and legal gates.

The manually dispatched workflow
`.github/workflows/prepare-store-review-candidate.yml` joins the expensive
FFmpeg and PDFium rebuilds with the Windows Store-profile build in one GitHub
Actions run.
It is deliberately not a pull-request workflow and it receives no signing or
Partner Center secrets.

## Same-run evidence chain

1. The reusable FFmpeg workflow prepares the exact `store-no-heif`
   corresponding-source bundle from `requirements-windows-store.lock`.
2. Linux rebuilds the reviewed OpenCV FFmpeg relinking target; Windows loads
   the replacement DLL and performs the video smoke test.
3. Final, build, input, smoke, DLL, and nested-source evidence are verified
   again in their upload layout.
4. `tools/store_candidate_handoff.py` inventories every artifact file and
   binds the hashes to the repository, source commit, GitHub workflow run id,
   and run attempt. Its fixed `STORE-CANDIDATE-HANDOFF.json` is included in the
   `ffmpeg-relink-evidence` artifact.
5. In parallel, the PDFium workflow produces `pdfium-immutable-rebuild-evidence`
   with `PDFIUM-REBUILD-HANDOFF.json`. The Windows consumer downloads both
   named artifacts from the current run, verifies their contents and checks
   the repository, commit, run ID and run attempt against its own environment.
   It copies the FFmpeg source bundle, attaches the PDFium materials,
   replaces the wheel's PDFium DLL with the verified rebuild, and runs the
   packaged Worker's PDF smoke test.
6. The exact CPython runtime, Store wheelhouse, Cargo sources, source
   attachments, binary inventory, local-network evidence, and SPDX SBOM are
   generated and reverified before the unsigned MSIX pack/unpack comparison.
   The consumer retains both handoffs in the candidate and records their
   SHA-256 hashes and run identities in `BUILD-INFO.txt`.
7. Windows retains the already roundtrip-verified unsigned layout, checks that
   Developer Mode is already enabled, registers the layout with
   `Add-AppxPackage -Register`, and executes the strict NumPy smoke in package
   context. It reuses exactly one existing Microsoft Store-signed, non-
   development x64 VCLibs runtime at or above the pinned 14.0.33321.0 minimum;
   only if no x64 package with that name is registered does it install the
   fixed reference Appx separately. An ineligible x64 registration fails
   closed and must be updated outside CI.
   The live query requires `IsDevelopmentMode=true`,
   `SignatureKind=None`, the exact loose install location, and the expected
   Worker. The framework must report `IsDevelopmentMode=false` and
   `SignatureKind=Store` together with the exact Microsoft identity, package
   family, x64 architecture, and minimum version. The Worker hashes and sizes
   the loaded `msvcp140.dll`, and the verifier binds its exact path to the live
   framework install location. Reference-version bytes must match the pinned
   policy; a newer resolved version is authenticated by its Microsoft Store
   signature and retains its observed hash and size in evidence. Windows also
   signs a separate MSIX copy with
   an ephemeral, non-exportable certificate solely for SignTool integrity
   verification; its chain remains untrusted and that signed copy is not
   installed. The resulting evidence binds both MSIX files, the unsigned
   roundtrip, Worker/transform/inventory hashes, fixed reference Appx, resolved
   runtime, source commit, and this same run/attempt. Only that verified
   evidence can produce the NumPy blocker resolution handoff. The package,
   only a reference framework this
   run added, the loose layout, and certificate are then removed; a compatible
   pre-existing newer framework is never removed or downgraded. No `Root` or
   `TrustedPeople` trust entry or Appx policy mutation is used.

Before the large source copy and again before MSIX roundtrip, the workflow
uses `tools/store_disk_budget.py` to measure the exact current trees and
require conservative peak-copy headroom plus a 3 GiB reserve. It never makes
the check pass by omitting required source material. Verified same-run native
handoff directories and staging copies are removed once their only consumers
finish. The verified unpacked layout remains only through the development
package-context smoke and is then removed. The two development MSIX files and
package-context smoke records are first retained in the separate
`EasySort-Store-development-installed-smoke-evidence` artifact; after that
upload, their large local MSIX copies are deleted and the protected candidate
artifact carries only the complete `dist/EasySort` tree, the pinned VCLibs
Appx, and disk-budget diagnostics.

A changed, missing, added, renamed, linked, cross-run, cross-commit, standard-
profile, or unresolved FFmpeg artifact stops the consumer. The handoff is an
integrity/provenance control; it is not a signature and does not replace the
protected final signing process.

Both `prepare-store-review-candidate.yml` and `protected-store-release.yml`
set `use_resolved_ffmpeg_evidence` and `use_resolved_pdfium_evidence` to
`true`. A pull request or standalone run of `test-store-profile-windows.yml`
leaves both inputs false and the corresponding rebuild blockers unresolved.

## Deliberate release boundary

The output remains a development review candidate with placeholder identity
and assets and exactly one `Public-Release-Ready: false` field. The primary
candidate is unsigned; its separate SignTool-integrity copy has only the
temporary self-signed development signature described above and is never
installed. Neither may be uploaded to Partner Center. This workflow never:

- changes that field to `true`;
- accepts a CA-issued publisher certificate, PFX, password, signing token, or Store API
  credential;
- marks legal, patent, privacy, commercial, or Partner Center review complete;
- uses the official publisher key, timestamps a package, submits, or publishes
  an MSIX; or
- treats a 14-day GitHub Actions artifact as public corresponding-source
  availability.

The strict public-release roundtrip is a separate protected operation. It
can run only after all automated source and binary blockers are resolved and
the publisher has completed the manual gates in `STORE_RELEASE_CHECKLIST.md`.
A protected self-signed test copy and WACK evidence must then bind the exact
strict-roundtrip unsigned package; evidence from this development review
candidate cannot be relabeled as final test evidence or submission approval.

## Protected signing workflow

`.github/workflows/protected-store-release.yml` automates the remaining
machine work but deliberately stops before submission. It first invokes the
same-run FFmpeg, PDFium and Store-candidate workflows. The candidate artifact
must retain the complete `dist/EasySort` tree; selected evidence files or a
development MSIX alone are not accepted as the strict release input.

Its final job targets a self-hosted Windows x64 runner in the
`microsoft-store-production` GitHub Environment. Configure that Environment
outside the repository with required reviewers. The self-hosted runner must
use GitHub Actions Runner `2.327.1` or newer because every official JavaScript
action in the workflow is pinned to its reviewed Node.js 24 release. Update the
runner before dispatching the protected workflow; GitHub-hosted jobs are
updated by GitHub. Configure the Environment with:

- `EASYSORT_STORE_ASSETS_DIRECTORY`, pointing to the reviewed five final PNG
  files on the protected runner;
- `EASYSORT_TIMESTAMP_URL`, an approved HTTPS timestamp service; and
- the `EASYSORT_CERTIFICATE_THUMBPRINT` Environment secret, identifying a
  self-signed pre-submission test certificate already protected in the
  runner's current-user certificate store.

The dispatch inputs are the exact Partner Center identity, Publisher,
four-part version, display names, and description. A required reviewer must
compare them and the source revision with the manual checklist before allowing
the Environment job to start. Merely creating an Environment with no branch
protection or required reviewer is not equivalent to that review.

After Environment approval, the job performs this fail-closed sequence:

1. download only the current workflow run's candidate, fixed CPython runtime,
   and Store wheelhouse artifacts; verify both transfer SHA-256 sidecars,
   verify the runtime against the committed complete-file manifest and
   python.org metadata, verify the wheel set against the committed Store lock,
   and install the protected job's Python dependencies offline with hashes;
2. run `tools/promote_store_release_bundle.py` with that isolated reviewed
   interpreter, which first verifies the
   false-marked development tree and every resolved source blocker, changes
   exactly one generated `Automated-Release-Content-Verified` field from
   `false` to `true`, keeps `Public-Release-Ready: false`, regenerates the SPDX
   SBOM, and reruns the complete strict input-tree verification;
3. stage final identity and non-placeholder artwork;
4. run the strict MakeAppx pack/unpack comparison;
5. create the self-signed test copy with the protected certificate and
   live-verify it with SignTool;
6. run WACK against the exact signed bytes; and
7. install that exact self-signed test MSIX, reusing a compatible Microsoft Store-
   signed VCLibs runtime or installing the fixed reference Appx only when
   needed, invoke the packaged worker in package context with strict framework
   loading, hash-bind the log, resolved runtime, and installed identity, and
   uninstall only what the test added; and
8. run `tools/release_readiness.py --require-automated`, which requires every
   automated gate but retains all manual gates as `manual_required`.

Before checkout-managed outputs are purged on the persistent self-hosted
runner, the job checks a repository-keyed cleanup record stored outside the
checkout. If an earlier run was interrupted after attempting installation, it
validates that record, removes only the exact recorded identity/publisher and
only the reference VCLibs registration that the interrupted run itself added,
never a compatible inherited runtime, verifies their absence, and then deletes
the record. The install step writes that
record atomically before `Add-AppxPackage`; the `always()` cleanup removes it
only after residue checks pass. Thus checkout cleanup cannot erase the only
recovery information for an interrupted run.

The protected job also measures conservative staging/pack/unpack headroom
before creating final MSIX copies and removes verified staging and unpack
trees immediately after the strict roundtrip. Insufficient disk fails with a
retained size report; it does not enable a thinner package implicitly.

`actions/setup-python` is used only to bootstrap the standard-library runtime
verifier. It is not the interpreter that promotes, packages, signs, or checks
release evidence. Those steps all use the same-run CPython 3.14.10 archive and
Store wheelhouse after their committed manifests, locks, and hashes pass.

Promotion is transactional for `BUILD-INFO.txt` and the SPDX document. It
rolls both back if SBOM regeneration or strict verification fails. The tool
has no option to approve a legal, privacy, patent, commercial, or Store gate.

The resulting artifact is named
`EasySort-protected-store-submission-and-test-evidence-manual-submission-required`.
The workflow
contains no Partner Center credential or upload call and does not create a
GitHub Release. The publisher must inspect and explicitly authorize the exact
strict roundtrip-verified `EasySort-unsigned.msix` hash before performing the
separate Partner Center submission. `EasySort-signed.msix` and its evidence are
for WACK and local installation validation only and must not be submitted.

## Large corresponding-source artifacts

The current reviewed source bundle is already hundreds of megabytes and the
complete PDFium dependency graph can make it substantially larger. Keeping it
inside a development candidate is useful for testing, but forcing every source
archive into the commercial MSIX may be impractical.

An official thin-package mode is therefore not enabled automatically. Before
using one, obtain the required license review and implement a fail-closed gate
that proves all of the following for the exact submitted binary:

- the complete, hash-matching source/relink/wheel materials are published in
  the same release at stable, unauthenticated HTTPS URLs and are available at
  no charge;
- the installed MSIX retains all license notices, the trusted manifests,
  hashes, build/source instructions, and the exact public URLs;
- the materials were fetched and reverified from outside the publisher
  account; and
- the chosen distribution method satisfies GPLv3 section 6 and every
  applicable LGPL and third-party condition.

Until those checks and the manual legal gate exist, the MSIX builder continues
to require the in-package materials. A temporary workflow artifact or a URL
placeholder is never accepted as an external-source substitute.
