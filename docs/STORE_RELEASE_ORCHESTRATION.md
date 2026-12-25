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

Each handoff uses an Actions cache keyed by
`easysort-run-${{ github.run_id }}-${{ github.run_attempt }}-<name>`.
Reusable workflows share the caller's run ID and attempt. Producers save
immediately, before local cleanup. Consumers require the exact key and fail
on a miss. Rerun the complete chain when a fresh attempt needs earlier
outputs. The material caches keep their independent, input-based keys.

1. The reusable FFmpeg workflow prepares the exact `store-no-heif`
   corresponding-source bundle from `requirements-windows-store.lock`.
2. Linux rebuilds the reviewed OpenCV FFmpeg relinking target and saves
   `ffmpeg-relink-build`. Windows restores it, loads the replacement DLL
   and performs the video smoke test.
3. Final, build, input, smoke, DLL, and nested-source evidence are verified
   again in their handoff layout.
4. `tools/store_candidate_handoff.py` inventories every evidence file and
   binds the hashes to the repository, source commit, GitHub workflow run id,
   and run attempt. Its fixed `STORE-CANDIDATE-HANDOFF.json` is included in the
   `ffmpeg-relink-evidence` cache.
5. In parallel, the PDFium workflow produces `pdfium-immutable-rebuild-evidence`
   with `PDFIUM-REBUILD-HANDOFF.json`. The Windows consumer restores both
   named evidence caches, verifies their contents and checks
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
package-context smoke records go into the separate
`EasySort-Store-development-installed-smoke-evidence` cache before Windows
deletes the large local MSIX copies. The
`EasySort-Store-development-candidate-do-not-submit` cache carries only the
complete `dist/EasySort` tree, the pinned VCLibs Appx, and disk-budget
diagnostics. The `EasySort-Store-profile-Windows-x64-wheelhouse` cache
holds the Store wheels, fixed CPython archive, transfer hashes and metadata.

A changed, missing, added, renamed, linked, cross-run, cross-commit, standard-
profile, or unresolved FFmpeg evidence set stops the consumer. The handoff is an
integrity/provenance control; it is not a signature and does not replace the
protected final signing process.

Both `prepare-store-review-candidate.yml` and `protected-store-release.yml`
set `use_resolved_ffmpeg_evidence` and `use_resolved_pdfium_evidence` to
`true`. A pull request or standalone run of `test-store-profile-windows.yml`
leaves both inputs false and the corresponding rebuild blockers unresolved.

## Joined run export

Only `prepare-store-review-candidate.yml` exports evidence to the draft
`store-evidence-run-<run_id>-<run_attempt>`. In parallel with the native
producers, `prepare-evidence-draft` finds or creates the unique draft and
records its release ID. Each exporter waits for that ID and its own producer
to finish, even if the producer fails. The two native exporters run one at
a time within an attempt to avoid concurrent writes.

- `export-ffmpeg-evidence` restores the relink build and smoke evidence.
- `export-pdfium-evidence` restores the immutable rebuild evidence and any
  `pdfium-gn-gen-failure-log`.
- The Windows candidate waits for both native producers and their exports.
  It still requires exact hits on both native evidence caches.
  `export-candidate-evidence` then restores the wheelhouse, installed smoke
  evidence and unsigned candidate.

Before writing, the exporters and final job require one unpublished draft
with the recorded ID, the exact run and attempt in its name and tag, and
`target_commitish` equal to the run's head SHA. For each available set, the
exporters append a ZIP or numbered parts and a `<set>.sha256` file covering
those assets.
Uploads target that release ID and never overwrite existing assets.
The draft can be incomplete while the run is active.

After all three producers and their exports finish, `export-run-evidence`
checks the draft's asset list against the per-set checksums, even on producer
failure. Every successful producer's normal outputs are required. The GN log
is always optional. The job summary reports each set's status, whether it
was required and its ZIP byte count. Missing required sets or unverified
assets fail the gate before the job uploads `SHA256SUMS.txt` and `notes.md`.
Verified partial evidence from failed producers can still appear in these
files. The final job rechecks the draft body and the full asset list,
including API SHA-256 digests for ZIPs or parts, checksum files, notes and
the combined manifest.

Only `prepare-evidence-draft`, the three exporters and the final job have
`contents: write`. Only the final job has `actions: write`. It attempts to
delete caches for the current run ID and attempt only after all producers
and exporters succeed and final verification passes. Failed or interrupted
verification leaves the draft and remaining caches in place. Cleanup warnings
appear in the summary.

The native exports preserve evidence before the large Windows build can
evict it. The 10 GB repository limit can still evict a cache before an
exporter or consumer restores it. Unused entries expire after seven days.
The cache API cannot download the archives. Standalone, pull-request and
protected runs have no draft exporter. Their run caches may need separate
cleanup once all consumers have finished.

**Never dispatch a new joined run until the previous export has finished
and the cache list API confirms its run caches are gone.** Check for other
leftovers too, since eviction can remove evidence still needed in a job.

## Coordinator retrieval and cleanup

Use one Bash session from a checkout of the run's head commit with
authenticated `gh`, `jq`, GNU coreutils and `unzip`. Keep each attempt
separate. Start with an unused
`~/workspace/easysort-evidence/store-candidate-<run_id>-<attempt>/` directory.

1. Wait for the final job to finish, then list the draft's assets via the
   API. Check the notes against the Actions run, including the attempt,
   head SHA and expected sets. Use the release list so drafts are visible
   to an authorized account.

   ```bash
   set -euo pipefail
   export LC_ALL=C
   repo=autodesa/sort_photos_ai
   read -rp 'Run ID and attempt, separated by a space > ' run_id attempt
   [[ $run_id =~ ^[1-9][0-9]*$ && $attempt =~ ^[1-9][0-9]*$ ]]
   tag="store-evidence-run-$run_id-$attempt"
   root="$HOME/workspace/easysort-evidence/store-candidate-$run_id-$attempt"
   mkdir -p "$HOME/workspace/easysort-evidence"
   mkdir "$root" "$root/assets"
   release_id=$(gh api --paginate "repos/$repo/releases?per_page=100" |
     jq -ers --arg tag "$tag" '[.[][] | select(.tag_name == $tag)] |
       select(length == 1 and .[0].draft == true) | .[0].id')
   release="repos/$repo/releases/$release_id"
   gh api "$release" --jq .body
   gh api --paginate "$release/assets?per_page=100" \
     --jq '.[] | [.id, .name, .size] | @tsv' | tee "$root/assets.tsv"
   ```

2. Download every asset, including `SHA256SUMS.txt`, by its asset ID.

   ```bash
   while IFS=$'\t' read -r id name size; do
     [[ $name == SHA256SUMS.txt || $name == notes.md ||
        $name =~ ^[a-zA-Z0-9-]+\.(sha256|zip(\.part[0-9]{2})?)$ ]]
     gh api -H 'Accept: application/octet-stream' \
       "repos/$repo/releases/assets/$id" > "$root/assets/$name"
     [[ $(stat -c %s "$root/assets/$name") == "$size" ]]
   done < "$root/assets.tsv"
   ```

3. Verify that the combined manifest covers every other asset, including
   `notes.md` and the per-set checksums. Check the hashes and compare each
   set's checksum file with the combined manifest **before** reassembly.
   Stop on any discrepancy and preserve the draft. A draft with only the
   notes and combined manifest has no evidence to audit.

   ```bash
   (
     cd "$root/assets"
     [[ -s SHA256SUMS.txt && -s notes.md ]]
     listed=$(awk '$2 != "SHA256SUMS.txt" {print $2}' ../assets.tsv | sort)
     hashed=$(awk '{print $2}' SHA256SUMS.txt | sort)
     [[ $listed == "$hashed" ]]
     sha256sum --check --strict SHA256SUMS.txt
     shopt -s nullglob
     for payload in *.zip *.zip.part??; do
       [[ -s ${payload%.zip*}.sha256 ]]
     done
     for sums in *.sha256; do
       expected=$(awk -v zip="${sums%.sha256}.zip" \
         '$2 == zip || index($2, zip ".part") == 1' SHA256SUMS.txt | sort)
       actual=$(sort "$sums")
       [[ -n $expected && $actual == "$expected" ]]
     done
   )
   ```

4. Reassemble ZIPs over 1,900,000,000 bytes in numeric order starting at
   `.part00`. Extract each set into its own directory to preserve the
   handoff roots and avoid collisions between sets.

   ```bash
   (
     cd "$root/assets"
     shopt -s nullglob
     for first in *.zip.part00; do
       zip=${first%.part00}
       cat "$zip".part[0-9][0-9] > "$zip"
     done
     for zip in *.zip; do
       unzip -q "$zip" -d "$root/${zip%.zip}"
     done
   )
   ```

5. Run the usual local verifications against the matching source revision.
   For a complete run, start with these checks. For a failed run, verify
   available sets and retain the failure diagnostics. Missing evidence
   cannot satisfy a gate.

   ```bash
   sha=$(git rev-parse HEAD)
   ffmpeg="$root/ffmpeg-relink-evidence"
   pdfium="$root/pdfium-immutable-rebuild-evidence"
   python tools/store_candidate_handoff.py verify --artifact-root "$ffmpeg" \
     --repository "$repo" --source-commit "$sha" --run-id "$run_id" \
     --run-attempt "$attempt" --evidence "$ffmpeg/STORE-CANDIDATE-HANDOFF.json"
   python tools/rebuild_pdfium_pinned.py verify-handoff --root "$pdfium"
   jq -e --arg repo "$repo" --arg sha "$sha" --argjson id "$run_id" \
     --argjson attempt "$attempt" '.repository == $repo and .source_commit == $sha
       and .workflow_run_id == $id and .workflow_run_attempt == $attempt' \
     "$pdfium/PDFIUM-REBUILD-HANDOFF.json"
   for set_dir in EasySort-Store-profile-Windows-x64-wheelhouse \
                  EasySort-Store-development-installed-smoke-evidence; do
     # Read both Windows and Unix line endings without editing the sidecars.
     (cd "$root/$set_dir" && cat *.sha256 | tr -d '\r' | sha256sum --check --strict -)
   done
   ```

   Check the candidate's `dist/EasySort/BUILD-INFO.txt` against both
   handoffs and repeat the source, binary, SBOM and
   [installed-smoke checks](../packaging/msix/VALIDATION.md). Keep all
   manual and [readiness gates](RELEASE_READINESS.md) in force.

6. After verification and local retention, confirm that the same release
   is still a draft, then delete only that draft by ID. Never publish it.

   ```bash
   gh api "$release" | jq -e --arg tag "$tag" '.draft == true and .tag_name == $tag' &&
     gh api --method DELETE "$release"
   ```

7. List all `easysort-run-*` caches. If any remain, confirm their runs
   have finished and their evidence is safe. Delete only the reviewed
   leftover IDs, then repeat the list until it is empty. Leave material
   caches and active runs untouched.

   ```bash
   while true; do
     gh api --paginate "repos/$repo/actions/caches?per_page=100" \
       --jq '.actions_caches[] | select(.key | startswith("easysort-run-")) | [.id, .key] | @tsv' \
       > "$root/caches.tsv"
     [[ -s "$root/caches.tsv" ]] || break
     cat "$root/caches.tsv"
     read -rp 'Confirmed leftover ID to delete, or Enter to stop > ' cache_id
     [[ -n $cache_id ]] || break
     cut -f1 "$root/caches.tsv" | grep -Fx -- "$cache_id"
     gh api --method DELETE "repos/$repo/actions/caches/$cache_id"
   done
   ```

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
- treats an Actions cache or draft release as public corresponding-source
  availability.

The strict public-release roundtrip is a separate protected operation. It
can run only after all automated source and binary blockers are resolved and
the publisher has completed the manual gates in `STORE_RELEASE_CHECKLIST.md`.
A protected self-signed test copy and WACK evidence must then bind the exact
strict-roundtrip unsigned package; evidence from this development review
candidate cannot be relabeled as final test evidence or submission approval.

## Protected signing workflow

`.github/workflows/protected-store-release.yml` is retained for reference
only and **MUST NOT be dispatched**. The
[manual signing runbook](MANUAL_SIGNING_RUNBOOK.md) supersedes its self-hosted
final job. Do not register a GitHub runner anywhere or configure a GitHub
Environment. The public repository is the source of truth only. It has no
access to the signing instance or key.

Use the hosted front jobs of `prepare-store-review-candidate.yml` and the
joined export above. In the retrieval example, use the actual repository
of the run. The candidate's `Source-Repository` and `Source-Commit` must
already identify the exact public repository and final public commit.
Reject a different origin or commit. Never relabel a development build.
Transfer the complete `dist/EasySort` tree, reference Appx and wheelhouse
from one run and attempt to the isolated, temporary OCI Windows Server 2022
instance for building and signing.
Check the transfer hashes, committed CPython manifest and Store lock before
using the reviewed offline environment.

Run the same `tools/` scripts manually. Prepare the strict unsigned package
without a signing key. Freeze the public source ZIP hash and inventory
digest, execution identity and exact unsigned MSIX record in
`SIGNING-MANIFEST.json`. Akio must externally approve both the full public
commit SHA and the SHA-256 of this pre-signing manifest. Record and verify
that approval before creating the non-exportable CurrentUser test key.
Any change to the approved inputs requires a new approval.

Promotion changes exactly one `Automated-Release-Content-Verified` field
from `false` to `true`, preserves `Public-Release-Ready: false`, regenerates
the SPDX SBOM and verifies the strict tree. Check disk headroom, stage the
final identity and five PNGs, and verify the strict MakeAppx roundtrip.
Sign a test copy of the approved unsigned bytes and verify it live with
SignTool.

Microsoft's [Validate your app package locally](https://learn.microsoft.com/en-us/windows/msix/package/packaging-uwp-apps#validate-your-app-package-locally)
describes the Windows App Certification Kit (WACK) as deprecated and no
longer maintained. Microsoft makes this local pre-submission check optional
and performs official certification when you submit to Partner Center.
Windows 11 and an active administrator session are
[requirements for running WACK](https://learn.microsoft.com/en-us/windows/uwp/debug-test-perf/windows-app-certification-kit).
Neither is a prerequisite for Store submission.

**EasySort still requires a WACK PASS.** Never remove, skip or fake this
gate. The pre-approved test environment is Akio's own Windows 11 PC.
Akio personally runs `appcert` on the signed test copy in an active
administrator session. Return the XML report and its package-bound evidence
to the instance and record the result in the manifest. Windows Server 2022
results cannot satisfy this gate. Do not rebuild or replace the OCI instance
for WACK or create a new paid Windows 11 VM.
[Oracle Secure Desktops Windows 10/11 images](https://docs.oracle.com/en-us/iaas/secure-desktops/windows-image.htm)
require your own license (BYOL) and are out of scope.

Use `--signing-manifest` for both the installed VCLibs smoke on the instance
and `tools/release_readiness.py --require-automated`. Before uninstalling
the test copy, separately record the generated `AppxManifest.xml` from the
signed MSIX, GUI launch, guidance with Ollama absent and processing with
a real local model. An offline sideload missing VCLibs blocks installation
and leaves these app checks outstanding.

Readiness checks the returned WACK PASS and hashes against the signed bytes
and manifest while retaining live SignTool verification. All automated
gates must pass. Manual gates remain `manual_required` and
`ready_for_public_store_release` stays `false`.

Finalize and verify the manifest with all four records and the separate
installed smoke evidence. Retain the evidence privately and follow the
runbook's cleanup and disposal steps. Only the strict roundtrip-verified
`EasySort-unsigned.msix` may go to Partner Center, under Akio's separate
authorization of that exact hash. `EasySort-signed.msix` is test evidence
only.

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
to require the in-package materials. Temporary caches, draft releases,
workflow artifacts and URL placeholders cannot satisfy that requirement.
