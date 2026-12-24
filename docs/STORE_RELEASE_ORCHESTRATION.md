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

Only `prepare-store-review-candidate.yml` runs `export-run-evidence` after
all three producer jobs finish, including on failure. Only this job has
`contents: write` and `actions: write`. It restores the six sets above and
the optional `pdfium-gn-gen-failure-log`. The job summary and draft release
notes show each set's presence or absence and size. The exporter saves
partial evidence first, then fails if any successful producer is missing its
normal output. A failure-only GN log is never required.

The draft tag is `store-evidence-run-<run_id>-<run_attempt>`. The exporter
can replace a matching draft and stops if the release has been published.
After all assets upload, it attempts to delete caches for that run ID across
all attempts. Cleanup warnings appear in the summary. Unused entries expire
after seven days and can be evicted earlier under the 10 GB repository limit.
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

1. List the draft's assets via the API. Check the notes against the Actions
   run, including the attempt, head SHA and expected sets. Use the release
   list so drafts are visible to an authorized account.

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
     [[ $name == SHA256SUMS.txt || $name =~ ^[a-zA-Z0-9-]+\.zip(\.part[0-9]{2})?$ ]]
     gh api -H 'Accept: application/octet-stream' \
       "repos/$repo/releases/assets/$id" > "$root/assets/$name"
     [[ $(stat -c %s "$root/assets/$name") == "$size" ]]
   done < "$root/assets.tsv"
   ```

3. Verify that the manifest covers every payload and check the hashes
   **before** reassembly. Stop on any discrepancy and preserve the draft.
   An empty manifest with no payloads means there is no evidence to audit.

   ```bash
   (
     cd "$root/assets"
     [[ -f SHA256SUMS.txt ]]
     listed=$(awk '$2 != "SHA256SUMS.txt" {print $2}' ../assets.tsv | sort)
     hashed=$(awk '{print $2}' SHA256SUMS.txt | sort)
     [[ $listed == "$hashed" ]]
     if [[ -s SHA256SUMS.txt ]]; then
       sha256sum --check --strict SHA256SUMS.txt
     fi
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

`.github/workflows/protected-store-release.yml` automates the remaining
machine work but deliberately stops before submission. It first invokes the
same-run FFmpeg, PDFium and Store-candidate workflows. The candidate cache
must retain the complete `dist/EasySort` tree; selected evidence files or a
development MSIX alone are not accepted as the strict release input.

Its final job targets a self-hosted Windows x64 runner in the
`microsoft-store-production` GitHub Environment. Configure that Environment
outside the repository with required reviewers. The self-hosted runner must
use GitHub Actions Runner `2.327.1` or newer because every official JavaScript
action in the workflow is pinned to its reviewed Node.js 24 release. Update the
runner before dispatching the protected workflow. Ensure GNU tar and zstd
are on the self-hosted runner's `PATH` for cross-OS cache support. GitHub
updates the hosted runners. Configure the Environment with:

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

1. restore the candidate and wheelhouse caches for this exact run and attempt,
   including the fixed CPython runtime, verify both transfer SHA-256 sidecars,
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

This separate protected workflow still uploads the final Actions artifact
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
to require the in-package materials. Temporary caches, draft releases,
workflow artifacts and URL placeholders cannot satisfy that requirement.
