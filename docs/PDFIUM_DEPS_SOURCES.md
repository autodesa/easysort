# PDFium Windows DEPS source audit

This audit covers the `pdfium.dll` in the locked `pypdfium2 5.15.2`
Windows x64 wheel. It is tied to PDFium `159.0.8149.0`, commit
`6688c576fd851f4159c6fae39396da50939de110`, and the
`sourcebuild-toolchained` profile used by pypdfium2.

It is an incomplete corresponding-source inventory. It must not be used as a
claim that a public binary release is source-complete.

## What is pinned

[`release/pdfium_deps_sources.json`](../release/pdfium_deps_sources.json)
evaluates the exact PDFium `DEPS` file for the upstream Windows x64 build:

- host OS `win`, host CPU `x64`;
- `checkout_configuration=minimal`;
- no V8, XFA, or Skia;
- `DEPOT_TOOLS_WIN_TOOLCHAIN=0` and the installed Windows SDK/toolchain.

That profile selects 39 material records:

| Kind | Count | Meaning |
|---|---:|---|
| Git | 29 | Exact repository and 40-character commit |
| CIPD | 7 | Exact package template and version tag |
| GCS | 3 | Exact bucket, object name, size, and SHA-256 |

All 29 Git inputs have also been fetched by full commit, checked against the
reviewed Git tree, and packaged with deterministic `git archive` plus GNU
gzip settings. The committed manifest pins the exact generated
`git-inventory.json` (SHA-256 and size), which in turn pins every archive's
filename, prefix, SHA-256, and size. The seven fetched CIPD archives and three
GCS objects likewise have exact local filenames, SHA-256 values, and sizes in
the manifest. These pins make the acquired bytes independently verifiable;
they do not by themselves supply the missing corresponding-source and license
mapping for binary toolchain packages.

The root `recursedeps` list is also evaluated. `build` and
`third_party/instrumented_libs` add no material in this profile.
`buildtools` adds the SHA-256-pinned Windows `clang-format.exe` GCS object.
The manifest pins all three recursive Git commits, trees, and `DEPS` hashes.

## Binary-material source and license audit

[`release/pdfium_binary_materials_audit.json`](../release/pdfium_binary_materials_audit.json)
records what can actually be proved from the seven CIPD archives, three GCS
objects, and three bootstrap/hook materials. It remains explicitly incomplete.
It does not treat a package label, filename, or likely upstream repository as
proof of corresponding source.

The audit pins and verifies 21 reviewed members inside the archives, including
CIPD package manifests, the Ninja and CPython licenses, Clang and Rust version
markers, and the major Rust/Cargo notice files. It also parses and verifies Go
build information in the CIPD client, Siso, result_adapter, and goldctl
executables. Four font evidence files are verified inside the already-pinned
`third_party/test_fonts` Git archive, including the exact GCS SHA-1 pointer and
the per-font license map.

The GN, Siso, and result_adapter `git_revision` values were also fetched from
their canonical public repositories. Ninja's stated, unmodified upstream
v1.12.1 tag was fetched as well, and its license bytes match the package.
Their exact commits, Git trees, licenses, and deterministic source-archive
hashes are pinned in the audit. These four archives prove which candidate
main-project or upstream source was acquired; they do not yet prove that the
reviewed executables were built from it or supply every build dependency.

The Rust archive's embedded version file was used to fetch exact Rust, Crubit,
and bindgen commits. Its abbreviated LLVM marker was uniquely resolved to full
commit `e063be79adf127cce301fe5948273102a33012b6`. Exact trees,
deterministic archives, and principal licenses for those four components are
also pinned. This still does not recover Chromium's named `-6` patch set or
the complete Cargo/Clippy/rustfmt/rust-analyzer dependency closure.

Signed upstream CPython v3.11.8 and v3.11.9 tags were likewise resolved to
exact commits and archived; the v3.11.9 source LICENSE exactly matches the
Linux CIPD package's embedded core license. For goldctl, the executable's Go
pseudo-version was resolved to full Skia buildbot commit `c2219c80...` and
archived. Its CIPD label `d528c7...` is not a commit in that repository, so the
audit preserves it as unresolved packaging/build state rather than pretending
the two revisions are interchangeable.

| Material | Proved locally | Corresponding-source gap |
|---|---|---|
| GN | CIPD identity plus exact candidate commit, tree, deterministic source archive, and root license | Bind the candidate source/build recipe to the binary and close bundled third-party inputs |
| CPython (Windows/Linux/bootstrap) | Exact signed upstream 3.11.8/3.11.9 commits, trees, source archives, and licenses | Exact Chromium 3pp recipes/patches/inputs and complete bundled-runtime source/notices are not pinned |
| Clang toolchain | `llvmorg-24-init-14453-ge063be79-1` is present in both object name and `cr_build_revision`; its LLVM prefix resolves uniquely to the pinned full commit/tree/source archive and principal LLVM/Clang licenses | Exact Chromium patches/build closure, binary binding, and bundled-component notices are absent |
| Ninja | Exact upstream v1.12.1 commit/tree/source archive; package and source Apache-2.0 bytes match | Exact `chromium.4` 3pp recipe revision/inputs and binary build binding are not pinned |
| Rust toolchain | Exact Rust, Crubit, bindgen, and resolved LLVM commits/trees/source archives/licenses; substantial embedded source/notices | Chromium `-6` patches/build recipes and the remaining shipped-component closure are not pinned |
| Siso | Exact candidate commit/tree/source archive and root license; Go project identity | Go main module says `(devel)`; bind the build and attach the Go module source/license closure |
| result_adapter | Exact candidate commit/tree/source archive and root license; Go project identity | Go main module says `(devel)`; bind the build and attach the Go module source/license closure |
| goldctl | Embedded Go revision resolved to exact commit/tree/source archive and root license | CIPD `d528c7...` packaging/build state and Go dependency closure remain unresolved |
| clang-format | Exact GCS object bytes and a generic `23.0.0git` version string | PE has no exact revision marker or distributable license file; the pinned buildtools README points to a stale LLVM 17 revision and is not accepted as source proof |
| bootstrap CIPD client | Download full `git_revision`; Go project identity | The version label does not resolve in the reachable canonical/mirror repositories, the Go main module says `(devel)`, and the PE has no license/dependency notices |
| test fonts | Exact GCS pointer, origins, and filename-to-license map in pinned Git material | Preferred editable upstream source/revision for every font is not independently archived |

These findings reduce the unknown surface but do not resolve the
`pdfium-cipd-gcs-corresponding-sources-not-mapped` blocker. In particular, the
goldctl disagreement is retained explicitly instead of selecting one revision
by assumption.

The root also selects six hooks. The upstream job proves that one hook fetched
the legacy `chromium-fonts` object `cd96fc55...`; that object has been fetched
again and pinned by SHA-1, SHA-256, and size. Before `gclient` ran, bootstrap
depot_tools also fetched a hash-pinned CIPD client and a version/instance-pinned
CPython package. These three observed auxiliary materials are recorded
separately from the 39 DEPS records because they do not appear as normal
entries in the PDFium `deps` dictionary. Their corresponding-source/license
mapping is not complete.

The parser in [`tools/prepare_pdfium_deps_sources.py`](../tools/prepare_pdfium_deps_sources.py)
never executes a `DEPS` file. It accepts only data assignments, literals,
`Var(...)`, `Str(...)`, string/list addition, and the restricted condition
syntax used by depot_tools. Calls, imports, comprehensions, attributes, and
other Python syntax fail closed.

## Bootstrap depot_tools evidence

pypdfium2's `setupsrc/build_toolchained.py` cloned bootstrap `depot_tools`
with `--depth 1` but without a revision. Its `gclient.bat` wrapper then
auto-updated the checkout. PDFium's separate
`third_party/depot_tools@a03dfbf7...` dependency did not control that initial
code.

The public pypdfium2 5.15.2 evidence is:

- release run `42640517128`;
- Windows x64 job `129240809321`;
- workflow execution commit `03134b871...`, which checked out the generated
  release recipe commit `a618c900...`;
- runner image `windows-2025-vs2026` version `20261103.298.1`, Windows SDK
  `10.0.28000.0`, and observed MSVC tools version `14.51.36231`;
- mutable clone logged at `2026-11-09T15:06:25.6791456Z`;
- depot_tools commit `96a7c1418eedaa6bea333a8941e8a0078681b4d0`
  was public before that clone; the next public commit in its linear history
  is timestamped `2026-11-09T17:13:37Z`;
- the job's logged CIPD client revision, `43615ea9...`, matches the candidate
  checkout.

This strongly supports `96a7c141...` as a reconstruction candidate, but the
job did not print `git rev-parse HEAD`. Timing and a matching nested version do
not cryptographically prove the executed commit. The manifest therefore keeps
`revision: UNPINNED_HEAD`, `actual_revision_proven: false`, and the release
blocker unresolved.

For a deterministic reproduction attempt,
[`tools/run_pdfium_toolchained_pinned.py`](../tools/run_pdfium_toolchained_pinned.py)
fetches that candidate by full commit and tree, checks the exact pypdfium2
5.15.2 recipe-file hashes, and sets `DEPOT_TOOLS_UPDATE=0`. It rejects
pypdfium2's `--update` option because that would mutate the checkout:

```powershell
python tools\run_pdfium_toolchained_pinned.py `
  --pypdfium-source C:\src\pypdfium2-5.15.2 `
  --accept-reconstructed-bootstrap `
  -- --version 8149
```

The explicit acceptance flag acknowledges that this is a deterministic
reconstruction, not proof of the historical mutable checkout.

## Audit and verify

First prepare the main third-party bundle with release blockers allowed for
developer inspection. Its `archives` directory contains the deterministic
PDFium root archive. Then provide the three recursive `DEPS` files under the
names recorded in the manifest (`build.DEPS`, `buildtools.DEPS`, and
`instrumented_libs.DEPS`):

```powershell
python tools\prepare_pdfium_deps_sources.py `
  --root-archive "dist\EasySort\Third-Party Sources\archives\pdfium-6688c576fd85.tar.gz" `
  --recursive-deps "C:\audit\pdfium-recursive-deps" `
  --output "dist\EasySort\Third-Party Sources\pdfium-deps" `
  --allow-incomplete

python tools\prepare_pdfium_deps_sources.py `
  --output "dist\EasySort\Third-Party Sources\pdfium-deps" `
  --verify-only `
  --allow-incomplete
```

`--allow-incomplete` is only a developer inspection switch. Without it, both
prepare and offline verification return an error by design. The tool also
checks that the main corresponding-source manifest still pins the same PDFium
root and keeps `pdfium-deps-source-bundle-incomplete` unresolved.

The material archives can be checked without any network access. The Git
directory must contain exactly the 29 deterministic archives plus
`git-inventory.json`. The binary-material directory must contain exactly the
seven CIPD archives, three GCS objects, and three observed bootstrap/hook
artifacts named in the manifest:

```powershell
python tools\prepare_pdfium_deps_sources.py `
  --verify-materials `
  --git-archives "C:\audit\pdfium-git-archives" `
  --binary-materials "C:\audit\pdfium-binary-materials" `
  --candidate-sources "C:\audit\pdfium-candidate-sources" `
  --allow-incomplete
```

Verification rejects missing, changed, linked/reparse-point, or unexpected
files. It also rejects a changed reviewed archive member, changed Go build
identity, or changed font license/source evidence in the pinned Git archive.
On the reviewed cache the command verifies 29 Git archives, 13 binary
materials, 21 embedded evidence members, four Go build records, and four
external Git evidence members. A successful command means only that the
acquired files exactly match the committed audit pins. When
`--candidate-sources` is supplied, it additionally requires exactly eleven
pinned candidate archives and verifies their fourteen principal license
members. The result remains explicitly
`corresponding_source_complete: false` and does not authorize a release.

## Work still required for a release

The release blocker remains until all of the following are complete:

1. Attach the already hash-pinned and offline-verifiable set of 29
   deterministic Git archives to the release source bundle.
2. Attach the seven DEPS CIPD packages, three DEPS GCS objects, and the three
   observed bootstrap/hook materials, then map each binary/font archive to its
   exact source and complete license/notice material.
3. Preserve and verify the recursive `DEPS` evidence in the distributed
   source bundle, not merely the pin manifest.
4. Either obtain immutable evidence for the actual upstream bootstrap
   `depot_tools` commit or rebuild the shipped DLL from a declared immutable
   bootstrap and bind that rebuilt DLL hash to the release.
5. Reproduce the patched GN/Ninja input closure and prove it matches the final
   `pdfium.dll` in the wheel.
6. Attach the verified source set to the main source bundle and MSIX, and only
   then resolve the main release blocker.

The historical audit path deliberately stops short of step 6. The replacement
path below automates these technical steps, but their blockers remain until an
actual same-run build succeeds and the final bundle passes every verifier.

## Immutable replacement rebuild

The historical wrapper above remains evidence about the upstream 5.15.2 job;
it is **not** used by the replacement release path. The replacement profile is
[`release/pdfium_rebuild_profile.json`](../release/pdfium_rebuild_profile.json),
and the implementation is
[`tools/rebuild_pdfium_pinned.py`](../tools/rebuild_pdfium_pinned.py).

The replacement path does not clone or execute bootstrap `depot_tools` and
does not run `gclient`. GN and Ninja receive only the already verified local
tree and have no acquisition step. The hosted runner is not network-isolated,
so the evidence deliberately does not claim that network access was proven
absent. The path:

1. fetches each Git repository by its full commit, verifies the Git tree, and
   recreates the 29 reviewed deterministic archives;
2. fetches the seven CIPD and three GCS records plus the three observed
   bootstrap/hook records, rejecting every byte stream that differs from its
   reviewed size and SHA-256;
3. directly extracts the root, Git, CIPD, and GCS archives into their DEPS
   paths, generates the pinned gclient arguments and LASTCHANGE inputs, and
   applies the reviewed pypdfium2 Windows changes with exact preimage checks;
4. hashes every file in the resulting source/tool tree, writes the reviewed GN
   arguments, and calls the pinned `gn.exe`, `ninja.exe`, `clang-cl.exe`, and
   `lld-link.exe` directly;
5. validates the output as an x64 PE DLL, opens a pinned PDF through its C API,
   and binds the DLL hash to the semantic DEPS graph, recipe, source-tree
   manifest, GN arguments, external SDK/MSVC identity, and build tools; and
6. verifies the complete evidence again before replacing
   `_internal/pypdfium2_raw/pdfium.dll` in a Store bundle. Replacement refuses
   to proceed unless the existing file is byte-identical to the locked wheel.

The reusable
[`verify-pdfium-rebuild.yml`](../.github/workflows/verify-pdfium-rebuild.yml)
runs those steps on the reviewed Windows image and saves the
`pdfium-immutable-rebuild-evidence` Actions cache. When the rebuild fails
and a GN log exists, it saves `pdfium-gn-gen-failure-log` for diagnosis.
The complete handoff has this top-level layout.

```text
PDFIUM-REBUILD-HANDOFF.json
pdfium_deps_sources.json
pdfium_rebuild_profile.json
pdfium-materials/
  root-source/
  recipe-source/
  git-archives/          # 29 archives plus git-inventory.json
  binary-materials/      # 13 exact CIPD/GCS/observed materials
  recursive-deps/
pdfium-rebuild/
  pdfium.dll
  pdfium-prepared-inputs.json
  pdfium-source-tree-manifest.json
  pdfium-rebuild-evidence.json
  gn-gen.log
  ninja-build.log
```

The Store consumer must restore the exact cache from a required job in the
**same workflow run and attempt**. It verifies the handoff, prepares and
verifies the corresponding-source attachment, replaces the wheel DLL, reruns the PE
inventory, and regenerates/verifies the SPDX SBOM. A retained rebuild artifact
that was not installed into the final bundle does not satisfy the integration
gate.

For a local audit, [retrieve and verify the joined run's draft release
assets](STORE_RELEASE_ORCHESTRATION.md#coordinator-retrieval-and-cleanup).
The example assumes the contents of `pdfium-immutable-rebuild-evidence.zip`
are extracted directly under `C:\audit`.

```powershell
python tools\rebuild_pdfium_pinned.py verify-materials `
  --materials C:\audit\pdfium-materials

python tools\rebuild_pdfium_pinned.py prepare `
  --materials C:\audit\pdfium-materials `
  --workspace C:\audit\pdfium-workspace

python tools\rebuild_pdfium_pinned.py verify-artifact `
  --artifact C:\audit\pdfium-rebuild `
  --materials C:\audit\pdfium-materials
```

`release_authorized` remains `false` in the profile, material manifest, build
evidence, and handoff. These fields prevent a build artifact from silently
claiming legal or publication approval. Technical attachment/integration gates
may be resolved only by their offline verifiers; legal review, Publisher
identity, signing, Store submission, and publication remain separate manual
decisions.
