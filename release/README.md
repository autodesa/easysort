# EasySort release source materials

This directory defines the exact third-party source bundle for the reviewed
Windows x64 dependency set. It is release engineering material, not a claim
that a Store package is already legally complete.

## Generate the bundle

Run the downloader from the repository root:

```powershell
.\.python-runtime\python.exe tools\prepare_third_party_sources.py `
  --lock requirements-windows.lock `
  --profile standard `
  --output "dist\EasySort\Third-Party Sources"
```

For the Store profile, use
`--lock requirements-windows-store.lock --profile store-no-heif`. The Store
target removes only the reviewed `pillow-heif` wheel; the retained source
archives remain a conservative superset. The generated manifest records the
selected `build_profile`, exact dependency-lock SHA-256, and locked package
count, so the Store MSIX gate cannot reuse a source manifest resolved against
the standard lock.

Every URL is immutable or version-specific and every downloaded byte is
checked against the committed SHA-256 value. The output contains:

- `archives/`: the exact source archives and build recipes;
- `licenses/`: reviewed license and patent-notice files extracted from those
  archives;
- `manifest.json`: versions, hashes, binary mapping, and release blockers.

The common manifest pins 64 downloadable archives and three Git sources
(libyuv, PDFium, and Rtools UCRT). For all three, the preparer fetches the
exact commits, verifies their Git tree IDs, creates canonical `git archive`
plus `gzip -n` bundles, and checks the reviewed sizes and SHA-256 hashes.
This avoids the unstable gzip bytes returned by Gitiles for libyuv and PDFium.

The command intentionally exits unsuccessfully while any entry in
`release_blockers` is unresolved. `--allow-release-blockers` permits initial
preparation and developer inspection of an incomplete bundle. Never use
that option for final release verification.

`--verify-only` checks the existing archives offline and compares each
declared license file with its archive member. It leaves the files and
`manifest.json` untouched. This check uses the committed blocker states
after the lock check. Use the `third_party_sources` readiness gate to verify
the generated manifest, resolved blockers and their attached evidence.

All 24 standard-profile wheel versions and hashes are automatically compared
with `requirements-windows.lock`; the Store profile independently checks its
23-wheel lock after excluding pillow-heif. `package_source_map` must map every
locked package to known source IDs. A missing or extra package, version/hash
mismatch, or unknown source ID stops preparation. A successful comparison
resolves only the lock-specific blocker in the generated manifest.

`pydantic-core` also has a dedicated Cargo bundle containing 101 hash-pinned
crate archives and 182 extracted license materials. The standard and Store
build pipelines must generate, attach, and offline-verify that nested bundle;
until attachment succeeds, its explicit release blocker remains unresolved.

PDFium has a separate Windows DEPS inventory in
`pdfium_deps_sources.json`; see `docs/PDFIUM_DEPS_SOURCES.md`. It pins the 29
selected Git commits, seven CIPD versions, three GCS objects, and all three
recursive DEPS files. It separately records the observed bootstrap CIPD client,
bootstrap CPython package, and legacy test-font hook object. Its preparer safely
re-evaluates that graph. `pdfium_rebuild_profile.json` and
`tools/rebuild_pdfium_pinned.py` provide a replacement path that extracts the
verified archives directly, never runs the historical mutable bootstrap
depot_tools checkout, hashes the assembled source tree, directly invokes the
pinned GN/Ninja/Clang tools, load-tests the result, and binds the final DLL
hash to its inputs. The Store gate must retain the complete same-run handoff,
attach the exact materials, replace the locked wheel DLL, and then reverify the
PE inventory and SPDX SBOM; evidence that was not installed is rejected.

The final OpenCV/FFmpeg relink evidence is retained under
`ffmpeg-relink/`. That directory is accepted only when the rebuilt DLL has
passed the bound Windows replacement smoke test and every final/build/smoke
evidence hash, the prepared-input inventory, selected source archive, profile,
and relinking instruction re-verifies offline. Run
`tools/ffmpeg_relink.py attach` only with evidence
from the protected workflow, then require
`tools/ffmpeg_relink.py verify-attachment` in the official package gate.
Development bundles without final Windows evidence keep the corresponding
blocker unresolved. The profile also pins the Ubuntu `linux/amd64` OCI base
digest, immutable snapshot `20261114T180000Z`, four signed `InRelease` trust
anchors, exact 329-entry installed `dpkg-query` inventory including binary
architecture and source-package/version identity, selected
compiler/tool package versions, and executable tool versions. Each protected
run retains all 329 exact `.deb` files, all 190 corresponding source packages,
per-package copyright files, the signed binary/source indexes, and the Ubuntu
archive keyring. `tools/ffmpeg_toolchain_archive.py verify` checks that entire
chain and its canonical payload-tree root hash without network access.
Toolchain inventory and final compilation run
with Docker networking disabled; only collection may contact the pinned
snapshot. `ffmpeg_relink.py attach` resolves
`ffmpeg-build-toolchain-archives-not-retained` only in the generated bundle
after the copied archive passes that offline check and matches the build image
ID; the committed trusted manifest intentionally remains unresolved.

## Verify the fixed Windows Python runtime

`tools/prepare_windows_python_runtime.py` first verifies the official metadata
and complete runtime ZIP against the committed size and SHA-256. It then
compares every extracted regular file and directory with that exact ZIP before
the interpreter is used. Modified standard-library, pip, Tcl/Tk, or license
files; added `sitecustomize.py`/`.pth` startup hooks; hard links, reparse
points, and unreviewed files or directories all fail closed. The separate
37-file PE manifest remains the final binary-origin mapping; it is not used as
a substitute for verifying the rest of the extracted runtime tree.

The verified extraction is an immutable base runtime. Windows build scripts
set `PYTHONDONTWRITEBYTECODE=1`, create a separate profile-specific developer
virtual environment, and install the hash-locked wheels only into that virtual
environment. They reverify the complete base tree after the build. Therefore
pip, PyInstaller, tests, or a second profile cannot silently add startup code
or packages to `.python-runtime`.

## Verify the final Windows binary inventory

The Windows build runs `tools/audit_windows_binaries.py` after PyInstaller. It
detects every PE file and records its SHA-256. It checks wheel and runtime
files against their reviewed origins and separately verifies the NumPy
transform, rebuilt PDFium DLL and retained PDFium and FFmpeg evidence.
The two EasySort executables are mapped separately because PyInstaller
appends the application archive to its bootloader.

That executable mapping is compliance attribution and a final-byte inventory;
it is not, by itself, reproducible-build proof that an executable was derived
from `Source-Commit`. The protected same-run build, source binding, MSIX
roundtrip, signing evidence, and WACK evidence must preserve that derivation
chain through the exact package submitted to the Store.

`release/windows_binary_source_map.json` then binds each origin to its reviewed
source archive IDs. An unknown DLL/PYD, a wheel-version mismatch, an unmapped
runtime, or a missing source ID leaves the inventory incomplete. Development
ZIPs retain that evidence, but only a complete inventory can automatically
resolve `final-pyinstaller-binary-inventory-not-cross-checked` in the generated
source manifest. The MSIX builder independently rehashes the package and
rejects any PE file added, removed, or changed after that audit.

The current MSIX release gate requires the generated bundle inside the staged
package. A future reviewed release process may instead publish it as a
separate, no-charge source artifact only if the binary distribution and Store
listing give recipients access in the manner required by every applicable
license and the release gate verifies that public URL.

## Evidence used for the native mapping

The manifest is specifically tied to every wheel in the checked-in lock. Two
of the native wheels with additional upstream provenance are:

- `pillow_heif-1.8.1-cp314-cp314-win_amd64.whl`, SHA-256
  `c583f2c08aa08848e7b97f4b416f5dce9f485182fd55efd39edba10f092ee651`;
- `opencv_python-5.0.0.93-cp37-abi3-win_amd64.whl`, SHA-256
  `f90ba04b8f73bc5c3814037699739f0156f597338a98f05956c684e7c3ca10d2`.

The public pillow-heif release job identifies the exact Windows packages used:

- libheif `1.23.6-1`;
- libde265 `1.1.3-1`;
- x265 `4.3-1`;
- GCC runtime `16.2.0-5`;
- winpthreads `14.0.0.r426.g4564ee4b5-1`.

Upstream evidence:

- <https://github.com/bigcat88/pillow_heif/actions/runs/38132864028>
- Windows x64 job `114479001949` in that run
- pillow-heif tag commit
  `0ed53791bef34eeda0182b7a26476f99445922de`
- OpenCV FFmpeg binary commit
  `06dc20cad65dc7fcf784f70c95d46750520889a7`

The `opencv_videoio_ffmpeg500_64.dll` shipped by the reviewed OpenCV wheel is
byte-identical to the upstream `opencv_videoio_ffmpeg_64.dll` at that commit;
both have SHA-256
`7aabff029d1fa47cf56ede4dbbe05dc62da3208f07cd16471d4c966a33f9aa31`.
The upstream build scripts pin FFmpeg `n7.1`, libvpx `v1.16.0`, AOM `v3.14.1`,
and OpenH264 public headers `v2.5.0`; all are included in the manifest.

## Scope and required re-review

Changing any release wheel invalidates this mapping. Regenerate the lock,
inspect the new wheel contents, update versions and hashes, and resolve every
release blocker before publishing. The current inventory covers the complete
standard and Store locks, including all pure-Python sdists, NumPy/OpenBLAS,
Pillow and its codecs, pydantic-core, the PDFium root, PyInstaller bootloaders,
and CPython/Tcl/Tk sources.

Publication is still blocked by specific unfinished evidence rather than a
generic dependency gap:

- the pydantic Cargo bundle is resolved only after the generated release
  candidate attaches and offline-verifies its exact nested archive;
- PDFium's 29 Git and 13 binary build materials are attached by the protected
  workflow, then used by an immutable replacement rebuild. The rebuilt DLL
  must replace the wheel DLL and pass the final PE inventory and SPDX checks.
  These blockers resolve only in the generated manifest.
- PDFium's additional eleven exact upstream source candidates reduce the
  unknown surface but remain explicitly unbound to the shipped tool binaries;
  redistribution/corresponding-source/license sufficiency is a manual legal
  gate, not an automated technical assertion;
- NumPy's VCLibs blocker requires a successful load test of the registered
  loose development layout and verified evidence under `vclibs-installed-smoke/`.
  The protected workflow separately tests the installed self-signed MSIX.
- the FFmpeg relink blocker resolves only from its protected Windows
  replacement smoke and retained same-run evidence;
- the FFmpeg container archive blocker is resolved only by a protected run
  whose immutable-snapshot `.deb`, source, license, and signed-index attachment
  passes offline verification and is retained with the release;
- the final Windows PyInstaller output must pass the exact binary inventory
  and MSIX rehash checks.

HEVC patent licensing is separate from source-code copyright licenses and is
not resolved by this source bundle.
