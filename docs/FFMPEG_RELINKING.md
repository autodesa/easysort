# Rebuilding and relinking the OpenCV FFmpeg plugin

Status: the pinned Linux/MinGW rebuild completed locally on 14 November 2026;
the separate Windows replacement smoke test and protected CI run are still
required. The local result is structural engineering evidence, not release
approval. The Ubuntu base, immutable repository snapshot, complete installed
package inventory, and selected tool versions are fail-closed. The workflow
also retains and offline-verifies the complete `.deb`/source/license archive.
The attachment step resolves the blockers only in the generated manifest.
The committed manifest keeps them unresolved.

EasySort's reviewed `opencv-python` Windows wheel contains
`opencv_videoio_ffmpeg500_64.dll`. FFmpeg is statically linked into that plugin
under the LGPL. Recipients therefore need the exact sources, build scripts,
and a practical way to rebuild and replace the plugin.

This procedure is release engineering guidance, not a statement that the
current public-release blocker is resolved. Only a successful build plus the
Windows replacement smoke test creates final evidence.

## Fixed inputs

[`release/ffmpeg_relink_profile.json`](../release/ffmpeg_relink_profile.json)
pins all of the following:

- the exact `opencv-python 5.0.0.93` Windows x64 wheel and its SHA-256;
- the exact distributed FFmpeg plugin SHA-256;
- OpenCV commit `a0a660fcb1e58a295e6caa6aee64ed4d369b0181`;
- OpenCV third-party recipe commit
  `06dc20cad65dc7fcf784f70c95d46750520889a7`;
- FFmpeg `n7.1`, libvpx `v1.16.0`, AOM `v3.14.1`, and OpenH264 headers
  `v2.5.0`;
- the Ubuntu 24.04 `linux/amd64` base OCI manifest
  `sha256:77eb101c607d6e3d4f5ad0c8a02c2136c689b98aba1f359e6502ba517e5c57ec`
  from reviewed index
  `sha256:2198e4c65076e9cb0b3d695219df667c0e3b0072da64ca3c2648aca17dcecaf5`;
- the exact 329-entry installed package inventory, with a paired record for
  every binary package's architecture, source-package name, and source
  version (committed as
  [`release/ffmpeg_toolchain_packages.txt`](../release/ffmpeg_toolchain_packages.txt)),
  twelve selected MinGW/compiler/linker/build package versions, and six
  executable tool versions;
- Ubuntu snapshot `20261114T180000Z`, all four signed Noble suites, the four
  pinned `InRelease` hashes, and the reviewed Ubuntu archive keyring hash and
  signing-key fingerprint; and
- the required x86-64 PE machine and OpenCV videoio plugin exports.

The profile must also agree with
[`release/third_party_sources.json`](../release/third_party_sources.json).
Changing a wheel, source archive, recipe, or digest invalidates the evidence.
Adding an unrelated dependency to the larger source manifest does not: the
evidence records a canonical SHA-256 over the six selected source entries as
well as the full manifest hash used by that run.

## Automated rebuild

The CI workflow
[`verify-ffmpeg-relink.yml`](../.github/workflows/verify-ffmpeg-relink.yml)
performs these steps:

1. Downloads and verifies the fixed source archive bundle.
2. Extracts only regular files and directories into a new workspace; archive
   traversal, links, devices, and unexpected member types are rejected.
3. Removes both prebuilt FFmpeg DLLs from the copied upstream recipe before
   starting the build.
4. Applies the profile-recorded two-line OpenH264 2.5 header-path compatibility
   fix. The build stops if the pinned upstream recipe no longer contains those
   exact two old references.
5. Rewrites the upstream moving `ubuntu:24.04` base to the reviewed
   platform-specific OCI digest and replaces both live Ubuntu repositories,
   before the first `apt-get update`, with the direct immutable snapshot URI.
   Every apt update uses fail-on-warning mode, so a snapshot failure cannot
   silently fall back to a live mirror. It then builds the MinGW container and
   records its immutable resulting image ID.
6. With container networking disabled, records the complete installed
   `dpkg-query` package/version and architecture/source inventory and fails
   before compilation unless its entry count and normalized SHA-256, plus the
   selected compiler, linker, CMake, Ninja, NASM, and Yasm package/tool
   versions, exactly match the committed profile. It also binds that report to
   the derived container image ID and verifies the image platform.
7. Downloads the exact `.deb` for every one of those 329 installed packages,
   all 190 corresponding source packages, and a copyright file per binary
   package. It also retains the Ubuntu archive keyring, all four signed
   `InRelease` files, and all 32 `Packages.xz`/`Sources.xz` indexes.
8. Runs the local-only archive verifier. During collection, APT and `gpgv`
   verify each `InRelease` against the exact retained Ubuntu keyring and the
   collector rejects every signing fingerprint except the one reviewed in the
   profile. The verifier's immutable trust anchors are the profile-pinned
   keyring and exact `InRelease` hashes; it then follows each signed index
   hash, then every
   retained binary/source size and SHA-256. Each convenience copyright copy is
   also rehashed against its regular member inside the signed `.deb`. Missing,
   extra, linked, renamed, remanifested, or mismatched files fail closed. A
   canonical payload-tree SHA-256 summarizes the exact path/role/size/hash
   inventory and is bound through the build and attachment evidence.
9. Disables container networking again and rebuilds the 32- and 64-bit
   upstream plugins solely from the already verified, mounted inputs and the
   retained toolchain. EasySort uses the 64-bit DLL.
10. Verifies the rebuilt DLL's PE architecture and required exports.
   Immediately before recording the build, it also rehashes every prepared
   recipe file and rejects any undeclared file other than the two expected DLL
   outputs.
11. On a separate Windows runner, first repeats the Ubuntu archive verification
   with no network access, then temporarily replaces the exact pinned wheel
   plugin, performs a `CAP_FFMPEG` MJPG write/read roundtrip in a child process,
   and restores the original DLL. The runner provisions the reviewed CPython
   3.14.10 runtime and installs the Store lock only from a hash-verified local
   wheelhouse before executing the smoke test.
12. Emits `ffmpeg-relink-evidence.json` only when all checks pass.
13. Attaches the evidence chain, rebuilt DLL, fixed profile, relinking
    instructions, and complete Ubuntu toolchain archive to the generated
    corresponding-source bundle, then performs a fresh offline verification
    of that retained copy.

The workflow supports both manual diagnostics and `workflow_call` from a
protected release workflow. A release pipeline must consume evidence from its
own trusted run; a locally edited JSON file is not proof of a successful build.
The workflow performs both `verify-final` and `verify-attachment`. It prepares
the source bundle with `requirements-windows-store.lock` and the
`store-no-heif` profile, and its final evidence retains that Store-profile
bundle with both FFmpeg blockers resolved, as well as the five evidence inputs.
Other independent release blockers remain in their original state. A protected
Store release must finish those other gates and call `verify-attachment` again
before MSIX staging. The MSIX and release-readiness gates repeat that offline
check and reject a standard-profile source manifest.

Windows restores the Linux build from the `ffmpeg-relink-build` Actions cache
and saves the final set as `ffmpeg-relink-evidence`. Both cache keys include
the run ID and attempt. The final set's root has the five
canonical evidence files named in the attach example below and a
`Third-Party Sources/` directory containing the resolved Store-profile source
bundle. `STORE-CANDIDATE-HANDOFF.json` inventories every other evidence file
and binds the repository, commit, workflow run ID, and run attempt. Both
copies and that handoff are re-verified before saving the cache for the
same workflow run and attempt.

## Developer command

After preparing the third-party source bundle and extracting the fixed wheel
plugin, a Linux developer with Docker can run:

```bash
tools/build_ffmpeg_relink.sh \
  "dist/EasySort/Third-Party Sources" \
  "build/ffmpeg-relink" \
  "build/opencv_videoio_ffmpeg500_64.dll"
```

The script refuses an existing workspace, verifies every source hash, removes
the archived prebuilt DLLs, rebuilds from source, and writes structural build
evidence. The Windows smoke step is still required before release.

The current local x64 rebuild has SHA-256
`fdbeba048eae58a8328a10be073f4b0da7cd6b1677a8273a6db6a290e2d8ab95`.
This value is diagnostic only; the protected workflow must reproduce and bind
its own output before an official release consumes it.

### Ubuntu package-archive gate

The base image digest prevents the base filesystem from silently moving. The
complete package-inventory hash and selected package/tool checks prevent a
later `apt` resolution from silently using a different installed toolchain,
and the complete package/version inventory is retained in the build evidence.
The inventory also binds binary architecture, source-package name, and source
version. The production profile loader reads and hashes the exact committed
inventory file; the binding is not merely a test assertion.

The automated build now uses the immutable Ubuntu snapshot and creates the
complete archive described above. `tools/ffmpeg_toolchain_archive.py verify`
does not contain network code; it rehashes the exact retained tree and follows
the pinned signed-metadata chain through every `.deb` and source file.

The committed trusted source manifest deliberately keeps
`ffmpeg-build-toolchain-archives-not-retained` unresolved: a policy file is not
proof that a particular release retained the bytes. `ffmpeg_relink.py attach`
changes that blocker only in the generated corresponding-source manifest, and
only after the archive passes verification before and after copying and its
manifest hash/image ID agree with the structural build evidence. The Windows
Store job then repeats `verify-attachment` on the staged copy. A missing or
failed archive therefore cannot be converted into a resolved release blocker
by editing the evidence JSON alone.

## Attach final evidence to the corresponding-source bundle

The protected Windows job already attaches the evidence. After verifying the
same-run handoff, use `verify-attachment` on its `Third-Party Sources/` bundle.
`attach` refuses to replace an existing attachment.

To reproduce the attachment in a separate, freshly generated Store bundle
with both FFmpeg blockers still unresolved, extract the verified
`ffmpeg-relink-evidence.zip` from the joined run's draft release directly
under `artifacts/` and run the following command from the repository root.
Verify the checksums and reassemble any split parts first, following the
[coordinator procedure](STORE_RELEASE_ORCHESTRATION.md#coordinator-retrieval-and-cleanup).

```text
python tools/ffmpeg_relink.py attach \
  --main-source-bundle "dist/EasySort/Third-Party Sources" \
  --final-evidence "artifacts/ffmpeg-relink-evidence.json" \
  --build-evidence "artifacts/ffmpeg-relink-build-evidence.json" \
  --input-evidence "artifacts/ffmpeg-relink-inputs.json" \
  --smoke-report "artifacts/ffmpeg-relink-smoke.json" \
  --rebuilt "artifacts/opencv_videoio_ffmpeg_64.dll" \
  --toolchain-archive "artifacts/Third-Party Sources/ffmpeg-relink/ubuntu-toolchain-archive"
```

The command re-verifies the final/build/prepared-input/smoke hash chain, the
rebuilt PE and exports, the selected source archives, the fixed profile, and
this relinking document. It then creates
`Third-Party Sources/ffmpeg-relink/manifest.json` and copies the complete
evidence set, rebuilt DLL, profile, and instructions into that directory. Only
after the retained copies pass the same verification does it mark
`ffmpeg-lgpl-relink-build-not-reproduced` resolved in the *generated* source
manifest. The committed trusted manifest remains unresolved.

An official release gate must independently run:

```text
python tools/ffmpeg_relink.py verify-attachment \
  --main-source-bundle "dist/EasySort/Third-Party Sources"
```

A missing, extra, renamed, linked, or modified attachment file fails this
offline check. Development candidates may retain the unresolved blocker, but
they must remain explicitly marked as not ready and must never be submitted.

The retained rebuilt DLL is itself a PE file. The Windows binary audit does
not exclude it: only the exact verified attachment path, hash, size, profile,
nested-manifest hash, and six corresponding-source IDs receive the
`verified-relink-evidence` origin. A copy at another path or any additional PE
inside the attachment remains untrusted and blocks release.
For an official build, run `attach` before generating
`WINDOWS-BINARY-INVENTORY.json`; attaching afterward creates an unlisted PE
and the MSIX gate intentionally rejects that stale inventory.

## Recipient relinking path

The final release must publish the same source bundle, profile, build scripts,
and successful evidence next to the binary. A recipient can rebuild the DLL
with the command above and replace this file in an unpacked or self-built
EasySort distribution:

```text
_internal\cv2\opencv_videoio_ffmpeg500_64.dll
```

The exact location must be taken from that release's binary inventory. Store
installation directories are protected by Windows, so a recipient should
rebuild EasySort from the corresponding GPL source or use an unpacked
developer build rather than modifying the installed Store package in place.

## Release gate

Before authorizing public release, confirm all of the following even after
`attach` resolves `ffmpeg-lgpl-relink-build-not-reproduced` in the generated
manifest.

- the protected workflow succeeds for the exact lock and source manifest;
- the final evidence hashes match the files published with the release;
- the final PyInstaller inventory confirms the plugin path and hash; and
- the relinking documentation and source materials are publicly accessible
  without authentication.

The same attach operation must also resolve
`ffmpeg-build-toolchain-archives-not-retained` from the verified archive. If
either blocker remains unresolved, the artifact is not a public Store release
candidate.
