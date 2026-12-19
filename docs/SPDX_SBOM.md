# Deterministic SPDX SBOM

EasySort's public Microsoft Store package includes a deterministic SPDX 2.3
JSON software bill of materials named `EASYSORT-SPDX-SBOM.spdx.json`. The
release also requires full license texts, corresponding-source archives,
the binary inventory, and legal review.

## Evidence boundary

`tools/build_spdx_sbom.py` needs a Git checkout containing the reviewed
commit, `release/third_party_sources.json` and the supplemental manifests
it names. The following paths are relative to the staged Store bundle
(`dist/EasySort/` by default).

- `BUILD-INFO.txt` supplies the exact Git `Source-Commit` and
  `Build-Profile: store-no-heif`.
- `requirements-windows-store.lock` and
  `WINDOWS-STORE-WHEELHOUSE-MANIFEST.json` identify the locked wheels.
- `Third-Party Sources/manifest.json` records the Store package mappings.
  The tool verifies the archives in `Third-Party Sources/archives/` and
  compares `pydantic_core_cargo_sources.json` and `pdfium_deps_sources.json`
  in `Third-Party Sources/` with their reviewed copies in `release/`.
- `WINDOWS-BINARY-INVENTORY.json` must cover every Windows PE file in the
  bundle. The tool rechecks the actual files and the recorded provenance,
  including the FFmpeg relink and PDFium rebuild attachments in a release.
- `windows_numpy_toolchain.json` and `STORE-VCLIBS-EVIDENCE.json` document
  the transformed NumPy extension modules and their before/after hashes.

The tool checks the staged inputs offline. It does not consult current PyPI
metadata or infer a license from a package name.

The source manifest intentionally contains some human-reviewed license fields
such as `BSD-3-Clause AND third-party terms`. Such text is useful audit context
but is not necessarily a syntactically valid SPDX license expression. The SBOM
therefore preserves every reviewed string verbatim in a package annotation and
uses `NOASSERTION` in the formal third-party `licenseDeclared` field. This is
deliberately conservative. Complete license texts remain in the package's
third-party license and source directories.

## Generate and verify

Run from the repository root after preparing the Store source bundle and
final Windows binary inventory. Use the Store build environment.

```powershell
python tools/build_spdx_sbom.py --bundle "dist\EasySort"
if ($LASTEXITCODE -ne 0) { throw "Store SPDX generation failed." }
python tools/build_spdx_sbom.py --bundle "dist\EasySort" --verify-only
```

The Store workflow regenerates and verifies the SBOM after resolving the
VCLibs source blocker because that changes the generated source manifest.
`tools/promote_store_release_bundle.py` repeats this step when promotion
changes `BUILD-INFO.txt`. Retain the SBOM from the final verified bundle.

The output is reproducible for identical inputs. The creation timestamp is
the reviewed Git commit's committer timestamp in UTC, following
`SOURCE_DATE_EPOCH` semantics. The document namespace is derived from
SHA-256 hashes of all bound inputs.

Offline verification reconstructs the complete document, requires byte-for-
byte canonical JSON, rehashes every retained corresponding-source archive and
every PE file, and rejects added fields or substituted evidence.

## Packages and relationships

- One EasySort package identifies the full Git commit.
- Each Store-lock wheel has a package with its filename, version, SHA-256,
  PyPI package URL reference, and reviewed source IDs.
- Each source ID referenced by the Store dependency set or final binary
  inventory has a package.
- The CPython Windows runtime package records the runtime archive and
  provenance of its PE files.
- The external `Microsoft.VCLibs.140.00.UWPDesktop` framework package
  identifies the reviewed reference Appx and publisher. The reference Appx
  stays outside the EasySort bundle.

Each PE has an SPDX file entry. The document records dependencies with
`DEPENDS_ON` and source relationships with `GENERATED_FROM`. The EasySort
package links to each PE with `OTHER` and an inventory comment. This
inventory covers only PE files, so the package sets `filesAnalyzed` to
`false` and omits `CONTAINS`.

SPDX 2.3 requires each `File` entry to carry SHA-1. EasySort includes that
interoperability checksum together with the authoritative SHA-256 from the
binary inventory; SHA-1 is not used as the release security boundary.

An SBOM generated from an incomplete binary inventory is always rejected. The
normal public-release gates must still reject unresolved source, signing,
WACK, policy, patent, privacy, and Partner Center requirements independently.
