# pydantic-core Rust source and license bundle

`pydantic-core 2.50.4` is a compiled Python extension. Its source distribution
contains a `Cargo.lock` with 101 crates.io packages. Preserving only the
pydantic-core source archive would not preserve the exact Rust sources and
license notices used by that locked dependency graph.

EasySort therefore commits
[`release/pydantic_core_cargo_sources.json`](../release/pydantic_core_cargo_sources.json).
The file binds all 101 package names and versions to the checksums recorded by
the upstream `Cargo.lock`. For crates.io packages, that checksum is the
SHA-256 of the corresponding `.crate` source archive.

The lock contains target-specific packages as well as packages selected for a
Windows build. The bundle deliberately retains the complete locked registry
graph. It must not be described as proof that every listed crate was linked
into a particular wheel; the final Windows binary inventory remains the
authoritative record of binaries actually shipped.

## Prepare the bundle

Pass the reviewed `pydantic-core 2.50.4` source archive directly. The tool
verifies its filename and SHA-256 and safely reads its exact `Cargo.lock`:

```text
python tools/prepare_pydantic_cargo_sources.py prepare \
  --parent-source-archive path/to/pydantic_core-2.50.4.tar.gz \
  --output "dist/EasySort/Third-Party Sources/pydantic-core-cargo" \
  --cache ".release-cache/cargo"
```

The command:

- confirms that the `Cargo.lock` SHA-256 and all 101 entries match the
  committed configuration;
- downloads each exact `.crate` source from crates.io and verifies its
  Cargo checksum;
- rejects POSIX and Windows traversal syntax, links, devices, and other
  unsafe archive entries;
- recursively extracts license, notice, author, and copyright materials
  packaged anywhere inside each crate;
- retrieves three license texts omitted by the target-specific
  `wit-bindgen-rt` crate from its exact source commit and verifies their
  hashes;
- writes an aggregate notice and a generated manifest binding every retained
  file to its SHA-256.

The `r-efi` crate keeps its full MIT permission grant, alternative-license
notices, copyright statements, and author list in `AUTHORS`; the tool treats
that file as license material.

The reviewed result contains 182 material entries: 179 files from the crate
archives plus three hash-pinned `wit-bindgen-rt` supplements. This includes
`regex-syntax`'s distinct nested Unicode license. It also deliberately retains
the two nested `pyo3-runtime` Apache/MIT license copies even though their bytes
match `pyo3`'s top-level copies; preserving both source-member paths keeps the
inventory complete and reproducible.

The reviewed count is pinned in both the dedicated Cargo configuration and the
main source manifest. A newly added or removed legal-material file therefore
stops preparation until the inventory is reviewed. An external Cargo source
other than the pinned crates.io registry (for example a Git dependency or an
alternate registry) is rejected rather than silently omitted.

When `--main-source-bundle` is used, the tool also copies the reviewed Cargo
configuration into the main bundle, verifies the exact parent pydantic-core
archive, and changes the main
`pydantic-cargo-vendor-bundle-not-attached` blocker to resolved. The blocker
records the SHA-256 of the nested generated manifest. A copied JSON file or a
self-declared resolved flag without the 101 verified archives does not pass
the MSIX release checks.

## Offline verification

After preparation, the complete output can be checked without network access:

```text
python tools/prepare_pydantic_cargo_sources.py verify \
  --parent-source-archive path/to/pydantic_core-2.50.4.tar.gz \
  --output "dist/EasySort/Third-Party Sources/pydantic-core-cargo"
```

Verification fails for a missing or modified source archive, license file,
notice, generated manifest, or undeclared file/directory anywhere in the
bundle. A public release must retain this directory together with the exact
pydantic-core source archive and the final Windows binary inventory.
