# EasySort Corresponding Source

EasySort is licensed under the GNU General Public License, version 3 or
later (`GPL-3.0-or-later`). The authoritative license text is included in
`LICENSE`.

## EasySort application source for an official binary

Every official EasySort binary package contains `BUILD-INFO.txt` and
`EasySort-Source.zip`. The `Source-Commit` field identifies the exact Git
revision used to build that package, and the ZIP contains the tracked
application source and build scripts from that revision. The same source is
available from:

https://github.com/autodesa/sort_photos_ai

To obtain the matching revision, replace `<commit>` below with the complete
`Source-Commit` value from `BUILD-INFO.txt`:

- Repository view: `https://github.com/autodesa/sort_photos_ai/tree/<commit>`
- Source archive: `https://github.com/autodesa/sort_photos_ai/archive/<commit>.zip`

The source repository must be publicly accessible before an official binary is
distributed. A binary package must not be redistributed if its exact
corresponding source is unavailable.

`EasySort-Source.zip` covers the EasySort-owned application files. It does not
by itself contain the source of every third-party binary library included by a
Python wheel.

## Bundled third-party components

`THIRD_PARTY_NOTICES.md` and `Third-Party Licenses/manifest.json` identify the
third-party components bundled in the same binary package, including their
versions, licenses, and source locations. License texts and notices available
from the installed release packages are copied under `Third-Party Licenses`;
that generated directory is not by itself proof that every separate native
component's complete license and source obligations have been satisfied.

When a bundled GPL, LGPL, or other copyleft component requires corresponding
library source, build material, or relinking information, retain the exact
upstream source for the version named in the manifest and make it available
with the EasySort source release. A link to a moving branch is not a substitute
for the matching release source.

Development packages may also contain `Third-Party Sources`, generated from
the fixed URLs and SHA-256 values in `release/third_party_sources.json`. Its
generated `manifest.json` records both the verified archives and any unresolved
`release_blockers`. Presence of that directory does not make a binary
publishable while even one blocker remains unresolved.

The compiled `pydantic-core` extension has an additional locked Rust source
graph under `Third-Party Sources/pydantic-core-cargo`. Its generated manifest,
101 exact `.crate` source archives, extracted license materials, and aggregate
notice are required release materials. The parent source manifest records a
release blocker until that nested bundle has been prepared and independently
verified; the pydantic-core source distribution alone is not treated as the
complete retained Rust source set.

The statically linked OpenCV FFmpeg plugin has a separate retained relinking
evidence set under `Third-Party Sources/ffmpeg-relink`. An official release
must include the rebuilt DLL, fixed profile and instructions, Linux build
evidence, its prepared-input inventory, passed Windows replacement smoke
report, final hash-chain evidence, and their generated manifest. The parent
source manifest remains blocked until that nested set passes offline
verification.

**Public-release gate:** before publishing any Windows or Microsoft Store
binary, archive and verify the exact sources and complete license materials for
all copyleft components actually bundled by that binary's exact build profile.
The current Microsoft Store profile is `store-no-heif`; it excludes
`pillow-heif` and its native HEIF/HEVC libraries. A separately distributed
standard/HEIF-enabled build must additionally retain the native libraries
reported for its exact selected `pillow-heif` wheel. Publish the applicable
materials from the same release location and verify that the binary package
retains this notice. The current EasySort application-source ZIP is only one
part of that release obligation.

## Contact

If the matching source or license material cannot be accessed, open an issue:

https://github.com/autodesa/sort_photos_ai/issues
