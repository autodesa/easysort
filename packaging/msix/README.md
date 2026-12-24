# EasySort MSIX packaging

This directory contains the GPL-compatible packaging foundation for the paid,
official Microsoft Store build. The package contains the same GPL-licensed
program as the source release; the Store price covers the publisher-built,
Microsoft Store-signed build, installation, updates, and support. It does not
remove a recipient's
GPL rights.

## Prerequisites

- A Windows x64 release build in <code>dist\EasySort</code>
- The <code>store-no-heif</code> build profile, including
  <code>requirements-windows-store.lock</code> and
  <code>WINDOWS-STORE-WHEELHOUSE-MANIFEST.json</code>
- Windows 10 or 11 SDK (<code>MakeAppx.exe</code>)
- The exact package identity name and Publisher value assigned in Partner
  Center
- Final PNG Store assets with the filenames and sizes listed below

Do not invent the identity or Publisher values. They must exactly match Partner
Center and, when applicable, the signing certificate subject.
The version must have four numeric fields, and its fourth field must be zero
because Microsoft Store reserves that field.

## Required Store assets

Place these PNG files in one directory:

- <code>StoreLogo.png</code> — 50x50
- <code>Square44x44Logo.png</code> — 44x44
- <code>Square150x150Logo.png</code> — 150x150
- <code>Wide310x150Logo.png</code> — 310x150
- <code>Square310x310Logo.png</code> — 310x310

The reviewed final assets for this project are kept in
<code>packaging/msix/assets/</code> in this repository (approved by the
publisher on 2026-12-20). Pass that directory as <code>--assets-dir</code>,
or point <code>EASYSORT_STORE_ASSETS_DIRECTORY</code> at a byte-identical
copy of it on the protected runner.

For a packaging test only,
<code>--allow-placeholder-assets</code> generates deterministic blue
placeholders. Never submit those placeholders to the Store.

## Create an unsigned package

Run from the repository root in a developer PowerShell window:

    .\.python-runtime\python.exe tools\build_msix.py --identity-name "IDENTITY_FROM_PARTNER_CENTER" --publisher "PUBLISHER_FROM_PARTNER_CENTER" --publisher-display-name "autodesa" --version "1.0.0.0" --assets-dir "C:\path\to\reviewed-store-assets"

The command creates:

- <code>artifacts\EasySort-unsigned.msix</code>
- <code>artifacts\EasySort-unsigned.msix.sha256</code>

The checksum describes the unsigned package submitted to Partner Center.
The protected job also creates a self-signed test copy with a different
SHA-256 for WACK and installation validation. Retain both checksums; do not
submit or publicly distribute the self-signed test copy.

The build stops if the application executables, GPL text, application source
archive, GPL-compatible Store EULA, privacy notice, build metadata, third-party
source archives and manifests, the exact wheelhouse manifest, notices, or user
guides are missing. It also requires `LOCAL-NETWORK-POLICY.json` and a
reproducible `LOCAL-NETWORK-AUDIT.json`; the latter is recalculated from the
exact packaged source ZIP, Store lock, policy, and `Source-Commit`. All
corresponding-source archives required by
<code>Third-Party Sources\manifest.json</code> must already have been prepared.
The package must also contain a complete
<code>WINDOWS-BINARY-INVENTORY.json</code>. The MSIX builder rehashes every PE
file and refuses an unlisted, removed, or changed executable, DLL, or PYD.
The Store input must additionally retain `windows_numpy_toolchain.json` and
`STORE-VCLIBS-EVIDENCE.json`. The MSIX gate reverses each transformed NumPy
import to its locked wheel-member hash and rejects a changed framework,
policy, lock, or after-transform hash.
It also requires <code>EASYSORT-SPDX-SBOM.spdx.json</code> and reconstructs it
from the packaged Store lock, wheel manifest, corresponding sources,
<code>BUILD-INFO.txt</code>, and binary inventory before and after staging. See
<code>docs/SPDX_SBOM.md</code> for the evidence boundary.
The generated source manifest must also match the reviewed inventory committed
at <code>release\third_party_sources.json</code>; a self-declared manifest in
the distribution cannot substitute different source archives or silently mark
a manual audit blocker as resolved.

The MSIX path is Store-profile-only. It rejects
<code>requirements-windows.lock</code> or
<code>WINDOWS-WHEELHOUSE-MANIFEST.json</code> in its input. The packaged
<code>BUILD-INFO.txt</code> must name the Store lock and Store manifest, record
<code>Build-Profile: store-no-heif</code>, and contain the exact Store lock
SHA-256. It must also name and hash-bind the generated third-party license
manifest and notices. The MSIX gate reproduces their exact package/version
set from the Store lock, checks every recorded license size and SHA-256,
rejects any additional or missing license-tree member, and renders the notice
again from the manifest. The Store source manifest must independently record
the same profile, lock hash, and locked package count. The nested pydantic-core
Cargo source set and its offline-verified manifest/notices are mandatory
package materials.
The local-network audit is a scoped first-party static check, not a guarantee
about Ollama or every third-party component. See
[`docs/LOCAL_ONLY_NETWORK_AUDIT.md`](../../docs/LOCAL_ONLY_NETWORK_AUDIT.md).

<code>BUILD-INFO.txt</code> must contain exactly one
<code>Public-Release-Ready: false</code> field. Human submission authorization
is deliberately external and is never self-asserted by packaged bytes. Strict
automation additionally requires exactly one
<code>Automated-Release-Content-Verified: true</code> field. The normal
development ZIP sets the latter field to <code>false</code>, so it cannot pass
strict release-content verification. The separate development-candidate mode
described below remains visibly blocked and cannot substitute for that gate.

Use <code>--require "relative\path"</code> for any additional release artifact
that must be present.

To validate staging on a non-release machine without
<code>MakeAppx.exe</code>, add
<code>--stage-only --allow-placeholder-assets</code>.

For an explicitly blocked engineering candidate, first run
<code>test_store_profile_windows.bat</code>. It creates a Store-profile build,
exact dependency/source evidence, a complete binary inventory, and a
MakeAppx pack/unpack comparison. Its MSIX uses development identity and
placeholder assets, remains <code>Public-Release-Ready: false</code>, is
unsigned, and must never be submitted. Internally this uses the narrowly
scoped <code>--development-candidate</code> staging mode; that mode still
requires the exact Store lock, sources, binary inventory, Git-bound documents,
and source archive, and relaxes only unresolved source release blockers.

## Signing boundary

This repository deliberately does not contain a PFX file, certificate password,
private key, or signing token. Submit the strict roundtrip-verified
`EasySort-unsigned.msix` to Partner Center; Microsoft signs the public package
after certification. For WACK and local installation validation only, the
protected release job derives `EasySort-signed.msix` with a self-signed test
certificate from the Windows certificate store whose subject matches the
manifest Publisher. Do not submit or publicly distribute that test copy.

Azure Artifact Signing or a CA-issued certificate is relevant only if a future
release is distributed directly outside Microsoft Store.

For a certificate already installed in a protected Windows certificate store,
the following helper accepts only its non-secret SHA-1 thumbprint, signs a new
output file, verifies the signature, and writes a new SHA-256 file:

    .\.python-runtime\python.exe tools\sign_msix.py `
      artifacts\EasySort-unsigned.msix `
      --roundtrip-evidence artifacts\EasySort-unsigned.msix.roundtrip.json `
      --certificate-thumbprint "CERTIFICATE_THUMBPRINT" `
      --timestamp-url "TIMESTAMP_SERVICE_URL"

The helper refuses to sign unless the roundtrip evidence has
`strict_release_gates: true`, its name/size/SHA-256 and manifest identity match
the exact unsigned input, the package independently passes the full release
tree verification, `BUILD-INFO.txt` says
`Automated-Release-Content-Verified: true` and
`Public-Release-Ready: false`, the identity is not a development placeholder,
and every final Store asset differs from the deterministic placeholder artwork.
There is no development-signing escape switch and no packaged flag that can
self-approve the external human submission decision.

The helper also writes
<code>EasySort-signed.msix.signing.json</code>. This evidence binds the exact
SHA-256 and size of the roundtripped unsigned input, the roundtrip evidence,
release identity and content hashes, unchanged logical package files, and the
canonical `AppxSignature.p7x` and `AppxMetadata/CodeIntegrity.cat` paths,
hashes, and sizes to the exact signed output that SignTool verified. It also
records both hashes of `[Content_Types].xml` after verifying that only the two
expected signing `Override` elements changed; every other existing member is
byte-identical. Keep the evidence with both packages and do not reconstruct it
by hand.

For the integrated path, dispatch
<code>.github/workflows/protected-store-release.yml</code>. Its final job runs
only in the externally configured <code>microsoft-store-production</code>
GitHub Environment on a self-hosted Windows x64 runner. It consumes the
complete same-run candidate bundle, transactionally promotes its generated
build metadata with <code>tools/promote_store_release_bundle.py</code>, rebuilds
the SPDX SBOM, performs strict roundtrip verification, signs, runs WACK, and
requires every automated readiness gate. The resulting readiness JSON still
keeps all human gates as <code>manual_required</code>, and the workflow uploads
evidence without submitting or publishing the package. See
<code>docs/STORE_RELEASE_ORCHESTRATION.md</code> for the protected Environment
variables, the minimum GitHub Actions Runner version, and the review boundary.

The helper deliberately has no PFX or password option. Partner Center signs
the submitted unsigned package after certification. Any future direct-
distribution signing must remain a separate protected job.

Never put a PFX password on a committed command line, in this file, or in a
workflow variable visible to pull requests. Store signing credentials in the
release system's protected secret store and restrict the signing job to trusted
tags or manually approved releases.

## Store license conditions

The Store listing and any custom EULA must preserve the GPL rights to copy,
inspect, modify, reverse engineer for those purposes, and redistribute the
covered program. Do not apply an additional no-redistribution clause, device
limit, DRM restriction, or reverse-engineering prohibition to the GPL-covered
files. Trademark rules for the EasySort name and logo may remain separate, as
long as they do not prevent redistribution of the program under another lawful
name.

The Store listing must link to the exact corresponding source on a stable,
public HTTPS page that does not require purchase or authentication. Source
inside the MSIX is an additional safeguard, not a replacement for verifying
that public release URL before submission.
