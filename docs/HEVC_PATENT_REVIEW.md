# HEVC/HEIF patent review for the Windows release

Status date: 2026-11-16

This is an engineering risk review, not legal advice or a patent clearance
opinion. Patent obligations vary by country, product design, distribution
method, and current pool membership. Current terms must be confirmed in writing
with the relevant licensors or qualified patent counsel before a paid release.

## What EasySort currently does

The standard, non-Store EasySort profile registers `pillow-heif` as a Pillow
image reader and converts source images to JPEG previews for local
classification. The application does not contain an HEIF/HEVC save or encode
call. The current `store-no-heif` Store profile omits this stack.

The `pillow-heif 1.8.1` Windows wheel nevertheless redistributes these native
components:

- libheif 1.23.6
- libde265 1.1.3, including HEVC decoding
- x265 4.3, including HEVC encoding
- MinGW runtime libraries

Not calling x265 does not remove the fact that its binary is shipped in the
standard profile package. It is not shipped in the current `store-no-heif`
package. GPL/LGPL copyright compliance and HEVC patent permission are separate
questions for every profile that includes it.

## Public-release gate

Do not publish a paid Store build containing these HEVC components until one of
the following is complete:

1. Written confirmation establishes the required patent permissions for the
   intended countries, distribution method, and sales model; or
2. The Store build no longer distributes `pillow-heif` and its HEVC libraries.

No historical royalty figure should be used without checking the current
official contract and rate schedule.

## Questions requiring written confirmation

1. Is a paid downloadable Windows application an "HEVC Product" or equivalent
   licensed product under each applicable program?
2. Is an application that only decodes HEVC subject to implementation, unit,
   sale, or reporting obligations?
3. Is shipping an unused x265 DLL itself within scope?
4. Does using Microsoft's HEIF/HEVC extensions through Windows Imaging
   Component cover third-party applications, or only Microsoft and the codec
   extension?
5. Are licenses needed from each currently applicable program or pool, or from
   any pool-external owners?
6. Which countries, thresholds, caps, reports, and past-distribution rules
   apply?
7. Does Microsoft Store or Microsoft provide any relevant patent license or
   indemnity to the application publisher?

## Risk-reduction options

In order of preference:

1. Use Windows Imaging Component and Microsoft's installed HEIF/HEVC extensions
   for the Store edition, without redistributing `pillow-heif`, x265, libheif,
   or libde265.
2. Disable HEIC/HEIF support in the Store edition until the Windows codec path
   is implemented.
3. Build a reviewed decode-only native stack without x265. This reduces the
   encoder surface but does not resolve decoder patent or LGPL obligations.
4. Keep the current wheel only after written patent and license review.

Option 2 is now implemented as the `store-no-heif` build profile. See
[`STORE_CODEC_PROFILE.md`](STORE_CODEC_PROFILE.md). The profile is exercised by
Windows CI and must pass again for the exact release candidate, together with
all other Store release gates, before publication. It removes the pillow-heif
stack, but it does not establish that the OpenCV FFmpeg video plugin lacks HEVC
decoding code or that other video patent obligations are resolved.

## Official starting points

- Via Licensing Alliance HEVC program:
  <https://www.via-la.com/licensing-programs/hevc-vvc/>
- Via LA and Access Advance 2026 program-acquisition announcement:
  <https://www.via-la.com/access-advance-and-via-licensing-alliance-announce-hevc-vvc-program-acquisition/>
- Access Advance HEVC royalty-rate page:
  <https://accessadvance.com/hevc-advance-patent-pool-detailed-royalty-rates/>
- Microsoft HEVC Video Extensions:
  <https://apps.microsoft.com/detail/9nmzlz57r3t7>
- Microsoft HEIF Image Extensions:
  <https://apps.microsoft.com/detail/9pmmsr1cgpwg>
- x265 upstream:
  <https://github.com/videolan/x265>

On 2026-11-16, the three Via LA/Access Advance URLs above returned HTTP 200;
the former Via LA URL ending in `/licensing-2/hevc/hevc-program/` returned 404.
Availability is not confirmation of current contractual applicability.
Recheck the operator, program, contract, and rates immediately before release,
and record the review date and written responses in the private release
records.
