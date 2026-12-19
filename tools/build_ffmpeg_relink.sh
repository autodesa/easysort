#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "Usage: $0 SOURCE_BUNDLE WORKSPACE DISTRIBUTED_DLL" >&2
  exit 2
fi

project_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_bundle="$(realpath "$1")"
workspace="$(realpath -m "$2")"
distributed_dll="$(realpath "$3")"
image_tag="easysort-opencv-ffmpeg-relink:ubuntu2404"
build_platform="$(
  python3 -c \
    'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["build_environment"]["platform"])' \
    "$project_root/release/ffmpeg_relink_profile.json"
)"
base_image_reference="$(
  python3 -c \
    'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["build_environment"]["base_image"]["reference"])' \
    "$project_root/release/ffmpeg_relink_profile.json"
)"

python3 "$project_root/tools/ffmpeg_relink.py" prepare \
  --source-bundle "$source_bundle" \
  --workspace "$workspace"

docker build --pull --no-cache \
  --platform "$build_platform" \
  --tag "$image_tag" \
  "$workspace/app/docker"

image_id="$(docker image inspect --format '{{.Id}}' "$image_tag")"
image_platform="$(
  docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image_tag"
)"
if [[ "$image_platform" != "$build_platform" ]]; then
  echo "Built image platform mismatch: expected $build_platform, found $image_platform" >&2
  exit 1
fi
printf '%s\n' "$image_id" > "$workspace/container-image-id.txt"

docker run --rm \
  --platform "$build_platform" \
  --network none \
  --user "$(id -u):$(id -g)" \
  --env "EASYSORT_BASE_IMAGE_REFERENCE=$base_image_reference" \
  --env "EASYSORT_CONTAINER_IMAGE_ID=$image_id" \
  --env 'EASYSORT_NETWORK_MODE=none' \
  --env 'DPKG_QUERY_FORMAT=package:${binary:Package}=${Version}\n' \
  --env 'DPKG_METADATA_QUERY_FORMAT=package-meta:${binary:Package}=${Architecture}|${source:Package}|${source:Version}\n' \
  "$image_id" \
  /bin/bash -euc \
  'export LC_ALL=C
   printf "EASYSORT_FFMPEG_TOOLCHAIN_REPORT_V1\n"
   printf "platform=linux/%s\n" "$(dpkg --print-architecture)"
   printf "dpkg_architecture=%s\n" "$(dpkg --print-architecture)"
   printf "kernel_machine=%s\n" "$(uname -m)"
   printf "base_image_reference=%s\n" "$EASYSORT_BASE_IMAGE_REFERENCE"
   printf "container_image_id=%s\n" "$EASYSORT_CONTAINER_IMAGE_ID"
   printf "network_mode=%s\n" "$EASYSORT_NETWORK_MODE"
   printf "inventory_scope=all-installed-dpkg-packages\n"
   printf "tool:cmake=%s\n" "$(cmake --version | awk "NR == 1 { print \$3 }")"
   printf "tool:ninja=%s\n" "$(ninja --version)"
   printf "tool:x86_64-w64-mingw32-gcc=%s\n" "$(x86_64-w64-mingw32-gcc -dumpfullversion -dumpversion)"
   printf "tool:x86_64-w64-mingw32-ld=%s\n" "$(x86_64-w64-mingw32-ld --version | awk "NR == 1 { print \$NF }")"
   printf "tool:nasm=%s\n" "$(nasm -v | awk "NR == 1 { print \$3 }")"
   printf "tool:yasm=%s\n" "$(yasm --version | awk "NR == 1 { print \$2 }")"
   dpkg-query -W -f="$DPKG_QUERY_FORMAT" | sort
   dpkg-query -W -f="$DPKG_METADATA_QUERY_FORMAT" | sort' \
  > "$workspace/toolchain-report.txt"

python3 "$project_root/tools/ffmpeg_relink.py" verify-toolchain \
  --report "$workspace/toolchain-report.txt"

chmod +x "$project_root/tools/collect_ffmpeg_toolchain_archive.sh"
"$project_root/tools/collect_ffmpeg_toolchain_archive.sh" \
  "$image_id" \
  "$build_platform" \
  "$workspace/toolchain-report.txt" \
  "$workspace/ubuntu-toolchain-archive"

docker run --rm \
  --platform "$build_platform" \
  --network none \
  --user "$(id -u):$(id -g)" \
  --env BUILD_SKIP_DOWNLOAD_SOURCES=1 \
  --workdir /app \
  --volume "$workspace/app:/app" \
  --volume "$workspace/build:/build" \
  "$image_id" \
  /bin/bash -euc \
  '/app/make_mingw.sh /build' \
  2>&1 | tee "$workspace/build-and-toolchain.log"

rebuilt="$workspace/app/opencv_videoio_ffmpeg_64.dll"
if [[ ! -f "$rebuilt" ]]; then
  echo "The relink build did not create the x64 FFmpeg plugin." >&2
  exit 1
fi

python3 "$project_root/tools/ffmpeg_relink.py" record-build \
  --workspace "$workspace" \
  --rebuilt "$rebuilt" \
  --distributed "$distributed_dll" \
  --container-image-id "$image_id" \
  --toolchain-report "$workspace/toolchain-report.txt" \
  --toolchain-archive "$workspace/ubuntu-toolchain-archive" \
  --output "$workspace/ffmpeg-relink-build-evidence.json"

echo "Rebuilt plugin: $rebuilt"
echo "Build evidence: $workspace/ffmpeg-relink-build-evidence.json"
