#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "Usage: $0 IMAGE_ID PLATFORM TOOLCHAIN_REPORT OUTPUT_DIRECTORY" >&2
  exit 2
fi

project_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image_id="$1"
build_platform="$2"
toolchain_report="$(realpath "$3")"
output="$(realpath -m "$4")"
profile="$project_root/release/ffmpeg_relink_profile.json"

if [[ -e "$output" || -L "$output" ]]; then
  echo "Toolchain archive output already exists: $output" >&2
  exit 1
fi
if [[ ! -f "$toolchain_report" || -L "$toolchain_report" ]]; then
  echo "Toolchain report is missing or unsafe: $toolchain_report" >&2
  exit 1
fi

snapshot_uri="$(
  python3 -c \
    'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["build_environment"]["apt_snapshot"]["uri"])' \
    "$profile"
)"
snapshot_suites="$(
  python3 -c \
    'import json, sys; print(" ".join(json.load(open(sys.argv[1], encoding="utf-8"))["build_environment"]["apt_snapshot"]["suites"]))' \
    "$profile"
)"
snapshot_components="$(
  python3 -c \
    'import json, sys; print(" ".join(json.load(open(sys.argv[1], encoding="utf-8"))["build_environment"]["apt_snapshot"]["components"]))' \
    "$profile"
)"
snapshot_signed_by="$(
  python3 -c \
    'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["build_environment"]["apt_snapshot"]["signed_by"])' \
    "$profile"
)"
snapshot_keyring_sha256="$(
  python3 -c \
    'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["build_environment"]["apt_snapshot"]["keyring_sha256"])' \
    "$profile"
)"
snapshot_fingerprints="$(
  python3 -c \
    'import json, sys; print(" ".join(json.load(open(sys.argv[1], encoding="utf-8"))["build_environment"]["apt_snapshot"]["accepted_signing_fingerprints"]))' \
    "$profile"
)"
snapshot_inrelease_policy="$(
  python3 -c \
    'import json, sys; p=json.load(open(sys.argv[1], encoding="utf-8"))["build_environment"]["apt_snapshot"]; print(",".join(f"{x['"'"'suite'"'"']}:{x['"'"'size'"'"']}:{x['"'"'sha256'"'"']}" for x in p["inrelease"]))' \
    "$profile"
)"

if [[ "$snapshot_uri" != https://snapshot.ubuntu.com/ubuntu/*/ ]]; then
  echo "Unexpected Ubuntu snapshot URI: $snapshot_uri" >&2
  exit 1
fi

mkdir -p "$output"
docker_args=(
  run --rm
  --platform "$build_platform"
  --user root
  --env "EASYSORT_HOST_UID=$(id -u)"
  --env "EASYSORT_HOST_GID=$(id -g)"
  --env "EASYSORT_SNAPSHOT_URI=$snapshot_uri"
  --env "EASYSORT_SNAPSHOT_SUITES=$snapshot_suites"
  --env "EASYSORT_SNAPSHOT_COMPONENTS=$snapshot_components"
  --env "EASYSORT_SNAPSHOT_SIGNED_BY=$snapshot_signed_by"
  --env "EASYSORT_SNAPSHOT_KEYRING_SHA256=$snapshot_keyring_sha256"
  --env "EASYSORT_SNAPSHOT_FINGERPRINTS=$snapshot_fingerprints"
  --env "EASYSORT_SNAPSHOT_INRELEASE=$snapshot_inrelease_policy"
  --env EASYSORT_DOWNLOAD_JOBS=6
  --env 'DPKG_QUERY_FORMAT=${binary:Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${Status}\n'
  --volume "$output:/output"
)
if [[ -n "${EASYSORT_EXTRA_CA_CERT:-}" ]]; then
  extra_ca="$(realpath "$EASYSORT_EXTRA_CA_CERT")"
  if [[ ! -f "$extra_ca" || -L "$extra_ca" ]]; then
    echo "EASYSORT_EXTRA_CA_CERT is missing or unsafe: $extra_ca" >&2
    exit 1
  fi
  docker_args+=(--volume "$extra_ca:/run/easysort-extra-ca.crt:ro")
fi
docker_args+=("$image_id" /bin/bash -euc)

docker "${docker_args[@]}" '
  export LC_ALL=C
  umask 022
  if [[ -e /run/easysort-extra-ca.crt ]]; then
    cp /run/easysort-extra-ca.crt \
      /usr/local/share/ca-certificates/easysort-build-environment.crt
    update-ca-certificates >/dev/null
  fi
  install -d /output/debs /output/licenses /output/metadata \
    /output/repository-metadata /output/sources
  cat > /etc/apt/sources.list.d/ubuntu.sources <<EOF
Types: deb deb-src
URIs: ${EASYSORT_SNAPSHOT_URI}
Suites: ${EASYSORT_SNAPSHOT_SUITES}
Components: ${EASYSORT_SNAPSHOT_COMPONENTS}
Signed-By: ${EASYSORT_SNAPSHOT_SIGNED_BY}
EOF
  rm -rf /var/lib/apt/lists/*
  apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=6 update
  cp /etc/apt/sources.list.d/ubuntu.sources \
    /output/repository-metadata/ubuntu.sources
  cp "$EASYSORT_SNAPSHOT_SIGNED_BY" \
    /output/repository-metadata/ubuntu-archive-keyring.gpg
  actual_keyring_sha256="$(
    sha256sum /output/repository-metadata/ubuntu-archive-keyring.gpg \
      | cut -d " " -f 1)"
  if [[ "$actual_keyring_sha256" != "$EASYSORT_SNAPSHOT_KEYRING_SHA256" ]]; then
    echo "Ubuntu archive keyring differs from the reviewed SHA-256." >&2
    exit 1
  fi
  signature_map=/output/metadata/inrelease-signatures.tsv
  : > "$signature_map"
  declare -A inrelease_size=()
  declare -A inrelease_sha256=()
  inrelease_records="${EASYSORT_SNAPSHOT_INRELEASE//,/ }"
  for record in $inrelease_records; do
    IFS=: read -r record_suite record_size record_sha256 <<< "$record"
    inrelease_size[$record_suite]="$record_size"
    inrelease_sha256[$record_suite]="$record_sha256"
  done
  suite_count=0
  for suite in ${EASYSORT_SNAPSHOT_SUITES}; do
    matches=(/var/lib/apt/lists/*_dists_${suite}_InRelease)
    if [[ ${#matches[@]} -ne 1 || ! -f ${matches[0]} ]]; then
      echo "Expected one signed InRelease for ${suite}." >&2
      exit 1
    fi
    cp "${matches[0]}" "/output/repository-metadata/${suite}_InRelease"
    retained_inrelease="/output/repository-metadata/${suite}_InRelease"
    actual_inrelease_size="$(wc -c < "$retained_inrelease")"
    actual_inrelease_sha256="$(
      sha256sum "$retained_inrelease" | cut -d " " -f 1)"
    if [[ "$actual_inrelease_size" != "${inrelease_size[$suite]:-}" \
        || "$actual_inrelease_sha256" != "${inrelease_sha256[$suite]:-}" ]]; then
      echo "${suite} InRelease differs from the reviewed trust anchor." >&2
      exit 1
    fi
    signature_status="$(mktemp)"
    gpgv --status-fd 1 \
      --keyring "$EASYSORT_SNAPSHOT_SIGNED_BY" \
      "${matches[0]}" > "$signature_status"
    fingerprint="$(
      grep "^\\[GNUPG:\\] VALIDSIG " "$signature_status" \
        | cut -d " " -f 3)"
    rm -f "$signature_status"
    if [[ ! "$fingerprint" =~ ^[0-9A-F]{40}$ ]]; then
      echo "No valid Ubuntu archive signature for ${suite}." >&2
      exit 1
    fi
    if [[ " $EASYSORT_SNAPSHOT_FINGERPRINTS " != *" $fingerprint "* ]]; then
      echo "Unreviewed Ubuntu signing fingerprint for ${suite}." >&2
      exit 1
    fi
    printf "%s\t%s\n" "$suite" "$fingerprint" >> "$signature_map"
    for component in ${EASYSORT_SNAPSHOT_COMPONENTS}; do
      binary_relative="dists/${suite}/${component}/binary-amd64/Packages.xz"
      source_relative="dists/${suite}/${component}/source/Sources.xz"
      binary_output="/output/repository-metadata/indexes/${suite}/${component}/binary-amd64"
      source_output="/output/repository-metadata/indexes/${suite}/${component}/source"
      install -d "$binary_output" "$source_output"
      curl --fail --location --silent --show-error \
        --proto "=https" --tlsv1.2 \
        --retry 6 --retry-all-errors --retry-delay 2 \
        --retry-max-time 600 \
        --output "$binary_output/Packages.xz" \
        "${EASYSORT_SNAPSHOT_URI}${binary_relative}"
      curl --fail --location --silent --show-error \
        --proto "=https" --tlsv1.2 \
        --retry 6 --retry-all-errors --retry-delay 2 \
        --retry-max-time 600 \
        --output "$source_output/Sources.xz" \
        "${EASYSORT_SNAPSHOT_URI}${source_relative}"
    done
    suite_count=$((suite_count + 1))
  done
  [[ $suite_count -eq 4 ]]

  base_map=/tmp/easysort-binary-packages.tsv
  dpkg-query -W -f="$DPKG_QUERY_FORMAT" | sort > "$base_map"
  mapfile -t specs < <(
    cut -f 1,2 --output-delimiter="=" "$base_map")
  [[ ${#specs[@]} -gt 0 ]]
  printf "%s\n" "${specs[@]}" > /tmp/easysort-binary-specs.txt
  (
    cd /output/debs
    xargs -r -n 8 -P "$EASYSORT_DOWNLOAD_JOBS" \
      apt-get -o APT::Sandbox::User=root -o Acquire::Retries=6 download \
      < /tmp/easysort-binary-specs.txt
  )

  declare -A deb_by_key=()
  shopt -s nullglob
  debs=(/output/debs/*.deb)
  [[ ${#debs[@]} -eq ${#specs[@]} ]]
  for deb in "${debs[@]}"; do
    package="$(dpkg-deb -f "$deb" Package)"
    version="$(dpkg-deb -f "$deb" Version)"
    architecture="$(dpkg-deb -f "$deb" Architecture)"
    key="${package}|${version}|${architecture}"
    if [[ -n ${deb_by_key[$key]+present} ]]; then
      echo "Duplicate downloaded .deb identity: $key" >&2
      exit 1
    fi
    deb_by_key[$key]="$(basename "$deb")"
  done

  binary_map=/output/metadata/binary-packages.tsv
  : > "$binary_map"
  tab="$(printf "\t")"
  while IFS="$tab" read -r package version architecture \
      source_package source_version status; do
    base_package="${package%%:*}"
    key="${base_package}|${version}|${architecture}"
    filename="${deb_by_key[$key]:-}"
    if [[ -z "$filename" ]]; then
      echo "No exact .deb retained for ${package}=${version}." >&2
      exit 1
    fi
    license_name="${package//:/__}.copyright"
    license_source="/usr/share/doc/${base_package}/copyright"
    if [[ ! -f "$license_source" ]]; then
      echo "No installed copyright file for ${package}." >&2
      exit 1
    fi
    license_resolved="$(readlink -e "$license_source")"
    if [[ "$license_resolved" != /usr/share/doc/*/copyright ]]; then
      echo "Unsafe resolved copyright path for ${package}." >&2
      exit 1
    fi
    mapfile -t license_owners < <(dpkg-query -S "$license_resolved")
    if [[ ${#license_owners[@]} -lt 1 ]]; then
      echo "No owning .deb for copyright path ${license_resolved}." >&2
      exit 1
    fi
    license_owner_field="${license_owners[0]%%: /*}"
    license_owner="${license_owner_field%%, *}"
    license_member="${license_resolved#/}"
    cp -L "$license_source" "/output/licenses/$license_name"
    printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" \
      "$package" "$version" "$architecture" "$source_package" \
      "$source_version" "debs/$filename" "licenses/$license_name" \
      "$license_owner" "$license_member" "$status" >> "$binary_map"
  done < "$base_map"

  source_specs=/tmp/easysort-source-packages.tsv
  cut -f 4,5 "$base_map" | sort -u > "$source_specs"
  source_map=/output/metadata/source-packages.tsv
  : > "$source_map"
  source_map_fragments=/tmp/easysort-source-map
  install -d "$source_map_fragments"
  source_index=0
  worker_pids=()
  reap_oldest_worker() {
    local pid="${worker_pids[0]}" status=0
    wait "$pid" || status=$?
    worker_pids=("${worker_pids[@]:1}")
    if [[ $status -ne 0 ]]; then
      echo "Source download worker $pid failed with status $status." >&2
      exit "$status"
    fi
  }
  while IFS="$tab" read -r source_package source_version; do
    source_index=$((source_index + 1))
    printf -v source_number "%04d" "$source_index"
    source_directory="sources/${source_number}-${source_package}"
    (
      install -d "/output/$source_directory"
      cd "/output/$source_directory"
      apt-get -o APT::Update::Error-Mode=any \
        -o APT::Sandbox::User=root \
        -o Acquire::Retries=6 source \
        --download-only --only-source \
        "${source_package}=${source_version}"
      dsc=(/output/"$source_directory"/*.dsc)
      if [[ ${#dsc[@]} -ne 1 ]]; then
        echo "Expected one .dsc for ${source_package}=${source_version}." >&2
        exit 1
      fi
      printf "%s\t%s\t%s\n" \
        "$source_package" "$source_version" "$source_directory" \
        > "$source_map_fragments/${source_number}.tsv"
    ) &
    worker_pids+=("$!")
    if [[ ${#worker_pids[@]} -ge $EASYSORT_DOWNLOAD_JOBS ]]; then
      reap_oldest_worker
    fi
  done < "$source_specs"
  while [[ ${#worker_pids[@]} -gt 0 ]]; do
    reap_oldest_worker
  done
  cat "$source_map_fragments"/*.tsv > "$source_map"
  chown -R "${EASYSORT_HOST_UID}:${EASYSORT_HOST_GID}" /output
'

python3 "$project_root/tools/ffmpeg_toolchain_archive.py" \
  --profile "$profile" record \
  --archive "$output" \
  --toolchain-report "$toolchain_report"
python3 "$project_root/tools/ffmpeg_toolchain_archive.py" \
  --profile "$profile" verify \
  --archive "$output" \
  --container-image-id "$image_id"

echo "Offline Ubuntu toolchain archive: $output"
