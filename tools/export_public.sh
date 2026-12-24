#!/usr/bin/env bash
# Export a clean copy of a chosen commit for the public repository
# (autodesa/easysort), applying tools/public_export_excludes.txt and a
# safety scan. This script never pushes anything.
# Procedure: docs/PUBLIC_SYNC.md
set -euo pipefail

usage() {
  echo "Usage: bash tools/export_public.sh <commit-ish> <output-dir>" >&2
  exit 2
}

[ $# -eq 2 ] || usage
COMMIT_ISH=$1
OUT_DIR=$2

REPO_ROOT=$(git rev-parse --show-toplevel)
cd "$REPO_ROOT"

EXCLUDES_FILE="tools/public_export_excludes.txt"
if [ ! -f "$EXCLUDES_FILE" ]; then
  echo "ERROR: $EXCLUDES_FILE not found." >&2
  exit 1
fi

FULL_HASH=$(git rev-parse --verify "$COMMIT_ISH^{commit}")

# The output directory must be new or empty, so a stale file can never
# slip into the public repository unnoticed.
if [ -e "$OUT_DIR" ] && [ -n "$(ls -A "$OUT_DIR" 2>/dev/null)" ]; then
  echo "ERROR: output directory '$OUT_DIR' already exists and is not empty." >&2
  echo "Remove it first, or choose a new directory." >&2
  exit 1
fi
mkdir -p "$OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)

git archive --format=tar "$FULL_HASH" | tar -x -C "$OUT_DIR"

# --- Apply the exclusion list -------------------------------------------
while IFS= read -r line || [ -n "$line" ]; do
  line=${line%$'\r'}
  line=$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
  [ -z "$line" ] && continue
  case "$line" in
    \#*) continue ;;
  esac
  if [ -e "$OUT_DIR/$line" ]; then
    rm -rf -- "$OUT_DIR/$line"
    echo "excluded: $line"
  else
    echo "WARNING: excluded path not present in export: $line" >&2
  fi
done < "$EXCLUDES_FILE"

# --- Safety scan ----------------------------------------------------------
FAILURES=0
note_fail() {
  echo "SCAN FAIL: $1" >&2
  FAILURES=$((FAILURES + 1))
}

# 1) Suspicious file names (env files, credentials, secrets, keys).
while IFS= read -r f; do
  note_fail "suspicious file name: ${f#"$OUT_DIR"/}"
done < <(find "$OUT_DIR" -type f \( \
  -iname '.env*' -o -iname '*credential*' -o -iname '*secret*' -o \
  -iname '*.pem' -o -iname '*.key' -o -iname '*.p12' -o -iname 'id_rsa*' \
  \) -print)

# 2) Secret-looking content (private keys, well-known token shapes).
CONTENT_RE='-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}'
while IFS= read -r f; do
  note_fail "secret-looking content in: ${f#"$OUT_DIR"/}"
done < <(grep -rIlE -e "$CONTENT_RE" -- "$OUT_DIR" || true)

# 3) Media / data files. Allow test fixtures and MSIX store artwork only.
while IFS= read -r f; do
  rel=${f#"$OUT_DIR"/}
  case "$rel" in
    tests/fixtures/*) continue ;;
    packaging/msix/assets/*)
      case "$(printf '%s' "${rel##*.}" | tr '[:upper:]' '[:lower:]')" in
        png|jpg|jpeg|gif|webp|bmp|ico|tif|tiff) continue ;;
      esac
      ;;
  esac
  note_fail "media/data file outside tests/fixtures: $rel"
done < <(find "$OUT_DIR" -type f \( \
  -iname '*.png' -o -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.gif' -o \
  -iname '*.webp' -o -iname '*.bmp' -o -iname '*.ico' -o -iname '*.tif' -o \
  -iname '*.tiff' -o -iname '*.mp4' -o -iname '*.mov' -o -iname '*.avi' -o \
  -iname '*.mkv' -o -iname '*.webm' -o -iname '*.mp3' -o -iname '*.wav' -o \
  -iname '*.pdf' -o -iname '*.db' -o -iname '*.sqlite' -o -iname '*.sqlite3' -o \
  -iname '*.csv' \
  \) -print)

if [ "$FAILURES" -ne 0 ]; then
  echo "ERROR: safety scan found $FAILURES problem(s)." >&2
  echo "The export was left in $OUT_DIR for inspection; do NOT publish it." >&2
  exit 1
fi

FILE_COUNT=$(find "$OUT_DIR" -type f | wc -l | tr -d ' ')

echo "Safety scan: OK"
echo "Source commit: $FULL_HASH"
echo "Files exported: $FILE_COUNT"
echo "Output directory: $OUT_DIR"
echo "Commit message for the public repository:"
echo "Public sync of sort_photos_ai $FULL_HASH"
