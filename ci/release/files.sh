#!/usr/bin/env bash
# Collects the files that are attached to a release, and their checksums.
#
# Usage: files.sh DIRECTORY_FROM_VERIFY_IMAGE OUTPUT_DIR
set -euo pipefail

mkdir "$2"
cp "$1/image-digests.txt" "$2/"
cp "$1/licenses/THIRD-PARTY.txt" "$2/third-party-licenses.txt"
cp "$1/licenses/COPYRIGHT-library.html" "$2/rust-standard-library-licenses.html"
cd "$2"
sums=$(sha256sum -- *)
echo "$sums" | tee SHA256SUMS
