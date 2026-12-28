#!/usr/bin/env bash
# Checks an image that was pushed: pulled by digest, it must be the right version
# for both architectures, answer correctly, and carry its licence texts.
#
# Usage: verify-image.sh NAME@DIGEST VERSION OUTPUT_DIR
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../lib.sh"

image=$1 version=$2 out=$3
mkdir -p "$out"

docker buildx imagetools inspect --raw "$image" >"$out/index.json"
{
    echo "$image"
    jq -r --arg name "${image%@*}" '.manifests[]
        | "\($name)@\(.digest) \(.platform.os)/\(.platform.architecture)"' "$out/index.json"
} | tee "$out/image-digests.txt"

# amd64 last, because the checks below use the image that was pulled last.
for platform in linux/arm64 linux/amd64; do
    grep -q " $platform$" "$out/image-digests.txt" || {
        annotate error "Image" "$platform is missing"
        exit 1
    }
    docker pull --quiet --platform "$platform" "$image" >/dev/null
    printed=$(docker run --rm --platform "$platform" "$image" --version)
    echo "$platform: $printed"
    [[ $printed == *"(binnacle-dns $version)"* ]] || {
        annotate error "Image" "$platform prints '$printed', not version $version"
        exit 1
    }
done
"$here/../container/licenses.sh" "$image" "$out/licenses"
"$here/../container/run.sh" dns "$image" 127.0.53.1:53 127.0.0.1:8080
"$here/../container/smoke.sh" dns 127.0.53.1 53 127.0.0.1:8080
