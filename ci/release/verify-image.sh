#!/usr/bin/env bash
# Checks an image that was pushed: pulled by digest, it must be the right version
# for both architectures, carry its licence texts, and answer correctly on amd64.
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

# Each by its own digest: Docker's older image store, which hosted runners have,
# refuses to keep two platforms under the digest of the index.
reference() {
    awk -v platform="linux/$1" '$2 == platform { print $1 }' "$out/image-digests.txt"
}

for arch in arm64 amd64; do
    part=$(reference "$arch")
    [ -n "$part" ] || {
        annotate error "Image" "linux/$arch is missing"
        exit 1
    }
    docker pull --quiet --platform "linux/$arch" "$part" >/dev/null
    printed=$(docker run --rm --platform "linux/$arch" "$part" --version)
    echo "linux/$arch: $printed"
    [[ $printed == *"(binnacle-dns $version)"* ]] || {
        annotate error "Image" "linux/$arch prints '$printed', not version $version"
        exit 1
    }
    "$here/../container/licenses.sh" "$part" "$out/licenses-$arch"
done
# One copy is attached to the release, for both.
diff -r "$out/licenses-amd64" "$out/licenses-arm64" || {
    annotate error "Image" "The licence texts differ between amd64 and arm64"
    exit 1
}
rm -r "$out/licenses-arm64"
mv "$out/licenses-amd64" "$out/licenses"

amd64=$(reference amd64)
"$here/../container/run.sh" dns "$amd64" 127.0.53.1:53 127.0.0.1:8080
"$here/../container/smoke.sh" dns 127.0.53.1 53 127.0.0.1:8080
