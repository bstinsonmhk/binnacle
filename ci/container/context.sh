#!/usr/bin/env bash
# Checks that a build sees only the files it needs. Each tool reads its own ignore
# file (Podman .containerignore, Docker .dockerignore, a link to the first), and says
# nothing if it finds none. Then it copies everything, .git and target/ included.
#
# Usage: context.sh BUILD_COMMAND...    such as: context.sh docker buildx build
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../lib.sh"
cd "$here/../.."

out=$(mktemp -d)
canary=$(mktemp ./canary.XXXXXX)
trap 'rm -rf "$out" "$canary"' EXIT

# The same context as the real build, but this one only copies it out again.
printf 'FROM scratch\nCOPY . /\n' | "$@" --file - --output "type=local,dest=$out/seen" .

git ls-files --cached --others --exclude-standard \
    Cargo.toml Cargo.lock LICENSE src ci/licenses | LC_ALL=C sort >"$out/wanted.txt"
(cd "$out/seen" && find . ! -type d) | sed 's|^\./||' | LC_ALL=C sort >"$out/seen.txt"
if ! diff "$out/wanted.txt" "$out/seen.txt" >"$out/diff.txt"; then
    head -n 20 "$out/diff.txt"
    annotate error "Build context" "$*: not the expected files (< missing, > too many)"
    exit 1
fi
echo "ok    $*: $(wc -l <"$out/seen.txt") files in the context, $(du -sh "$out/seen" | cut -f1)"
