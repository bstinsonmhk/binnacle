#!/usr/bin/env bash
# Collects the licence texts of everything that is compiled into the program.
# The Containerfile runs this; needs cargo-about, and the crates already fetched.
#
# Usage: generate.sh OUTPUT_DIR    (from the repository root)
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

out=$1
mkdir -p "$out"
about() {
    cargo-about generate --offline --locked --config "$here/about.toml" --output-file "$2" "$here/$1"
}
about third-party.hbs "$out/THIRD-PARTY.txt"

# cargo-about finds the licence of each crate. It passes over notices, which the
# Apache licence wants passed on, and over some code from elsewhere inside a crate.
sources=$(mktemp)
trap 'rm -f "$sources"' EXIT
about sources.hbs "$sources"
sed -n 's/^crate \(.*\)\/Cargo.toml$/\1/p' "$sources" | while read -r crate; do
    [ "$crate" != "$PWD" ] || continue
    {
        find "$crate" -type f \( -iname 'NOTICE*' -o -iname 'COPYRIGHT*' -o -iname '*THIRD-PARTY*' \) ! -name '*.rs'
        find "$crate" -mindepth 2 -type f \( -iname 'LICEN[CS]E*' -o -iname 'COPYING*' \) ! -name '*.rs'
    } | LC_ALL=C sort -u | while read -r file; do
        grep -qxF "text $file" "$sources" && continue
        printf -- '-%.0s' {1..80}
        printf '\n%s\n' "${file#"${crate%/*}"/}"
        printf -- '-%.0s' {1..80}
        printf '\n\n%s\n\n' "$(cat "$file")"
    done
done >>"$out/THIRD-PARTY.txt"

cp LICENSE "$out/LICENSE"
cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$out/"
cp "$here/BASE-IMAGE.txt" "$out/"
