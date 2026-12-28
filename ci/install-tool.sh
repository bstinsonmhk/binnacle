#!/usr/bin/env bash
# Installs a pinned release binary into ~/.local/bin after checking its SHA-256.
# Usage: install-tool.sh cargo-deny|actionlint
set -euo pipefail

case "${1:-}" in
    cargo-deny)
        version=0.22.3
        sha256=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c
        dir=cargo-deny-$version-x86_64-unknown-linux-musl
        url=https://github.com/EmbarkStudios/cargo-deny/releases/download/$version/$dir.tar.gz
        member=$dir/cargo-deny
        ;;
    actionlint)
        version=1.7.12
        sha256=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
        url=https://github.com/rhysd/actionlint/releases/download/v$version/actionlint_${version}_linux_amd64.tar.gz
        member=actionlint
        ;;
    *)
        echo "usage: $0 cargo-deny|actionlint" >&2
        exit 2
        ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl --silent --show-error --fail --location --retry 5 --retry-all-errors \
    --output "$work/archive.tar.gz" "$url"
echo "$sha256  $work/archive.tar.gz" | sha256sum --check --quiet
tar --extract --gzip --file "$work/archive.tar.gz" --directory "$work" "$member"
install -D --mode 0755 "$work/$member" "$HOME/.local/bin/$1"
echo "installed $1 $version"
if [ -n "${GITHUB_PATH:-}" ]; then
    echo "$HOME/.local/bin" >>"$GITHUB_PATH"
fi
