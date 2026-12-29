#!/usr/bin/env bash
# Installs a pinned release binary into ~/.local/bin after checking its SHA-256.
# Usage: install-tool.sh cargo-deny|actionlint|cargo-llvm-cov|cargo-mutants|helm|kubectl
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
    cargo-llvm-cov)
        version=0.9.4
        sha256=bbb821cd0a04d712d80a667724b86139373fdf534e51cdbf158ece6d90613267
        url=https://github.com/taiki-e/cargo-llvm-cov/releases/download/v$version/cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz
        member=cargo-llvm-cov
        ;;
    cargo-mutants)
        version=27.1.0
        sha256=dfe6dc37d0342c891d2829b5a695aa57c2d0edecef7e7d0399a30cc6e206411e
        url=https://github.com/sourcefrog/cargo-mutants/releases/download/v$version/cargo-mutants-x86_64-unknown-linux-gnu.tar.gz
        member=cargo-mutants
        ;;
    helm)
        version=4.3.3
        sha256=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656
        url=https://get.helm.sh/helm-v$version-linux-amd64.tar.gz
        member=linux-amd64/helm
        ;;
    kubectl)
        # The version of k3s in ci/k8s/cluster.sh.
        version=1.37.4
        sha256=dbb78632a3ce9f64c5dbe98bf4200d3063ef67f806745cdf95caf0e1497f4ca8
        url=https://dl.k8s.io/release/v$version/bin/linux/amd64/kubectl
        # Not an archive.
        member=
        ;;
    *)
        echo "usage: $0 cargo-deny|actionlint|cargo-llvm-cov|cargo-mutants|helm|kubectl" >&2
        exit 2
        ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl --silent --show-error --fail --location --retry 5 --retry-all-errors \
    --output "$work/archive.tar.gz" "$url"
echo "$sha256  $work/archive.tar.gz" | sha256sum --check --quiet
if [ -n "$member" ]; then
    tar --extract --gzip --file "$work/archive.tar.gz" --directory "$work" "$member"
else
    member=archive.tar.gz
fi
install -D --mode 0755 "$work/$member" "$HOME/.local/bin/$1"
echo "installed $1 $version"
if [ -n "${GITHUB_PATH:-}" ]; then
    echo "$HOME/.local/bin" >>"$GITHUB_PATH"
fi
