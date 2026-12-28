# syntax=docker/dockerfile:1

# Both base images are Red Hat's Universal Base Image 9, from the same minor
# release, so the C library matches. Pinned by digest; Dependabot proposes updates.

# Compiles on the build machine's own architecture and cross-compiles when the
# target differs. Emulating arm64 would work too, but takes many times longer.
FROM --platform=$BUILDPLATFORM registry.access.redhat.com/ubi9/ubi:9.9@sha256:2d21cd0f4df65ece0483d3c4469887d09070077ebef20efb9f3da67016718096 AS rust
ARG BUILDARCH
# Dependabot does not see the versions in this file's ARG and ADD lines. Keep this
# one in step with RUST_VERSION in .github/workflows/ci.yml.
ARG RUST_VERSION=1.100.1
ENV CARGO_HOME=/usr/local/cargo \
    RUSTUP_HOME=/usr/local/rustup \
    PATH=/usr/local/cargo/bin:$PATH
ADD --checksum=sha256:dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13 --chmod=755 \
    https://static.rust-lang.org/rustup/archive/1.29.4/x86_64-unknown-linux-gnu/rustup-init /tmp/rustup-init-amd64
ADD --checksum=sha256:62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125 --chmod=755 \
    https://static.rust-lang.org/rustup/archive/1.29.4/aarch64-unknown-linux-gnu/rustup-init /tmp/rustup-init-arm64
RUN "/tmp/rustup-init-$BUILDARCH" -y --no-modify-path --profile minimal --default-toolchain "$RUST_VERSION"
WORKDIR /build

# The licence texts of everything that is compiled in. The same for every target.
FROM rust AS licenses
ARG BUILDARCH
# Dependabot does not see these. The checksums are of the release's own files.
ADD --checksum=sha256:3ad1e94ea1e63d69d1961f4fb15ccbbe9575d906111f96d2cb4dce6df48f71b4 \
    https://github.com/EmbarkStudios/cargo-about/releases/download/0.9.3/cargo-about-0.9.3-x86_64-unknown-linux-musl.tar.gz /tmp/amd64.tar.gz
ADD --checksum=sha256:eb4d9ff6ebd2518152a8308729431a04b3836e71d2bd5ead7aea69f91a71162e \
    https://github.com/EmbarkStudios/cargo-about/releases/download/0.9.3/cargo-about-0.9.3-aarch64-unknown-linux-musl.tar.gz /tmp/arm64.tar.gz
RUN tar -xzf "/tmp/$BUILDARCH.tar.gz" -C /usr/local/bin --strip-components=1 --wildcards '*/cargo-about'
COPY Cargo.toml Cargo.lock LICENSE ./
RUN mkdir src && touch src/lib.rs src/main.rs && cargo fetch --locked
COPY ci/licenses ci/licenses
RUN ci/licenses/generate.sh /licenses

FROM rust AS build
ARG BUILDARCH
ARG TARGETARCH

# Red Hat has no cross C library package. So for another architecture this installs
# that architecture's own packages into /sysroot, which clang and lld compile
# against. They are only read, never run; hence no install scripts.
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) arch=x86_64 ;; \
        arm64) arch=aarch64 ;; \
        *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    triple="$arch-unknown-linux-gnu"; \
    echo "$triple" > /triple; \
    options="-y --nodocs --setopt=install_weak_deps=0"; \
    dnf install $options gcc glibc-devel; \
    if [ "$BUILDARCH" != "$TARGETARCH" ]; then \
        dnf install $options clang lld llvm; \
        dnf install $options --installroot=/sysroot --releasever=9 --forcearch="$arch" \
            --setopt=tsflags=noscripts gcc glibc-devel; \
        rustup target add "$triple"; \
        name=$(echo "$triple" | tr - _); \
        printf '%s\n' \
            "[target.$triple]" \
            'linker = "clang"' \
            "rustflags = [\"-Clink-args=--target=$triple --sysroot=/sysroot --gcc-toolchain=/sysroot/usr -fuse-ld=lld\"]" \
            '[env]' \
            "CC_$name = \"clang\"" \
            "AR_$name = \"llvm-ar\"" \
            "CFLAGS_$name = \"--sysroot=/sysroot\"" \
            > "$CARGO_HOME/config.toml"; \
    fi; \
    dnf clean all

# Dependencies change rarely, so they get their own layer.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
    && touch src/lib.rs \
    && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked --target "$(cat /triple)"

COPY src src
# Cargo compares timestamps, and the copied files may be older than the stubs.
RUN touch src/lib.rs src/main.rs \
    && cargo build --release --locked --target "$(cat /triple)" \
    && cp "target/$(cat /triple)/release/binnacle-dns" /binnacle-dns \
    && mkdir /state

# Contains the C library, a shell and a few basic tools, but no package manager.
FROM registry.access.redhat.com/ubi9/ubi-micro:9.9@sha256:1e9b608b3cc00106edbb51b396c9cc4abd7f390b1bec3dbff769afd14ec12d03
COPY --from=licenses /licenses /licenses
COPY --from=build /binnacle-dns /binnacle-dns
# For BINNACLE_STATE_DIR. A new volume takes over the ownership of this directory,
# so it has to be declared after the copy. The variable is not set here:
# whether anything is stored is for whoever runs this to decide.
COPY --from=build --chown=65532:65532 /state /state
VOLUME /state

# The port is above 1024 so that the container needs no capabilities at all. Map
# port 53 to it: `docker run -p 53:1053/udp -p 53:1053/tcp`, or in a Service.
ENV BINNACLE_DNS_LISTEN=0.0.0.0:1053
# The default is loopback, which neither probes nor published ports can reach.
ENV BINNACLE_HTTP_LISTEN=0.0.0.0:8080
EXPOSE 1053/udp 1053/tcp 8080/tcp

# Numeric, so that Kubernetes can verify runAsNonRoot.
USER 65532:65532
ENTRYPOINT ["/binnacle-dns"]

# Last, because REVISION differs in every build.
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="binnacle-dns" \
      org.opencontainers.image.description="Homelab DNS server for k3s: recursive resolving, ad blocking and a small local zone" \
      org.opencontainers.image.source="https://github.com/bstinsonmhk/binnacle" \
      org.opencontainers.image.documentation="https://github.com/bstinsonmhk/binnacle#readme" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"
# The base image's labels would present this as a product of Red Hat's, whose terms
# want its name taken off a changed image. com.redhat.license_terms stays: it links
# to the terms of the base image.
LABEL name="binnacle-dns" \
      vendor="Binnacle" \
      maintainer="Binnacle" \
      version="$VERSION" \
      release="$VERSION" \
      vcs-ref="$REVISION" \
      build-date="" \
      org.opencontainers.image.created="" \
      url="https://github.com/bstinsonmhk/binnacle" \
      summary="Homelab DNS server for k3s" \
      description="Homelab DNS server for k3s: recursive resolving, ad blocking and a small local zone" \
      com.redhat.component="" \
      cpe="" \
      io.k8s.display-name="binnacle-dns" \
      io.k8s.description="Homelab DNS server for k3s: recursive resolving, ad blocking and a small local zone"
