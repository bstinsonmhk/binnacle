# syntax=docker/dockerfile:1

# Compiles on the build machine's own architecture and cross-compiles when the
# target differs. Emulating arm64 would work too, but takes many times longer.
# Pinned by digest; Dependabot proposes updates. Keep the version in step with
# RUST_VERSION in .github/workflows/ci.yml.
FROM --platform=$BUILDPLATFORM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS build
ARG BUILDARCH
ARG TARGETARCH
WORKDIR /build

ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc

RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) triple=x86_64-unknown-linux-gnu; packages="gcc-x86-64-linux-gnu libc6-dev-amd64-cross" ;; \
        arm64) triple=aarch64-unknown-linux-gnu; packages="gcc-aarch64-linux-gnu libc6-dev-arm64-cross" ;; \
        *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    echo "$triple" > /triple; \
    if [ "$BUILDARCH" != "$TARGETARCH" ]; then \
        apt-get update; \
        apt-get install -y --no-install-recommends $packages; \
        rm -rf /var/lib/apt/lists/*; \
        rustup target add "$triple"; \
    fi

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

# The same Debian release as the build stage, so the C library matches. Contains
# no shell or package manager, and runs as user 65532.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY --from=build /binnacle-dns /binnacle-dns
# Where to mount a volume for BINNACLE_STATE_DIR. A new named volume takes over the
# owner of this directory. The variable is not set here, because without a volume
# nothing should be stored.
COPY --from=build --chown=65532:65532 /state /state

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
