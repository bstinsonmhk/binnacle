# syntax=docker/dockerfile:1

# Compiles on the build machine's own architecture and cross-compiles when the
# target differs. Emulating arm64 would work too, but takes many times longer.
FROM --platform=$BUILDPLATFORM rust:1.100.1-slim-trixie AS build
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
    && cp "target/$(cat /triple)/release/binnacle-dns" /binnacle-dns

# The same Debian release as the build stage, so the C library matches. Contains
# no shell or package manager, and runs as user 65532.
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /binnacle-dns /binnacle-dns
# 53 is a privileged port. Docker lets any user bind it by default; Kubernetes
# may need NET_BIND_SERVICE or a higher port in BINNACLE_DNS_LISTEN.
EXPOSE 53/udp 53/tcp 8080/tcp
ENTRYPOINT ["/binnacle-dns"]
