# =============================================================================
# Rustberg Docker Image
# Multi-stage, multi-arch build for minimal, secure production image
# =============================================================================
# Build commands:
#   Single arch:  docker build -t rustberg .
#   Multi-arch:   docker buildx build --platform linux/amd64,linux/arm64 -t rustberg .
#   Debug:        docker build --target debug -t rustberg:debug .
# =============================================================================

# -----------------------------------------------------------------------------
# Stage 0: The console — flat files the binary embeds (architecture-neutral)
# -----------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:24-bookworm-slim AS console
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/index.html ui/vite.config.ts ui/tsconfig.json ./
COPY ui/public/ public/
COPY ui/src/ src/
RUN npm run build

# -----------------------------------------------------------------------------
# Stage 1: Build (supports both amd64 and arm64)
# -----------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM rust:1.95-bookworm AS builder

# Build arguments for cross-compilation
ARG TARGETPLATFORM
ARG TARGETARCH
ARG BUILDPLATFORM

# Install minimal dependencies and cargo-zigbuild for cross-compilation
# cargo-zigbuild uses Zig as a linker, which provides hermetic musl support
# without needing external toolchain downloads
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    musl-tools \
    musl-dev \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Zig for the build platform, by checksum (https://ziglang.org/download/index.json),
# and cargo-zigbuild with its own lockfile.
RUN case "$BUILDPLATFORM" in \
        linux/amd64) ZIG_ARCH=x86_64 ZIG_SHA256=d45312e61ebcc48032b77bc4cf7fd6915c11fa16e4aad116b66c9468211230ea ;; \
        linux/arm64) ZIG_ARCH=aarch64 ZIG_SHA256=041ac42323837eb5624068acd8b00cd5777dac4cf91179e8dad7a7e90dd0c556 ;; \
        *) echo "Unsupported build platform: $BUILDPLATFORM" && exit 1 ;; \
    esac && \
    curl -fsSL -o /tmp/zig.tar.xz "https://ziglang.org/download/0.13.0/zig-linux-${ZIG_ARCH}-0.13.0.tar.xz" && \
    echo "${ZIG_SHA256}  /tmp/zig.tar.xz" | sha256sum -c - && \
    tar -xJf /tmp/zig.tar.xz -C /opt && \
    rm /tmp/zig.tar.xz && \
    ln -s "/opt/zig-linux-${ZIG_ARCH}-0.13.0/zig" /usr/local/bin/zig && \
    cargo install cargo-zigbuild --version 0.25.1 --locked

# Set up Rust target based on architecture
RUN case "$TARGETARCH" in \
        amd64) RUST_TARGET="x86_64-unknown-linux-musl" ;; \
        arm64) RUST_TARGET="aarch64-unknown-linux-musl" ;; \
        *) echo "Unsupported architecture: $TARGETARCH" && exit 1 ;; \
    esac && \
    rustup target add $RUST_TARGET && \
    echo "$RUST_TARGET" > /tmp/rust-target

WORKDIR /build

# Copy Cargo files first for dependency caching
COPY Cargo.toml Cargo.lock build.rs ./

# Create dummy source for dependency caching
RUN mkdir -p src && \
    echo 'fn main() { println!("dummy"); }' > src/main.rs && \
    echo 'pub fn dummy() {}' > src/lib.rs

# Build dependencies only (this layer is cached), with `--all-features` like CI
# and the release. `|| true` here only: this layer builds a dummy `src/` to warm
# the cache; the real build below must fail the image if it fails.
RUN RUST_TARGET=$(cat /tmp/rust-target) && \
    cargo zigbuild --release --target $RUST_TARGET --all-features 2>/dev/null || true

# Remove dummy source
RUN rm -rf src/

# Copy actual source, and the console the binary embeds
COPY src/ src/
# `generate-config` prints it, so the binary embeds it.
COPY config.example.toml ./
COPY --from=console /ui/dist/ ui/dist/

# Touch to force rebuild
RUN touch src/main.rs src/lib.rs

# Build the actual binary
RUN RUST_TARGET=$(cat /tmp/rust-target) && \
    RUSTBERG_REQUIRE_CONSOLE=1 cargo zigbuild --locked --release --target $RUST_TARGET --all-features && \
    cp /build/target/$RUST_TARGET/release/rustberg /build/rustberg

# The state directory, created here because the runtime image is distroless and
# has no shell to create one in. Owned by UID 65532, which is `nonroot`.
RUN mkdir -p /build/rustberg-data/data /build/rustberg-data/warehouse && \
    chown -R 65532:65532 /build/rustberg-data

# Verify binary
RUN ls -lh /build/rustberg && file /build/rustberg

# -----------------------------------------------------------------------------
# Stage 2: Minimal Runtime (distroless for maximum security)
# -----------------------------------------------------------------------------
# Distroless: no shell or package manager; only libc and ca-certificates.
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

# OCI Labels
LABEL org.opencontainers.image.title="Rustberg"
LABEL org.opencontainers.image.description="Production-grade Apache Iceberg REST Catalog - 100% Rust"
LABEL org.opencontainers.image.vendor="hupe1980"
LABEL org.opencontainers.image.licenses="Apache-2.0 OR MIT"
LABEL org.opencontainers.image.source="https://github.com/hupe1980/rustberg"
LABEL org.opencontainers.image.documentation="https://hupe1980.github.io/rustberg/"

# Copy binary from builder
COPY --from=builder /build/rustberg /usr/local/bin/rustberg

# The defaults are a file, not environment variables: a variable outranks a
# mounted configuration file, so an `ENV RUSTBERG_PORT` here would silently win
# over the port an operator wrote down. Mount over this path to replace them.
COPY packaging/docker/config.toml /etc/rustberg/config.toml
ENV RUSTBERG_CONFIG=/etc/rustberg/config.toml

# Writable by UID 65532, the `nonroot` user the image runs as.
COPY --from=builder --chown=65532:65532 /build/rustberg-data /var/lib/rustberg
VOLUME ["/var/lib/rustberg"]

# Expose default port
EXPOSE 8000

# Run as non-root (distroless:nonroot uses UID 65532)
USER nonroot:nonroot

# The image is distroless, so the only thing that can probe it is the binary
# itself. `healthcheck` reads /ready, which reports whether the catalog store
# and the policy set are usable — not merely that the process is alive — and
# finds port and scheme where the server does: in the same file and variables.
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/rustberg", "healthcheck"]

# Entrypoint
ENTRYPOINT ["/usr/local/bin/rustberg"]

# -----------------------------------------------------------------------------
# Stage 3: Debug variant (with shell for troubleshooting)
# Build with: docker build --target debug -t rustberg:debug .
# -----------------------------------------------------------------------------
FROM gcr.io/distroless/cc-debian12:debug-nonroot AS debug

LABEL org.opencontainers.image.title="Rustberg (Debug)"
LABEL org.opencontainers.image.description="Debug variant with busybox shell for troubleshooting"

COPY --from=builder /build/rustberg /usr/local/bin/rustberg

COPY packaging/docker/config.toml /etc/rustberg/config.toml
ENV RUSTBERG_CONFIG=/etc/rustberg/config.toml

COPY --from=builder --chown=65532:65532 /build/rustberg-data /var/lib/rustberg
VOLUME ["/var/lib/rustberg"]

EXPOSE 8000

USER nonroot:nonroot

HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/rustberg", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/rustberg"]

# -----------------------------------------------------------------------------
# Default target is the minimal runtime
# -----------------------------------------------------------------------------
FROM runtime
