# Build a fully static musl binary, then ship it alone on scratch.
FROM docker.io/library/rust:1-slim-bookworm AS build
ARG TARGETARCH
RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/root/.cargo/registry \
    --mount=type=cache,target=/src/target,sharing=locked \
    case "$TARGETARCH" in \
    amd64|"") MUSL_TARGET=x86_64-unknown-linux-musl ;; \
    arm64) MUSL_TARGET=aarch64-unknown-linux-musl ;; \
    *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && rustup target add "$MUSL_TARGET" \
    && target_var="$(echo "$MUSL_TARGET" | tr '-' '_')" \
    && export "CC_${target_var}=musl-gcc" \
    && CARGO_PROFILE_RELEASE_STRIP=true \
    cargo build --release --locked --target "$MUSL_TARGET" -p wormhole \
    && cp "/src/target/$MUSL_TARGET/release/wormhole" /src/wormhole

FROM scratch
COPY --from=build /src/wormhole /wormhole
# The cert store defaults to the working directory, and the
# server writes ca.crt, wormhole.crt/key, token.key/pub and
# client.token there on first run. Scratch images have no
# writable working directory, so mount a volume at a writable
# path and set WORMHOLE_CERT_DIR to it for store mode (see
# compose.example.yml).
# Run unprivileged. Publishing a port below 1024 needs a rootful run
# (for example --user root) or a raised unprivileged port range.
USER 65534:65534
ENTRYPOINT ["/wormhole"]
CMD ["--help"]
