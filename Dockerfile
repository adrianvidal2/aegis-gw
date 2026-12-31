# Multi-stage hardened production Dockerfile for aegis-gw
FROM rust:1-trixie AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --locked --release --bin aegis-gw \
    && mkdir -p /build/empty_dir

FROM gcr.io/distroless/cc-debian13:nonroot

WORKDIR /app
COPY --from=builder /build/target/release/aegis-gw /usr/local/bin/aegis-gw
COPY config/aegis-gw.production.example.toml /etc/aegis-gw/aegis-gw.toml
# Pre-seed writable mountpoints with nonroot (65532:65532) ownership so named Docker volumes work without root
COPY --from=builder --chown=65532:65532 /build/empty_dir /app/models
COPY --from=builder --chown=65532:65532 /build/empty_dir /var/log/aegis-gw
COPY --from=builder --chown=65532:65532 /build/empty_dir /var/lib/aegis-gw

# Data Plane (:8090) & isolated Control Plane (:61890)
EXPOSE 8090 61890

ENV RUST_LOG=info,aegis_proxy=info,aegis_mcp=info

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/aegis-gw"]
CMD ["serve", "--config", "/etc/aegis-gw/aegis-gw.toml"]
