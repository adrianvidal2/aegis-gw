# Multi-stage hardened production Dockerfile for aegis-gw (Aegis v2)
FROM rust:1.92-bookworm AS builder

WORKDIR /build
COPY Cargo.toml ./
COPY crates ./crates

RUN cargo build --release --bin aegis-gw

FROM gcr.io/distroless/cc-debian12:nonroot

WORKDIR /app
COPY --from=builder /build/target/release/aegis-gw /usr/local/bin/aegis-gw
COPY config/aegis-gw.production.example.toml /etc/aegis-gw/aegis-gw.toml

# Data Plane (:8090) & isolated Control Plane (:61890)
EXPOSE 8090 61890

ENV RUST_LOG=info,aegis_proxy=info,aegis_mcp=info

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/aegis-gw"]
CMD ["serve", "--config", "/etc/aegis-gw/aegis-gw.toml"]
