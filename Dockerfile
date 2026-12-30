# syntax=docker/dockerfile:1

FROM rust:1.85-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY config ./config
RUN cargo build --release --bin node

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /app/target/release/node /usr/local/bin/kilat-node
COPY config /app/config

ENV RUST_LOG=info
EXPOSE 7001 8001
VOLUME ["/app/data"]

ENTRYPOINT ["kilat-node", "--config", "/app/config/node-1.toml"]
