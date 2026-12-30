# kilat-node

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/rizqianymore/kilat-blockchains/blob/main/LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021-orange.svg)](https://www.rust-lang.org/)

Full node daemon, P2P network, HTTP JSON RPC server, Prometheus metrics, and built-in Bootstrap 5 block explorer for **Kilat Blockchain**.

## Features

- Persistent **`redb` v3** storage with per-account table (`accounts`), `tx_index`, chain-identity lock, and automatic schema migration
- Bounded **mempool** (`5,000` txs, fee/nonce ordering, dedup, lowest-fee eviction)
- Hardened **P2P** (`Hello` chain handshake, `Ping`/`Pong`, `GetBlocks`/`Blocks` sync, `2 MiB` capped reader, `Semaphore(128)` global cap, per-IP limit `8`, connect/I/O timeouts)
- **`axum` HTTP RPC** with 14 endpoints, `256 KiB` body limit, rate limiting, security headers (`nosniff`, `DENY`, `no-store`), CORS, optional `X-API-Key` on `POST /mine`, and graceful shutdown
- Built-in **Web Block Explorer** (`GET /`) and **Prometheus Metrics** (`GET /metrics`)

## Quick Start

```bash
RUST_LOG=info cargo run --release -- --config config/node-1.toml
```

Open `http://127.0.0.1:8001/` for the explorer or `http://127.0.0.1:8001/metrics` for Prometheus metrics.

## Related Repositories

- [kilat-blockchains](https://github.com/rizqianymore/kilat-blockchains) — Monorepo
- [kilat-chain-core](https://github.com/rizqianymore/kilat-chain-core) — Core library
- [kilat-wallet-cli](https://github.com/rizqianymore/kilat-wallet-cli) — Cross-platform CLI wallet
- [kilat-web](https://github.com/rizqianymore/kilat-web) — Landing page

Licensed under **Apache-2.0**. Made in Indonesia.
