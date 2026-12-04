# Changelog

All notable changes to **LiveUX FileManager Rust** (`liveux-file-manager`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-04

### Added
- Zero-dependency Rust core (`[dependencies]` empty) with framework-agnostic `HttpRequest`/`HttpResponse` primitives for Axum, Actix-web, Tower, Rocket, and OpenDAL.
- Full LiveUX FileManager HTTP Protocol parity: all 20 `/api/action` commands, pure-Rust SHA-256/HMAC-SHA256 expiring share links, pure-Rust CRC-32 ZIP builder & extractor, chunked uploads, `/image-edit`, metadata & focal point persistence, quota analytics, and trash index restore.
- Symlink-confined storage, SVG XSS sanitization, constant-time CSRF verification, and 12 embedded UI languages (`include_str!`).
- Built-in interactive browser demo UI in `examples/http_server.rs` (`cargo run --example http_server` -> `http://127.0.0.1:8098/`).
