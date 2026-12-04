# LiveUX FileManager Rust

<p>
  <a href="https://github.com/LiveUX/file-manager-rs/actions/workflows/ci.yml"><img src="https://github.com/LiveUX/file-manager-rs/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
  <a href="https://liveux.github.io/file-manager-playground/"><img src="https://img.shields.io/badge/Live_Demo-Interactive_Playground-0EA5E9?style=flat-square" alt="Live Demo"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="MIT License"></a>
</p>

**Zero-dependency Rust backend implementation of the LiveUX FileManager HTTP Protocol** — compatible with `@liveux/file-manager` (React, Next.js, Vite, Web Components, Pure HTML), embedding all **12 UI languages** (`include_str!`), symlink-confined local disk storage, SVG XSS sanitization, CSRF protection, and framework-agnostic `HttpRequest`/`HttpResponse` primitives easily mounted in **Axum, Actix-web, Tower, or Rocket** (and extensible with **Apache OpenDAL** for S3/R2/GCS/SFTP).

**Documentation (12 Languages):**
[English](docs/en/README.md) · [Türkçe](docs/tr/README.md) · [Français](docs/fr/README.md) · [Deutsch](docs/de/README.md) · [Español](docs/es/README.md) · [العربية](docs/ar/README.md) · [Italiano](docs/it/README.md) · [Português](docs/pt/README.md) · [Nederlands](docs/nl/README.md) · [Polski](docs/pl/README.md) · [日本語](docs/ja/README.md) · [简体中文](docs/zh_CN/README.md)

## Quick Start

```bash
cargo test
cargo run --example http_server
# Open http://127.0.0.1:8098/ in your browser for the built-in interactive FileManager & Form Picker UI!
```

## Supported Protocol Features (Zero Dependencies)

- **All 20 `/api/action` commands:** `createFolder`, `rename`, `clone`, `move`, `bulkMove`, `delete`, `restoreTrash`, `purgeTrash`, `emptyTrash`, `saveMetadata`, `saveFileMetadata`, `togglePin`, `extractZip`, `createShareLink`, `suggestFileMetadata`, `quotaDetails`, `clearCache`, `checkUsage`, `abortUpload`, `importUrl` (SSRF-safe disabled by default).
- **Pure-Rust zero-dep primitives:** SHA-256 + HMAC-SHA256 expiring `/share` tokens, CRC-32 ZIP builder & extractor (`/zip`, `extractZip`), recursive-descent JSON parser, chunked `/upload`, `/image-edit`, metadata & focal point persistence, and 12 embedded UI languages (`include_str!`).

Connect `@liveux/file-manager` on the frontend:
```ts
createFileManager(document.getElementById('fm')!, {
  baseUrl: 'http://127.0.0.1:8098/_liveux-file-manager',
  theme: 'shadcn',
  locale: 'tr',
});
```

## License

MIT — see [LICENSE](LICENSE).
