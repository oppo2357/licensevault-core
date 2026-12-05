# licensevault-core

[![CI](https://github.com/oppo2357/licensevault-core/actions/workflows/ci.yml/badge.svg)](https://github.com/oppo2357/licensevault-core/actions/workflows/ci.yml)

Zero-dependency TypeScript core library for **offline Ed25519 software license keys (`LV1.`)** and **signed monotonic Certificate Revocation Lists (CRLs)**.

- **Interactive Browser Studio (Try Live):** [LicenseVault Interactive Studio](https://oppo2357.github.io/neon-forge-arcade/licensevault/?ref=github-licensevault-core)
- **Zero Runtime Dependencies:** Pure Node.js 20+ TypeScript (`node:crypto` only)
- **License:** MIT

## Quick Start (1 Command)
```bash
npm install
npm test
npm run demo
```

## Need the Full Production Licensing & Billing Webhook Server? (`LicenseVault Pro` — $39 Indie / $99 Team)
- Native webhook adapters for **Stripe, Paddle, Lemon Squeezy, and Standard Webhooks** with raw-byte signature verification & idempotency locks
- Scalable **signed CRL endpoint (`GET /crl.json`)** with conditional `ETag` / `304` and atomic build-before-commit
- Atomic restart-safe `JsonFileStateStore` persistence + tip-verified SHA-256 audit chain + 16-vector security eval harness + `Dockerfile`

👉 **[Try the Live Studio & Buy LicenseVault Pro Instantly with Base USDC ($39)](https://oppo2357.github.io/neon-forge-arcade/licensevault/?ref=github-licensevault-core#pricing)**
