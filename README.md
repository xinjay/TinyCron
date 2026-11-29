<div align="center">

# TinyCron

**Ultra-lightweight, single-binary automation scheduler & plugin runtime built for 512MB RAM Linux VPS.**

**English** | [简体中文](README_zh-CN.md)

[![CI](https://github.com/xinjay/TinyCron/actions/workflows/ci.yml/badge.svg)](https://github.com/xinjay/TinyCron/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/xinjay/TinyCron?include_prereleases)](https://github.com/xinjay/TinyCron/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](go.mod)

</div>

---

TinyCron is a pure-Go (`CGO_ENABLED=0`) automation platform engineered specifically for low-memory Linux servers (such as 512MB VPS instances on Debian, Ubuntu, CentOS, or AlmaLinux across `amd64` and `arm64`).

Instead of bundling Node.js, Python, or Docker daemons, TinyCron embeds its entire Web UI into a single static binary keeping idle memory around **15–25 MB**, and executes tasks as **short-lived isolated child processes** that return 100% of their RAM to the OS immediately upon exit.

---

## Why TinyCron?

| Dimension | System `crontab` + Scripts | Heavyweight Panels (e.g. Docker / Node / Python) | **TinyCron** |
| :--- | :--- | :--- | :--- |
| **Idle Memory** | ~0 MB | Often 150–400+ MB | **15–25 MB** (single static Go binary) |
| **OOM Protection** | None (runaway jobs crash VPS) | Heavy container overhead | **Pre-flight `/proc/meminfo` circuit breaker** + global concurrency cap + `Setpgid` process-group kill |
| **Secrets & Security** | Plaintext in files/env | Varies | **AES-256-GCM** encrypted secrets via `stdin`, low-privilege `tinycron` user, Argon2id + optional TOTP 2FA |
| **Plugin & Task Reuse** | Copy-paste scripts & cron lines | Often tied to single script | **1:N decoupling** (1 plugin template -> N tasks with isolated params, secrets, and `TC_DATA_DIR`) |
| **Supply-Chain & AI Workflow** | Manual SSH editing | Manual UI editing | **Ed25519-verified** plugin marketplace + local `tc` CLI + built-in **AI Skills** (`tinycron-plugin-dev` & `tinycron-ops`) |

---

## Key Features

- **Zero-Dependency Plugin SDK ([sdk/](sdk/))**: Uses only the Go standard library. Supports `stdin` JSON input (with decrypted secrets), `stdout` JSONL structured logging & `log.Summary`, atomic state persistence in `TC_DATA_DIR`, and standard exit codes (`0` success / `78` skipped / `1` failed).
- **512MB Anti-OOM Guardrails**: Global concurrency limit (default `2`), `/proc/meminfo` low-memory circuit breaker (default `< 64 MB` skips scheduling & alerts), `Setpgid` process-group termination to prevent orphan processes, and `1 MB` per-run log truncation with retention pruning.
- **Ed25519-Verified Plugin Marketplace**: Built-in multi-arch plugin registry client with mandatory Ed25519 signature verification and optional mirror prefix support, backed by the official curated registry [tinycron-plugins](https://github.com/xinjay/tinycron-plugins) (`cf-ddns`, `s3-backup`, `http-probe-pro`, `ssl-cert-watch`).
- **Hardened HTTPS & Layered Auth**: Built-in Let's Encrypt auto-HTTPS (or custom certs + [cf-iptables.sh](deploy/cf-iptables.sh) Cloudflare-only port 443 firewall script); Web admin auth (low-memory Argon2id + optional TOTP 2FA + IP brute-force lockout); scoped CLI tokens (`readonly` / `operator` / `admin`).
- **Embedded Minimalist Web UI**: Go Template + HTMX + Alpine.js bundled via `go:embed`—supports dynamic schema-driven forms, mobile-responsive layout, and live SSE log streaming with zero external CDN dependencies.
- **CLI + Dual AI Skill Loop**: Cross-platform `tc` CLI (`init` / `test` / `pack` / `push` / `task` / `runs` / `logs`) paired with [tinycron-plugin-dev](skills/tinycron-plugin-dev/SKILL.md) and [tinycron-ops](skills/tinycron-ops/SKILL.md) so AI agents can scaffold, dry-run, package, deploy, and troubleshoot tasks end-to-end.

---

## Screenshots

<details open>
<summary><b>Dashboard — 17.7 MB heap usage on a 512MB VPS & anti-OOM circuit breaker</b></summary>

![TinyCron Dashboard](docs/images/dashboard.png)

</details>

<details open>
<summary><b>Plugin Marketplace — Unprivileged binaries with Ed25519 signature verification</b></summary>

![TinyCron Plugin Marketplace](docs/images/marketplace.png)

</details>

<details open>
<summary><b>Task Scheduler — Cron schedules, overlap policies & Webhook triggers</b></summary>

![TinyCron Task Scheduler](docs/images/tasks.png)

</details>

---

## Quick Start (Linux `amd64` / `arm64`, systemd)

### 1. One-Line Install on VPS

```bash
curl -fsSL https://raw.githubusercontent.com/xinjay/TinyCron/main/deploy/install.sh | sudo bash
```

> If your server has slow GitHub connectivity, pass a mirror prefix:
> ```bash
> curl -fsSL https://ghfast.top/https://raw.githubusercontent.com/xinjay/TinyCron/main/deploy/install.sh | sudo TINYCRON_MIRROR="https://ghfast.top/" bash
> ```

The installer creates an unprivileged `tinycron` system user, sets up `/opt/tinycron` with strict permissions, verifies the release SHA-256 checksum, grants `cap_net_bind_service` (for ports 80/443 without running as root), and starts the `systemd` service.

### 2. Initialize Admin Account & CLI Token

> **Important**: Always run CLI DB initialization commands as the `tinycron` user (not `root`) to keep SQLite file ownership consistent with the daemon.

```bash
# Optional: enable automatic HTTPS by setting server.domain in /opt/tinycron/config.yaml
sudo vi /opt/tinycron/config.yaml && sudo systemctl restart tinycron

# Create Web Admin account
sudo su -s /bin/sh tinycron -c "tinycron init-admin -c /opt/tinycron/config.yaml --username admin --password '<STRONG_PASSWORD>'"

# Issue an admin token for remote `tc` CLI management
sudo su -s /bin/sh tinycron -c "tinycron token create -c /opt/tinycron/config.yaml --name local-cli --scope admin"
```

### 3. Develop, Dry-Run, and Deploy a Plugin Locally

Download `tc` for your workstation from [GitHub Releases](https://github.com/xinjay/TinyCron/releases) (or build from source with `go install ./cmd/tc`), then:

```bash
tc auth login --endpoint https://your-domain.example --token <tc_ad_...>
tc plugin init ./my-job --sdk-path ./sdk
tc plugin test ./my-job --input ./my-job/test.input.json
tc plugin pack ./my-job -o my-job.tar.gz
tc plugin push my-job.tar.gz
```

---

## Ready-to-Use Example Plugins

Explore [examples/](examples/) for zero-dependency reference plugins built with `sdk/`:

- **[ssl-expiry-watch](examples/ssl-expiry-watch/)**: Checks TLS/SSL certificate expiration across multiple domains, alerts when remaining validity drops below a threshold, and supports Webhook notifications.
- **[http-uptime-probe](examples/http-uptime-probe/)**: Periodically probes HTTP/HTTPS endpoints (status code + 64KB-bounded keyword check) and leverages `TC_DATA_DIR` state persistence to fire Webhook alerts **only on `UP <-> DOWN` transitions**.
- **[hello-http](examples/hello-http/)**: Minimal HTTP probe template demonstrating `sdk.Run`, `secrets` injection, and `log.Summary`.

---

## Build from Source

```bash
# Build static Linux server binary (amd64 or arm64)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o tinycron-linux-amd64 ./cmd/tinycron

# Install local `tc` CLI
go install ./cmd/tc

# Run unit tests
go test ./...
(cd sdk && go test ./...)
```

---

## Documentation & Repo Structure

- Architecture Design (zh-CN): [docs/architecture.md](docs/architecture.md)
- Product Specification (zh-CN): [docs/spec.zh-CN.md](docs/spec.zh-CN.md)
- Zero-Dependency Plugin SDK: [sdk/](sdk/)
- Deployment Suite & Cloudflare Firewall Helper: [deploy/](deploy/)
- AI Agent Skills: [tinycron-plugin-dev](skills/tinycron-plugin-dev/SKILL.md) | [tinycron-ops](skills/tinycron-ops/SKILL.md)

---

## License

Released under the [MIT License](LICENSE).
