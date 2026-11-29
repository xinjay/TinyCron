<div align="center">

# TinyCron

**专为 512MB 低内存 Linux VPS 打造的极轻量化单二进制自动化调度与插件运行平台**

[English](README.md) | **简体中文**

[![CI](https://github.com/xinjay/TinyCron/actions/workflows/ci.yml/badge.svg)](https://github.com/xinjay/TinyCron/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/xinjay/TinyCron?include_prereleases)](https://github.com/xinjay/TinyCron/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](go.mod)

</div>

---

TinyCron 是一个纯 Go 静态编译（`CGO_ENABLED=0`）的轻量级自动化调度平台，适用于 Debian / Ubuntu / CentOS / AlmaLinux 等主流 Linux 发行版（支持 `amd64` 与 `arm64`）。

它不依赖 Docker、Node.js 或 Python 运行时，Web 控制台全量内嵌进单个二进制文件中，服务端常驻内存控制在 **15~25MB**；任务采用**短生命周期独立子进程契约**，执行结束即 100% 归还内存给操作系统。

---

## 为什么选择 TinyCron？

| 维度 | 系统 `crontab` + 脚本 | 常见重量级面板（Docker / Node / Python） | **TinyCron** |
| :--- | :--- | :--- | :--- |
| **常驻内存** | ~0 MB | 通常 150~400+ MB | **15~25 MB**（单静态 Go 二进制） |
| **防 OOM 保护** | 无（任务失控易拖死小鸡） | 容器自身开销较大 | **`/proc/meminfo` 低内存熔断** + 全局并发上限 + `Setpgid` 进程组强杀 |
| **密钥与安全** | 明文散落在脚本或环境变量 | 视面板而定 | **AES-256-GCM** 静态加密 + `stdin` 注入、低权限 `tinycron` 运行用户、Argon2id + TOTP 2FA |
| **插件与任务复用** | 复制粘贴脚本和 Cron 行 | 多与单脚本强绑定 | **Plugin 与 Task 1:N 解耦**（一套插件模板挂载多个独立参数、Secrets 与 `TC_DATA_DIR` 状态目录） |
| **生态与 AI 协同** | 手动 SSH 编辑维护 | 手动在网页端编辑 | **Ed25519 强制验签**插件市场 + 本地 `tc` CLI + 内置**双 AI Skill 闭环** |

---

## 核心特性

- **零依赖插件 SDK ([sdk/](sdk/))**：仅依赖 Go 标准库，支持 `stdin` JSON 安全传参（含加密 Secrets）、`stdout` JSONL 结构化日志与 `log.Summary` 摘要提取、`TC_DATA_DIR` 原子状态读写、标准退出码（`0` 成功 / `78` 条件跳过 / `1` 失败）。
- **512MB 防 OOM 安全网**：全局并发上限控制（默认 `2`）、`/proc/meminfo` 低内存熔断（默认 `< 64MB` 拒绝拉起新任务并告警）、`Setpgid` 进程组强杀防孤儿进程、单次 `1MB` 日志截断与自动轮转清理。
- **Ed25519 验签插件市场**：内置多架构插件仓库客户端（UI Marketplace），强制校验发布者 Ed25519 签名并支持国内镜像前缀（`mirror_prefix`），官方策展仓库 [tinycron-plugins](https://github.com/xinjay/tinycron-plugins) 已内置 `cf-ddns`、`s3-backup`、`http-probe-pro`、`ssl-cert-watch` 等开箱即用插件。
- **HTTPS 与分层鉴权**：支持绑定域名内置 Let's Encrypt 自动 HTTPS（或自定义证书配合 [cf-iptables.sh](deploy/cf-iptables.sh) 锁死 Cloudflare 回源）；Web 管理员密码（低内存 Argon2id）+ 可选 TOTP 2FA + IP 防爆破；CLI 分级 Token（`readonly` / `operator` / `admin`）。
- **离线极简 Web UI**：Go Template + HTMX + Alpine.js 全量 `go:embed` 打入单二进制，支持动态 Schema 表单、移动端响应式布局与 SSE 实时终端日志流。
- **CLI 与双 AI Skill 闭环**：本地跨平台 `tc` 工具支持一键脚手架、模拟干跑、静态 ELF 校验打包与远程管理；配套 [tinycron-plugin-dev](skills/tinycron-plugin-dev/SKILL.md) 与 [tinycron-ops](skills/tinycron-ops/SKILL.md) 规范，可由 AI 自动完成插件开发、验证、发布与排障。

---

## 界面预览

<details open>
<summary><b>仪表盘 — 512MB VPS 上仅 17.7 MB 堆内存占用与防 OOM 水位监控</b></summary>

![TinyCron 仪表盘](docs/images/dashboard.png)

</details>

<details open>
<summary><b>插件仓库 — 3A 零特权与 Ed25519 签名验证</b></summary>

![TinyCron 插件仓库](docs/images/marketplace.png)

</details>

<details open>
<summary><b>任务调度 — Cron 表达式、重叠策略与 Webhook 触发</b></summary>

![TinyCron 任务调度](docs/images/tasks.png)

</details>

---

## 快速开始（Linux `amd64` / `arm64`, systemd）

### 1. 一键安装到 VPS

```bash
curl -fsSL https://raw.githubusercontent.com/xinjay/TinyCron/main/deploy/install.sh | sudo bash
```

> 若服务器直连 GitHub 较慢，可传入镜像前缀：
> ```bash
> curl -fsSL https://ghfast.top/https://raw.githubusercontent.com/xinjay/TinyCron/main/deploy/install.sh | sudo TINYCRON_MIRROR="https://ghfast.top/" bash
> ```

安装脚本会自动创建低权限 `tinycron` 系统用户、加固 `/opt/tinycron` 目录权限、从 GitHub Releases 拉取对应架构二进制并校验 SHA-256、授予 `cap_net_bind_service`（无需 root 即可监听 80/443），并注册启动 `systemd` 服务。

### 2. 初始化管理员账号与 CLI Token

> **重要提示**：请务必以 `tinycron` 用户身份执行数据库初始化命令（避免用 `root` 直接执行导致 SQLite 数据目录权限冲突）。

```bash
# 可选：编辑配置填入 server.domain 启用自动 HTTPS（需放通 80/443）
sudo vi /opt/tinycron/config.yaml && sudo systemctl restart tinycron

# 初始化 Web 管理员账号
sudo su -s /bin/sh tinycron -c "tinycron init-admin -c /opt/tinycron/config.yaml --username admin --password '<强密码>'"

# 签发远程 tc CLI 管理员 Token
sudo su -s /bin/sh tinycron -c "tinycron token create -c /opt/tinycron/config.yaml --name local-cli --scope admin"
```

### 3. 在本地开发、干跑并推送插件

从 [GitHub Releases](https://github.com/xinjay/TinyCron/releases) 下载对应平台的 `tc` 工具（或本地 `go install ./cmd/tc`）：

```bash
tc auth login --endpoint https://你的域名 --token <tc_ad_...>
tc plugin init ./my-job --sdk-path ./sdk
tc plugin test ./my-job --input ./my-job/test.input.json
tc plugin pack ./my-job -o my-job.tar.gz
tc plugin push my-job.tar.gz
```

---

## 开箱即用的示例插件

在 [examples/](examples/) 目录下提供了完全零第三方依赖的参考插件：

- **[ssl-expiry-watch](examples/ssl-expiry-watch/)**：批量检测域名 TLS/SSL 证书剩余有效期，支持临期阈值告警与 Webhook 推送。
- **[http-uptime-probe](examples/http-uptime-probe/)**：周期性拨测 HTTP/HTTPS 服务状态码、延迟与响应关键词（64KB 内存安全截断），并基于 `TC_DATA_DIR` 状态持久化实现**仅在 `UP <-> DOWN` 状态变更时发送 Webhook**，避免告警轰炸。
- **[hello-http](examples/hello-http/)**：极简 HTTP 拨测模板，演示 `sdk.Run`、`secrets` 注入与 `log.Summary` 用法。

---

## 从源码构建（进阶）

```powershell
# PowerShell (Windows) 交叉编译 Linux x86_64 纯静态服务端
$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="amd64"
go build -trimpath -ldflags="-s -w" -o tinycron-linux-amd64 ./cmd/tinycron
Remove-Item Env:CGO_ENABLED,Env:GOOS,Env:GOARCH

# 安装本地 tc 管理工具
go install ./cmd/tc
```

```bash
# 运行完整单元测试（主模块 + 零依赖 SDK）
go test ./...
(cd sdk && go test ./...)
```

---

## 目录导航

- 架构详细设计：[docs/architecture.md](docs/architecture.md)
- 需求规格说明书：[docs/spec.zh-CN.md](docs/spec.zh-CN.md)
- 零依赖插件 SDK：[sdk/](sdk/)
- 示例插件目录：[examples/](examples/)
- 部署与防火墙脚本：[deploy/](deploy/)
- AI Skills：[tinycron-plugin-dev](skills/tinycron-plugin-dev/SKILL.md) | [tinycron-ops](skills/tinycron-ops/SKILL.md)

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
