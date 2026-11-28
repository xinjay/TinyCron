# TinyCron — 极轻量化 VPS 自动化框架与统一调度管理后端

专为 **512MB RAM / CentOS 7 (x86_64)** 低配 VPS 设计的单二进制自动化调度平台。采用 **纯 Go 静态编译（`CGO_ENABLED=0`）+ 短生命周期独立子进程插件契约 + 零外部运行时依赖**，服务端常驻内存控制在 **15~25MB**，任务执行结束即 100% 释放内存。

## 核心特性

- **零依赖插件 SDK (`sdk/`)**：仅依赖 Go 标准库，支持 `stdin` JSON 安全传参（含加密 Secrets）、`stdout` JSONL 结构化日志与摘要提取、`TC_DATA_DIR` 原子状态读写、标准退出码（`0` 成功 / `78` 条件跳过 / `1` 失败）。
- **Plugin 与 Task 1:N 解耦**：一套插件模板可挂载多个独立参数、Secrets 与 Cron 表达式的任务实例。
- **512MB 防 OOM 安全网**：全局并发上限控制（默认 `2`）、`/proc/meminfo` 低内存熔断（默认 `< 64MB` 拒绝拉起并发告警）、`Setpgid` 进程组强杀防孤儿进程、单次 1MB 日志截断与自动轮转清理。
- **HTTPS 与分层鉴权**：支持绑定域名内置 Let's Encrypt 自动 HTTPS；Web 管理员密码（低内存 Argon2id）+ 可选 TOTP 2FA + IP 防爆破；CLI 分级 Token（`readonly` / `operator` / `admin`）；Task Secrets 采用 **AES-256-GCM** 静态加密存储。
- **离线极简 Web UI**：Go Template + HTMX + Alpine.js 全量 `go:embed` 打入单二进制，支持动态 Schema 表单与 SSE 实时终端日志流。
- **CLI 与双 AI Skill 闭环**：本地跨平台 `tc` 工具支持一键脚手架、模拟干跑、静态 ELF 校验打包与远程管理；配套 `tinycron-plugin-dev` 与 `tinycron-ops` 技能规范。

---

## 目录导航

- 需求规格书：[轻量化vps自动化统一调度管理后端.md](轻量化vps自动化统一调度管理后端.md)
- 架构详细设计：[docs/architecture.md](docs/architecture.md)
- 零依赖插件 SDK：[sdk/](sdk/)
- 示例插件：[examples/hello-http/](examples/hello-http/)
- AI Skills：[tinycron-plugin-dev](skills/tinycron-plugin-dev/SKILL.md) | [tinycron-ops](skills/tinycron-ops/SKILL.md)
- CentOS 7 部署套件：[deploy/](deploy/)

---

## 本地构建与 CentOS 7 部署

### 1. 在本地开发机交叉编译服务端（Linux x86_64 纯静态）
```powershell
# PowerShell (Windows)
$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="amd64"
go build -trimpath -ldflags="-s -w" -o tinycron-linux-amd64 ./cmd/tinycron
Remove-Item Env:CGO_ENABLED,Env:GOOS,Env:GOARCH
```

### 2. 编译本地 `tc` 管理工具
```powershell
go install ./cmd/tc
```

### 3. 上传并部署到 CentOS 7 VPS
将 `tinycron-linux-amd64` 与 `deploy/` 上传至服务器后执行：
```bash
cd deploy
sudo bash install.sh ../tinycron-linux-amd64
```
若使用自定义域名启用自动 HTTPS，请编辑 `/opt/tinycron/config.yaml` 填入 `server.domain`（需确保公网 `80` 和 `443` 端口放通），重启服务后初始化管理员与 CLI Token：
```bash
sudo tinycron init-admin -c /opt/tinycron/config.yaml --username admin --password '<强密码>'
sudo tinycron token create -c /opt/tinycron/config.yaml --name local-cli --scope admin
```

### 4. 本地开发插件并推送上线
```bash
tc auth login --endpoint https://你的域名 --token <tc_ad_...>
tc plugin init ./my-job --sdk-path ./sdk
tc plugin test ./my-job
tc plugin pack ./my-job -o my-job.tar.gz
tc plugin push my-job.tar.gz
```
