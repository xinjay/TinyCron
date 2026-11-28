# 轻量化 VPS 自动化程序框架与统一调度管理后端（TinyCron）需求规格书

## 1. 项目目标与定位

开发一套面向极低内存 VPS 的**轻量化自动化程序框架（SDK 与插件契约）**及配套的**统一调度管理后端（TinyCron）**，实现以下目标：
1. 提供低开销、标准化、零泄漏的自动化程序框架，便于未来快速集成各类自动化任务；
2. 基于该框架提供单二进制统一调度管理后端，支持定时、手动与 Webhook 调度及告警；
3. 提供配套的**插件开发 AI Skill**，规范并加速 AI 辅助生成高可靠性自动化插件；
4. 提供跨平台 **CLI 工具**及配套的**调度运维 AI Skill**，支持 AI 安全高效地远程管理与排查；
5. 建立分层鉴权与敏感配置静态加密体系，确保公网暴露场景下的安全性；
6. 提供内嵌单二进制的极简 Web 管理页面，方便可视化管理、监控与实时看日志。

---

## 2. 运行环境约束与架构红线

### 2.1 目标硬件与系统基线
- **硬件规格**：512MB RAM 低配 VPS，有限磁盘空间（通常 10~20GB）。
- **操作系统**：**CentOS 7 (x86_64)**，内核 3.10，默认 `glibc 2.17`，裸机部署（**无前置 Nginx/Caddy 反代**）。

### 2.2 核心工程铁律（不可违背）
1. **极低常驻内存预算**：调度后端常驻 RSS 控制在 **15~25MB** 以内。
2. **全栈纯 Go 静态编译**：统一使用 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64` 构建无外部动态库依赖的静态二进制，彻底规避 CentOS 7 `glibc 2.17` 兼容报错。
3. **禁止在 VPS 上构建与运行重运行时**：
   - 严禁运行 Python/Node.js/Java/Docker 等重型常驻运行时；
   - 严禁在 512MB VPS 上执行 `go build` 或前端 `npm build`（交叉编译与构建必须在本地开发机完成）。
4. **轻量嵌入式存储**：
   - 元数据存储采用纯 Go SQLite 驱动（如 `modernc.org/sqlite`），开启 WAL 模式并严格限制 SQLite 内存缓存（如 `cache_size=-2000`）；
   - 运行详细日志**不存 SQLite**，统一落盘为独立滚动日志文件，防止 WAL 膨胀与锁库拖垮内存。

---

## 3. 核心需求明细

### 3.1 统一自动化程序框架（Plugin 框架 & Go SDK）

采用 **“独立轻量子进程契约 + Plugin 与 Task 1:N 解耦”** 模型：
- **1:N 解耦抽象**：
  - **Plugin（插件模板）**：定义程序二进制/脚本本身、权限与资源声明、配置参数 Schema 与敏感字段（Secrets）Schema。
  - **Task（调度任务实例）**：绑定某个 Plugin，独立持有该实例的参数值、加密后的 Secrets、触发规则与重试策略（例如同一“HTTP 监控插件”可配置多个不同 URL 的 Task 实例）。
- **插件包标准目录结构**（打包为 `.tar.gz` / `.zip`）：
  - `manifest.yaml`：插件 ID、语义化版本、入口可执行文件名（`entrypoint`）、运行类型（`binary` / `shell`）、推荐超时、参数与 Secret JSON Schema。
  - 可执行入口文件：静态编译的 `linux/amd64` 二进制文件（或基础兼容的 `.sh` 脚本）。
- **标准化进程通信契约**：
  - **上下文注入（环境变量）**：`TC_TASK_ID`、`TC_RUN_ID`、`TC_DATA_DIR`（框架为每个任务/插件分配的隔离持久化工作目录）、`TC_TIMEOUT_SEC`。
  - **参数与密钥注入（`stdin`）**：启动子进程时通过 `stdin` 一次性传入 JSON 载荷（包含 `config`、`secrets`、`trigger_source`），**严禁通过命令行参数或环境变量明文传递 Secrets**，避免 `/proc/<pid>` 信息泄露。
  - **结构化输出（`stdout` / `stderr`）**：约定 `stdout` 支持 JSON Lines（`level`、`msg`、`metric`、`summary` 等字段），同时自动降级兼容普通纯文本行与 Shell 脚本输出；`stderr` 归入错误日志流。
  - **退出码约定**：`0` 表示成功；非 `0` 表示失败（预留特定退出码如 `78` 表示“条件不满足/跳过执行”）。
- **极简零依赖 Go SDK（`tinycron-sdk`）**：
  - 封装 `sdk.Run(handler)`：自动解析 `stdin` JSON、将 `SIGTERM` 转换为 `context.Context` 取消信号、提供结构化 JSONL 日志输出方法与基于 `TC_DATA_DIR` 的轻量 KV/文件状态读写辅助。
  - 业务场景定位：以网络请求/API 自动化为主，在**个人信任模型**下允许插件根据需要受控读写宿主目录或调用指定命令，由个人及 AI Skill 审查把关。

### 3.2 统一调度管理后端（TinyCron Server）

- **调度与触发能力**：
  - **Cron 定时调度**：支持标准 5 段（及可选秒级/ `@every` 间隔）Cron 表达式；
  - **手动触发**：支持通过 Web 与 CLI 随时手动触发一次运行，并可附带临时调试覆盖参数；
  - **单任务 Webhook 触发**：支持为指定任务生成独立外部触发 URL，满足外部事件驱动需求；
  - **重叠执行策略**：默认 `Skip`（上一轮未结束时跳过本次触发，防任务堆积雪崩），可选 `Queue`（排队）或 `Replace`（强杀旧实例跑新实例）。
- **512MB 防 OOM 与资源保护安全网（强制内置）**：
  - **并发准入控制**：全局最大并发任务数限制（默认 `max_concurrent = 2`），超出进入有界等待队列；
  - **内存水位熔断**：执行任务前读取 `/proc/meminfo` 检查可用内存，低于安全阈值（如可用内存 < 64MB）时拒绝拉起新任务并触发告警；
  - **进程组防孤儿强杀**：子进程统一设置独立进程组（`Setpgid: true`），超时或手动取消时先发 `SIGTERM` 给优雅退出窗口（如 5s），超时未退则 `SIGKILL` 强杀整个进程组（`-pgid`），防止孙子/孤儿进程残留耗尽内存；
  - **日志保护与滚动清理**：单次运行日志大小硬截断（如上限 1MB/run），并按保留天数/总磁盘配额自动清理历史日志与运行记录。
- **失败重试与全局通知告警**：
  - **失败重试**：任务级可配置最大重试次数与退避间隔；
  - **全局通知渠道**：基于标准 `net/http` 内置通用 **Webhook JSON**、**Telegram Bot**、**Bark** 推送，支持在“任务连续失败”、“任务超时被杀”、“宿主机低内存熔断”时发送告警。
- **热插拔部署**：上传或更新插件包后直接校验并原子替换文件、刷新元数据，**无需重启调度后端进程**，不影响正在运行的其他任务。

### 3.3 网络入口与分层鉴权规则

- **HTTPS 传输加密（无前置 Nginx）**：
  - 生产模式默认绑定自定义域名，通过 Go 内置 ACME（Let's Encrypt）自动签发与续期 HTTPS 证书；
  - **安全底线**：禁止在公网 IP 上裸跑明文 HTTP 管理接口；兼容本地开发/无域名模式监听 `127.0.0.1` 或手动指定本地证书。
- **分层鉴权体系**：
  1. **Web 管理员登录**：单管理员账号密码（Argon2id/bcrypt 哈希存储）+ **可选 TOTP 二步验证（2FA）** + 登录失败 IP 速率限制防爆破；签发高熵随机 Session Token（`HttpOnly; Secure; SameSite=Strict`）。
  2. **CLI / AI 分级 API Token**：支持签发多个带权限作用域（Scoped）的 Bearer Token，服务端仅存哈希，支持随时吊销与设置有效期：
     - `readonly`：仅查看状态、插件/任务列表与运行日志；
     - `operator`：包含 `readonly` + 手动触发、启停任务、取消运行；
     - `admin`：全量权限（上传/删除插件、增删改任务与 Secrets、管理 Token 与全局设置）。
  3. **Webhook 独立密钥**：每个启用 Webhook 的任务拥有独立高熵 Trigger Token（支持轮换重置），仅限触发该单一任务。
- **敏感配置静态加密**：SQLite 中存储的所有 Task `secrets` 字段统一使用由服务端主密钥（环境变量或独立受保护密钥文件）派生的 **AES-256-GCM** 加密存储，仅在拉起子进程写入 `stdin` 前瞬间解密。

### 3.4 Web 管理页面

采用 **Go HTML Template + HTMX + Alpine.js**，全部静态资源通过 `go:embed` 打入单一二进制，零 Node.js 依赖：
- **系统状态仪表盘**：展示 VPS 实时内存水位、负载、调度器运行状态、并发队列情况及近期失败任务；
- **插件管理**：上传/更新插件包（`.tar.gz`/`.zip`）、查看 `manifest.yaml` 详情与版本、启停与清理；
- **任务管理**：基于插件参数 Schema 动态渲染配置表单与独立 Secrets 加密录入框、Cron 表达式管理、Webhook 地址生成/重置、手动立即触发；
- **实时日志与历史审计**：查看每次执行的耗时、退出码、结构化摘要，并通过 **SSE（Server-Sent Events）** 实时流式追踪正在运行任务的 `stdout/stderr` 输出；
- **安全与系统设置**：Scoped API Token 签发与吊销、TOTP 2FA 绑定、全局通知渠道配置与测试。

### 3.5 CLI 工具与双 AI Skill 闭环

- **CLI 工具定位**：
  - **远程控制客户端（`tc`）**：跨平台（Windows/macOS/Linux）运行在用户本地开发机，通过 HTTPS + Scoped API Token 连接远程 VPS 后端。原生支持 `--json` 机器友好输出，内置：
    - `tc plugin pack`：自动执行 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64` 交叉编译并生成标准插件压缩包，**强制校验 ELF x86_64 静态二进制格式**，防止误传本地 Windows/macOS 可执行文件；
    - `tc plugin test`：本地模拟调度器注入 `TC_*` 环境变量与 `stdin` JSON 干跑调试；
    - 完整任务增删改查、触发、日志流追踪（`tc logs -f`）命令。
  - **服务端本地运维命令**：主程序同时提供本地辅助命令（如 `tinycron serve`、`tinycron reset-password`、`tinycron token create`）。
- **AI Skill 1：`tinycron-plugin-dev`（插件开发技能）**：
  - 指导 AI 严格按照插件目录结构、`manifest.yaml` 规范与 `tinycron-sdk` 接口编写新自动化程序；
  - 内置 512MB 内存编码规范（禁全量加载大文件、使用流式处理、必须响应 `ctx.Done()` 超时取消、危险路径删除保护）；
  - 约束 AI 在交付前必须完成 `tc plugin test` 本地干跑校验与 `tc plugin pack` 交叉编译打包。
- **AI Skill 2：`tinycron-ops`（调度运维技能）**：
  - 指导 AI 使用 `tc --json` 执行远程状态巡检、插件部署、任务调度配置与故障日志诊断；
  - 强制安全规范：日常巡检优先使用低权限 Token；执行删除插件/任务、高频 Cron 变更等高危操作前必须请求用户确认；**严禁将 Secrets 明文拼接在命令行参数中**（需通过文件/安全输入管道传入）。

---

## 4. 建议下一步阶段（待确认后推进）

1. **阶段一：架构详细设计与项目骨架搭建**（目录规划、SQLite 表结构与加密方案、HTTP/SSE API 协议定义、插件 Manifest/SDK 精确接口定义）。
2. **阶段二：插件框架 SDK 与测试工具链实现**（`tinycron-sdk` + `tc plugin pack/test`）。
3. **阶段三：调度管理后端核心开发**（调度器、资源/OOM 保护器、ACME HTTPS、鉴权与加密、Web UI）。
4. **阶段四：远程 CLI 完善与两套 AI Skill 编写**（`SKILL.md` 及模板脚本）+ CentOS 7 systemd 部署脚本与实机联调。
