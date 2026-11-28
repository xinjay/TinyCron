# TinyCron 系统架构详细设计文档

本文档基于已签收的 [轻量化vps自动化统一调度管理后端.md](file:///g:/Projects/TinyCron/轻量化vps自动化统一调度管理后端.md) 编写，作为后续代码实现、数据库迁移、API 开发与 AI Skill 编写的权威工程蓝图。

---

## 1. 工程目录结构（Monorepo）

采用单一 Go 仓库管理，但强制执行 **`sdk/` 零第三方依赖隔离**：`sdk` 仅依赖 Go 标准库，确保任何自动化插件编译时不会引入服务端依赖（如 SQLite/ACME），将单插件编译产物体积与运行内存压至最低。

```text
TinyCron/
├── go.mod                          # 主模块（服务端 + CLI）
├── go.sum
├── sdk/                            # 独立子模块或零外部依赖包（仅标准库）
│   ├── go.mod                      # 独立 go.mod，无 require 第三方库
│   ├── sdk.go                      # Run() 生命周期封装、Context 信号处理、Stdin 解析
│   ├── log.go                      # JSONL 结构化日志输出
│   ├── state.go                    # 基于 TC_DATA_DIR 的轻量 KV/文件状态读写
│   └── http.go                     # 预配置超时与合理默认值的轻量 HTTP Client
├── cmd/
│   ├── tinycron/                   # 服务端主二进制（serve / init / reset-password / token）
│   └── tc/                         # 跨平台远程 CLI（plugin pack/test/push, task, logs）
├── internal/
│   ├── config/                     # 配置结构体、YAML/ENV 加载、目录初始化
│   ├── crypto/                     # AES-256-GCM、Argon2id、TOTP 2FA、随机 Token 与 SHA-256
│   ├── storage/                    # modernc.org/sqlite 连接管理、Schema 迁移、DAO、日志滚动清理
│   ├── plugin/                     # 插件压缩包校验、ELF x86_64 检查、manifest.yaml 解析与热部署
│   ├── scheduler/                  # Cron 引擎、并发控制、/proc/meminfo 熔断、Setpgid 进程执行器
│   ├── notify/                     # 异步有界通知队列（Webhook / Telegram / Bark）
│   └── server/                     # HTTPS(ACME) 服务、中间件（限流/三路鉴权）、REST API、SSE、Web UI
│       └── web/                    # go:embed 静态资源（离线 HTMX/Alpine.js/CSS + HTML 模板）
├── skills/
│   ├── tinycron-plugin-dev/        # AI Skill 1：插件开发规范与模板
│   └── tinycron-ops/               # AI Skill 2：基于 tc CLI 的安全调度运维规范
├── examples/
│   └── hello-http/                 # 示例插件（manifest.yaml + main.go）
├── deploy/
│   ├── tinycron.service            # CentOS 7 systemd unit 模板
│   ├── config.example.yaml         # 服务端配置模板
│   └── install.sh                  # CentOS 7 一键部署与升级脚本
└── docs/
    └── architecture.md             # 本文档
```

---

## 2. 运行时数据目录布局（VPS 端）

服务端工作目录默认为 `/opt/tinycron/data`（可通过配置项 `data_dir` 指定）：

```text
data/
├── tinycron.db                     # SQLite 主库（WAL 模式）
├── tinycron.db-wal
├── tinycron.db-shm
├── master.key                      # 0600 权限，32 字节主密钥（未通过环境变量注入时自动生成）
├── certs/                          # ACME (Let's Encrypt) 证书缓存目录
├── plugins/                        # 已安装插件目录（按 plugin_id 隔离）
│   └── <plugin_id>/
│       ├── manifest.yaml
│       └── <entrypoint>            # 可执行二进制或 .sh 脚本（0750）
├── plugin_data/                    # 插件运行时持久化目录（TC_DATA_DIR）
│   └── <plugin_id>/
│       └── <task_id>/              # 按 Task 实例隔离，防多实例数据污染
└── logs/                           # 独立运行日志目录（不进 SQLite）
    └── <task_id>/
        └── <run_id>.jsonl          # 单次运行完整结构化日志（按大小截断、按天清理）
```

> **设计要点**：`TC_DATA_DIR` 按 `<plugin_id>/<task_id>` 两级隔离，保证同一插件挂载多个 Task 实例时互不覆盖状态文件。

---

## 3. SQLite 表结构设计与低内存参数

### 3.1 连接与 PRAGMA 调优（512MB 专用）

使用纯 Go 驱动 `modernc.org/sqlite`，连接池设置 `SetMaxOpenConns(1)` 避免并发写触发 `SQLITE_BUSY`，初始化 PRAGMA：

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA cache_size = -2000;      -- 限制 SQLite 页缓存上限约为 2MB
PRAGMA foreign_keys = ON;
PRAGMA temp_store = FILE;       -- 临时表落盘，避免大查询挤占 512MB 内存
```

### 3.2 核心数据表（Migration v1）

```sql
-- 1. 管理员表（支持单/多管理员，默认单管理员初始化）
CREATE TABLE admin_users (
    id              TEXT PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,          -- Argon2id
    totp_secret_enc TEXT,                   -- AES-256-GCM 加密的 TOTP Secret
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,       -- Unix 毫秒
    updated_at      INTEGER NOT NULL
);

-- 2. Web 会话表
CREATE TABLE sessions (
    token_hash      TEXT PRIMARY KEY,       -- SHA-256(session_token)
    user_id         TEXT NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    ip              TEXT NOT NULL,
    user_agent      TEXT NOT NULL,
    expires_at      INTEGER NOT NULL,
    created_at      INTEGER NOT NULL
);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

-- 3. CLI / AI 分级 API Token 表
CREATE TABLE api_tokens (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    token_prefix    TEXT NOT NULL,          -- 如 tc_op_a1b2，用于列表识别
    token_hash      TEXT NOT NULL UNIQUE,   -- SHA-256(raw_token)
    scope           TEXT NOT NULL CHECK (scope IN ('readonly', 'operator', 'admin')),
    expires_at      INTEGER,                -- NULL 表示永不过期
    last_used_at    INTEGER,
    revoked_at      INTEGER,
    created_at      INTEGER NOT NULL
);

-- 4. 插件模板表
CREATE TABLE plugins (
    id              TEXT PRIMARY KEY,       -- 小写字母数字短横线，如 http-check
    name            TEXT NOT NULL,
    version         TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    runtime_type    TEXT NOT NULL CHECK (runtime_type IN ('binary', 'shell')),
    entrypoint      TEXT NOT NULL,
    manifest_json   TEXT NOT NULL,          -- 解析后的完整 manifest JSON
    bin_sha256      TEXT NOT NULL,
    enabled         INTEGER NOT NULL DEFAULT 1,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

-- 5. 调度任务实例表（与 Plugin 1:N 绑定）
CREATE TABLE tasks (
    id                  TEXT PRIMARY KEY,
    plugin_id           TEXT NOT NULL REFERENCES plugins(id) ON DELETE RESTRICT,
    name                TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    cron_expr           TEXT NOT NULL DEFAULT '',   -- 空字符串表示仅手动/Webhook 触发
    enabled             INTEGER NOT NULL DEFAULT 1,
    overlap_policy      TEXT NOT NULL DEFAULT 'skip' CHECK (overlap_policy IN ('skip', 'queue', 'replace')),
    timeout_sec         INTEGER NOT NULL DEFAULT 60,
    max_retries         INTEGER NOT NULL DEFAULT 0,
    retry_delay_sec     INTEGER NOT NULL DEFAULT 10,
    config_json         TEXT NOT NULL DEFAULT '{}', -- 明文非敏感参数 JSON
    secrets_enc         TEXT NOT NULL DEFAULT '',   -- AES-256-GCM 加密的 Secrets JSON
    webhook_enabled     INTEGER NOT NULL DEFAULT 0,
    webhook_token_hash  TEXT NOT NULL DEFAULT '',   -- SHA-256(webhook_token)
    next_run_at         INTEGER,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);
CREATE INDEX idx_tasks_plugin ON tasks(plugin_id);

-- 6. 任务执行记录表（只存元数据与摘要，详细日志在 logs/）
CREATE TABLE task_runs (
    id              TEXT PRIMARY KEY,
    task_id         TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    plugin_id       TEXT NOT NULL,
    trigger_type    TEXT NOT NULL CHECK (trigger_type IN ('cron', 'manual', 'webhook', 'retry')),
    status          TEXT NOT NULL CHECK (status IN ('queued', 'running', 'success', 'failed', 'skipped', 'timeout', 'canceled', 'rejected_oom')),
    exit_code       INTEGER,
    attempt         INTEGER NOT NULL DEFAULT 1,
    summary         TEXT NOT NULL DEFAULT '',       -- 从日志最后一条 summary 提取
    log_path        TEXT NOT NULL DEFAULT '',
    log_bytes       INTEGER NOT NULL DEFAULT 0,
    truncated       INTEGER NOT NULL DEFAULT 0,
    started_at      INTEGER NOT NULL,
    finished_at     INTEGER,
    duration_ms     INTEGER,
    error_msg       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_runs_task_started ON task_runs(task_id, started_at DESC);
CREATE INDEX idx_runs_status ON task_runs(status);

-- 7. 全局通知渠道表
CREATE TABLE notify_channels (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    type            TEXT NOT NULL CHECK (type IN ('webhook', 'telegram', 'bark')),
    enabled         INTEGER NOT NULL DEFAULT 1,
    config_enc      TEXT NOT NULL,                  -- AES-256-GCM 加密（含 Bot Token / URL 等）
    events_json     TEXT NOT NULL,                  -- 如 ["task_failed", "task_timeout", "oom_rejected"]
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

-- 8. 系统运行时设置表
CREATE TABLE system_settings (
    key             TEXT PRIMARY KEY,
    value           TEXT NOT NULL,
    updated_at      INTEGER NOT NULL
);
```

> **外键保护**：`tasks.plugin_id` 使用 `ON DELETE RESTRICT`，防止误删正在被任务引用的插件；删除插件前必须先解绑或删除关联任务。

---

## 4. 加密与安全鉴权架构

### 4.1 静态密钥加密（AES-256-GCM）
- **Master Key 来源优先级**：
  1. 环境变量 `TINYCRON_MASTER_KEY`（64 位 Hex 字符串，推荐生产使用）；
  2. 若未设置，检查 `data/master.key`；不存在则使用 `crypto/rand` 自动生成 32 字节写入并设权限 `0600`。
- **密文格式**：`v1:<base64(12B_nonce || ciphertext || 16B_tag)>`，预留 `v1:` 前缀方便未来平滑轮换。
- **使用范围**：`tasks.secrets_enc`、`notify_channels.config_enc`、`admin_users.totp_secret_enc`。

### 4.2 密码、Token 与防爆破
- **管理员密码**：使用 `Argon2id`（低内存友好参数：`time=2, memory=16*1024 (16MB), threads=1, keyLen=32`，防止 512MB 机器并发登录时内存尖峰过大！）。
- **API Token 格式**：`tc_<scope_abbr>_<32字符base62随机串>`（例如 `tc_op_...`），服务端只存 `SHA-256` 摘要，创建时仅返回一次明文。
- **防爆破限流器**：内存级固定窗口/令牌桶限流（单 IP 连续失败 5 次登录锁定 10 分钟，并自动清理过期 IP 记录防止内存泄漏）。
- **TOTP 2FA**：标准 RFC 6238（6 位数字，30s 周期，SHA1），Web 后台可随时扫码开启或关闭。

---

## 5. 插件契约（`manifest.yaml` + 通信协议 + SDK）

### 5.1 `manifest.yaml` 规范

```yaml
id: http-check                     # 唯一标识，^[a-z0-9][a-z0-9-]{1,48}$
name: HTTP 接口拨测
version: 1.0.0
description: 定时探测目标 URL 状态码与响应延迟
runtime: binary                    # binary | shell
entrypoint: http-check             # 相对于插件包根目录的可执行文件
default_timeout_sec: 30
max_recommended_mem_mb: 32         # 仅元数据提示，供调度器与审查参考

# 简洁强类型 Schema 子集，供服务端校验与 Web 自动生成表单
params:
  - key: url
    label: 目标 URL
    type: string                   # string | int | bool | select | textarea
    required: true
    description: 需要检测的完整 HTTP/HTTPS 地址
  - key: method
    label: 请求方法
    type: select
    default: GET
    options: [GET, HEAD, POST]
  - key: expect_status
    label: 预期状态码
    type: int
    default: 200

secrets:
  - key: auth_header
    label: Authorization 请求头
    required: false
    description: 可选的认证 Token（将加密存储并通过 stdin 注入）
```

### 5.2 进程执行上下文与输入输出协议

1. **环境变量注入（不含敏感信息）**：
   - `TC_TASK_ID`：当前任务 ID
   - `TC_RUN_ID`：本次执行流水号
   - `TC_DATA_DIR`：独占持久化目录路径（已自动 `MkdirAll`）
   - `TC_TIMEOUT_SEC`：本次运行超时秒数
   - `TC_TRIGGER`：`cron | manual | webhook | retry`
2. **`stdin` 输入（单次 JSON 写入后关闭 `stdin` EOF）**：
   ```json
   {
     "task_id": "tsk_01j...",
     "run_id": "run_01j...",
     "trigger": "cron",
     "config": {
       "url": "https://example.com/health",
       "method": "GET",
       "expect_status": 200
     },
     "secrets": {
       "auth_header": "Bearer xxxxx"
     }
   }
   ```
3. **`stdout` 结构化 JSONL 协议**（普通文本自动兼容降级）：
   ```json
   {"ts":"2026-11-28T17:50:01Z","level":"info","msg":"开始探测","url":"https://example.com/health"}
   {"ts":"2026-11-28T17:50:01Z","level":"info","msg":"探测通过","summary":"HTTP 200 (142ms)","metric":{"latency_ms":142}}
   ```
   - 若某行包含非空 `summary` 字段，调度器记录并覆盖 `task_runs.summary`，用于 Web 列表页直观展示执行结果。
   - 若某行非合法 JSON（如 Shell 脚本 `echo`），自动包装为 `{"ts":..., "level":"info", "stream":"stdout", "msg": "..."}`。
   - `stderr` 每行包装为 `{"ts":..., "level":"error", "stream":"stderr", "msg": "..."}`。
4. **退出码规范**：
   - `0`：成功（`status = success`）
   - `78`：条件跳过（`status = skipped`，不触发失败重试与失败告警）
   - 其他非 0：失败（`status = failed`，按配置触发重试或告警）

### 5.3 `tinycron-sdk` 接口形态（零第三方依赖）

```go
package sdk

type Input struct {
    TaskID  string         `json:"task_id"`
    RunID   string         `json:"run_id"`
    Trigger string         `json:"trigger"`
    Config  map[string]any `json:"config"`
    Secrets map[string]any `json:"secrets"`
    DataDir string         `json:"-"`
}

// Run 封装 stdin 读取、SIGTERM->Context 取消、panic 捕获与退出码管理
func Run(fn func(ctx context.Context, in *Input, log *Logger) error)
```

---

## 6. 调度器、防 OOM 机制与执行状态机

### 6.1 任务执行生命周期状态机

```text
[Trigger: cron / manual / webhook]
       │
       ▼
  检查任务当前是否已有 running 实例？
   ├── 是 & overlap=skip    ──► 写入 status='skipped'，结束
   ├── 是 & overlap=replace ──► 先 killpg 终止旧运行实例，再进入队列
   └── 否 或 overlap=queue  ──► 进入有界并发信号量队列 (max_concurrent=2)
                                     │
                                     ▼
                          读取 /proc/meminfo MemAvailable
                           ├── < alert_mem_threshold_mb (默认 64MB)
                           │     ──► status='rejected_oom'，触发告警通知，结束
                           └── >= 64MB
                                 ──► 创建独立进程组 (Setpgid: true) 拉起子进程
                                     │
                 ┌───────────────────┼───────────────────┐
                 ▼                   ▼                   ▼
          exit code == 0      exit code == 78     非0 / 超时 / 手动取消
         status='success'    status='skipped'   status='failed'/'timeout'/'canceled'
                                                         │
                                              attempt <= max_retries ?
                                               ├── 是 ──► 延迟后调度 retry
                                               └── 否 ──► 异步发送失败告警
```

### 6.2 内存与磁盘兜底措施
- **主进程 GC 护栏**：服务端启动时自动读取或默认设定 `GOMEMLIMIT=40MiB`（除非用户显式覆盖）与 `GOGC=50`，保持服务自身极低堆内存峰值。
- **管道实时排空与日志截断**：调度器使用独立 goroutine 实时按行 `Scanner` 排空子进程 `stdout`/`stderr`，写入 `logs/<task_id>/<run_id>.jsonl` 并同时广播给订阅中的 SSE 客户端；单次运行写入达到 `max_log_bytes`（默认 1MB）后继续**排空丢弃**管道内容（防止子进程阻塞在写管道），但停止追加磁盘并在末尾标明 `truncated=1`。
- **后台定时清理任务（内置 Housekeeping）**：每小时清理过期 Web Sessions，并按 `log_retention_days`（默认 14 天）和总日志目录上限（默认 200MB）清理最老日志。

---

## 7. HTTPS、Web 界面与 API / SSE 接口设计

### 7.1 服务端口与 HTTPS 策略
- **生产模式（`server.domain` 已配置）**：
  - 自动监听 `:80`（仅处理 ACME HTTP-01 验证及重定向 HTTPS）与 `:443`（Go `autocert.Manager`，`HostPolicy` 严格白名单限制为 `cfg.Server.Domain`）。
  - *CentOS 7 低端口权限提示*：若以非 root 用户运行，需执行 `setcap 'cap_net_bind_service=+ep' /usr/local/bin/tinycron` 授予 80/443 绑定能力。
- **开发/无域名本地模式（`server.domain == ""`）**：
  - 默认强制绑定 `127.0.0.1:8080`（禁止自动绑定 `0.0.0.0` 明文暴露公网），除非显式配置本地 TLS 证书文件。

### 7.2 核心 API 路由表（`/api/v1` + `/hooks`）

| 路径 | 方法 | 鉴权 / 最低 Scope | 说明 |
| :--- | :--- | :--- | :--- |
| `/api/v1/auth/login` | `POST` | 公开（IP 限流） | Web 账号密码 + 可选 TOTP 登录，下发 Session Cookie |
| `/api/v1/auth/logout` | `POST` | Session | 登出并销毁服务端 Session |
| `/api/v1/system/status` | `GET` | `readonly` | 获取 VPS 内存/Load、调度器并发状态、版本信息 |
| `/api/v1/system/settings` | `GET/PUT` | `admin` | 修改并发数、内存熔断阈值、日志保留策略 |
| `/api/v1/tokens` | `GET/POST` | `admin` | 列出/签发分级 API Token（创建时仅返回一次明文） |
| `/api/v1/tokens/{id}` | `DELETE` | `admin` | 吊销指定 API Token |
| `/api/v1/plugins` | `GET` | `readonly` | 列出所有已安装插件及 Manifest |
| `/api/v1/plugins/upload` | `POST` | `admin` | 上传 `.tar.gz`/`.zip` 插件包，校验 ELF 与 Manifest 并热部署 |
| `/api/v1/plugins/{id}` | `DELETE` | `admin` | 卸载插件（存在关联 Task 时拒绝删除） |
| `/api/v1/tasks` | `GET` | `readonly` | 列出所有任务（**Secrets 永远脱敏为 `******`，绝不回传明文**） |
| `/api/v1/tasks` | `POST` | `admin` | 创建调度任务（校验插件 Schema 与 Cron 合法性） |
| `/api/v1/tasks/{id}` | `PUT/DELETE` | `admin` | 更新任务（支持部分更新/保留未修改 Secrets）或删除任务 |
| `/api/v1/tasks/{id}/toggle` | `POST` | `operator` | 启用/禁用任务 |
| `/api/v1/tasks/{id}/run` | `POST` | `operator` | 手动立即触发任务，返回 `run_id` |
| `/api/v1/tasks/{id}/webhook/rotate` | `POST` | `admin` | 生成或轮换该任务的 Webhook Trigger Token |
| `/api/v1/runs` | `GET` | `readonly` | 分页查询运行历史（支持按 `task_id` / `status` 过滤） |
| `/api/v1/runs/{run_id}/cancel` | `POST` | `operator` | 取消排队或强杀正在运行的任务进程组 |
| `/api/v1/runs/{run_id}/logs` | `GET` | `readonly` | 读取历史完整日志（支持分页/尾部截断查看） |
| `/api/v1/runs/{run_id}/stream` | `GET` | `readonly` | **SSE 实时日志流**（任务运行中实时推送新行，结束后发送 `event: done`） |
| `/api/v1/notify/channels` | `GET/POST/DELETE` | `admin` | 管理通知渠道，并提供 `/test` 测试发送接口 |
| `/hooks/{task_id}` | `POST/GET` | Task Webhook Token | 独立任务外部触发入口（校验 `X-TinyCron-Token` 或 `?token=`） |

### 7.3 Web UI 页面结构（`go:embed` HTMX + Alpine.js）
- 全部前端静态库（`htmx.min.js`、`alpine.min.js`、`style.css`）离线打包进二进制，零外链 CDN。
- 页面视图：
  1. `/login`：登录页（支持 TOTP 二次输入）；
  2. `/`：总览仪表盘（实时内存条、任务健康度、最近运行列表，HTMX 定时局部刷新）；
  3. `/plugins`：插件仓库（拖拽上传 `.tar.gz` 热部署、Manifest 参数预览）；
  4. `/tasks`：任务列表与新建/编辑抽屉（根据 Plugin `manifest.yaml` 动态渲染参数表单与独立掩码 Secrets 框）；
  5. `/runs/{id}`：运行详情与 **SSE 实时终端日志查看器**；
  6. `/settings`：API Token 管理、TOTP 2FA 绑定、通知渠道管理与系统熔断参数设置。

---

## 8. `tc` CLI 工具与双 AI Skill 协同规范

### 8.1 `tc` CLI 命令矩阵
配置持久化在本地 `~/.tinycron/config.json`（文件权限 `0600`），支持全局 `--json` 参数与环境变量 `TC_ENDPOINT` / `TC_TOKEN`：

- `tc auth login --endpoint https://... --token tc_...`：保存并测试远程连通性与当前 Token 权限等级；
- `tc status [--json]`：查看服务器内存、负载与运行队列；
- `tc plugin init <dir>`：生成带 `manifest.yaml` 与 `sdk` 模板的插件脚手架；
- `tc plugin test <dir> --input test.json`：本地模拟调度器注入 `TC_*` 环境与 `stdin` 干跑插件，校验输出 JSONL 格式与退出码；
- `tc plugin pack <dir> [-o dist.tar.gz]`：自动调用 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w"`，校验 ELF 64-bit x86-64 魔数与静态链接属性，打成标准 `.tar.gz`；
- `tc plugin push <pkg.tar.gz>`：上传至远程后端热部署；
- `tc task list / create / update / enable / disable / run / delete`：任务管理；
- `tc task set-secret <task_id> <key> --stdin`（或交互输入）：**安全注入 Secret，禁止通过普通命令行参数传明文密码**；
- `tc logs <run_id> [-f]`：拉取历史日志或建立 SSE 实时跟踪输出。

### 8.2 双 AI Skill 职责边界
1. **`tinycron-plugin-dev`**：
   - 强制 AI 优先基于 `sdk` 编写插件，严禁引入重型内存缓存或无界 goroutine；
   - 强制响应 `ctx.Done()`；文件操作必须检查路径边界；
   - 规定“编写 -> `tc plugin test` 本地干跑验证 -> `tc plugin pack` 交叉编译校验”的标准闭环。
2. **`tinycron-ops`**：
   - 强制使用 `tc ... --json` 解析结果，节省上下文并防止格式误判；
   - **安全护栏**：任何涉及 `delete`、覆盖任务 `config`/`secrets`、把 Cron 改为高频率（如每分钟 `< 5m`）、或上传新插件到生产端的操作，必须先向用户展示变更摘要并获得明确确认；严禁在 shell 命令中硬编码明文 Secret。
