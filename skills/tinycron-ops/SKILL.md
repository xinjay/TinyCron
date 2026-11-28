---
name: tinycron-ops
description: 指导 AI 通过 tc CLI 工具安全远程管理 TinyCron 调度中心（查询 512MB VPS 内存水位、热部署插件、管理 Cron 任务、安全注入 Secrets、追踪 SSE 日志与故障诊断）。当用户要求部署插件、创建或修改定时任务、排查自动化任务失败原因时激活此技能。
---

# TinyCron 统一调度运维技能 (`tinycron-ops`)

本技能规范 AI 助手如何通过 `tc` 命令行安全、高效地远程调度与维护 TinyCron 后端。

## 1. 交互原则与机器友好约定

1. **优先使用 `--json` 输出**：所有查询与变更命令一律附带 `--json` 标志，直接解析结构化 JSON（检查 `"ok": true`）并减少无效上下文消耗。
2. **连接配置核查**：若 `tc status --json` 提示未配置凭据，引导用户先执行（不要擅自猜测或硬编码密码）：
   ```bash
   tc auth login --endpoint https://<域名> --token <tc_...>
   ```
3. **最小权限原则**：日常巡检、查看日志与手动触发建议使用 `readonly` 或 `operator` 级 Token，仅在需要上传插件或增删任务时使用 `admin` Token。

---

## 2. 安全红线与高危操作强制确认

1. **严禁明文 Secret 落盘或入命令行**：
   - 绝对禁止把用户的 Cookie、Bot Token、密码拼接在命令行参数、`task.json` 或 Git 追踪文件中；
   - 写入敏感参数**必须**使用管道注入：
     ```bash
     printf '%s' "$SECRET_VALUE" | tc task set-secret <task_id> <secret_key> --stdin --json
     ```
2. **高危操作二次确认护栏**：在执行以下任一命令前，**必须先向用户列出具体受影响的 ID、版本或 Cron 变更内容，获得用户明确同意后再执行**：
   - `tc plugin delete <id>` 或 `tc task delete <id>`（会永久清理数据目录与历史日志）；
   - `tc plugin push <pkg>` 覆盖线上已有插件；
   - 新增或修改 Cron 频率高于每 5 分钟一次（例如 `* * * * *` 或 `*/1 * * * *`），需提醒用户 512MB VPS 并发与内存压力；
   - `tc runs cancel <run_id>` 强杀正在运行中的任务进程组。
3. **低内存保护意识**：在部署或触发重任务前，先运行 `tc status --json` 检查 `mem_available_mb` 与 `alert_mem_threshold_mb`；若可用内存接近阈值，应暂缓高并发触发。

---

## 3. 常见运维工作流

### 3.1 检查服务器健康与运行水位
```bash
tc status --json
```
关注 `mem_available_mb`、`mem_total_mb`、`running_tasks`、`max_concurrent` 与 `self_alloc_mb`。

### 3.2 热部署插件并创建定时任务
```bash
# 1. 热上传经 tc plugin pack 打包的 .tar.gz（需用户确认）
tc plugin push ./dist/<plugin-id>.tar.gz --json

# 2. 创建任务（非敏感参数通过 --config 传入）
tc task create --plugin <plugin-id> --name "任务名称" --cron "0 8 * * *" --overlap skip --config '{"url":"https://example.com"}' --json

# 3. 如有 Secret，通过标准输入单独加密注入
printf '%s' "<secret>" | tc task set-secret <task_id> <secret_key> --stdin --json
```

### 3.3 任务试跑与失败排查闭环
```bash
# 1. 手动触发一次试跑
tc task run <task_id> --json

# 2. 查看最近失败记录
tc runs list --task <task_id> --status failed --limit 10 --json

# 3. 拉取详细日志或实时跟踪 SSE 输出定位根因
tc logs <run_id> --json
tc logs <run_id> -f
```
排查完毕后，向用户汇报**故障摘要、关键错误日志行及修复建议**。
