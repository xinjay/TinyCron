---
name: tinycron-plugin-dev
description: 指导 AI 基于 TinyCron 零依赖插件框架（tinycron-sdk）规范设计、编写、本地干跑验证并交叉编译适用于 512MB CentOS 7 VPS 的自动化插件。当用户要求开发新的 VPS 自动化脚本、签到程序、接口拨测、数据采集或迁移脚本到 TinyCron 时激活此技能。
---

# TinyCron 自动化插件开发技能 (`tinycron-plugin-dev`)

本技能规范如何为 **512MB RAM / CentOS 7 (x86_64)** 环境下的 TinyCron 调度平台开发低开销、高可靠的自动化插件。

## 1. 核心架构原则与红线（必读）

1. **短生命周期进程模型**：插件按次被调度器拉起，完成业务后立即退出，交由操作系统 100% 回收内存。严禁在插件内部常驻死循环或自行实现后台定时循环。
2. **零外部重依赖原则**：Go 插件**必须基于 `github.com/tinycron/tinycron/sdk`（纯标准库）**编写。禁止引入重型框架（ORM、无头浏览器、大型缓存库等）。
3. **512MB 内存节制规范**：
   - 处理 HTTP 响应体或文件时**必须使用 `io.LimitReader` 或流式读取**，严禁无界 `io.ReadAll` 读入大文件；
   - 严禁一次性启动大量并发 Goroutine（并发度建议控制在 `<= 4`）；
   - HTTP 客户端统一使用 `sdk.NewHTTPClient(timeout)`（已限制 `MaxIdleConns=4`）。
4. **优雅响应超时与强杀**：所有阻塞操作（HTTP 请求、Sleep、子任务）必须传入 `sdk.Run` 提供的 `ctx`（`SIGTERM` 与 `TC_TIMEOUT_SEC` 会自动触发 `ctx.Done()`）。
5. **敏感信息与路径安全**：
   - 敏感配置（Cookie/Token/密码）必须声明在 `manifest.yaml` 的 `secrets` 中，代码通过 `in.GetSecret("key", "")` 读取，**严禁在日志 (`log.Info` / `log.Error`) 中打印任何 Secret 明文**；
   - 持久化小状态必须通过 `in.State().LoadJSON` / `in.State().SaveJSON` 写入隔离目录 `TC_DATA_DIR`；
   - 若涉及宿主机文件清理或删除，**必须校验路径非空且非根路径（`/`）**。
6. **交叉编译铁律**：目标 VPS 为 CentOS 7 (`glibc 2.17`)，交付包**禁止包含本机 Windows/macOS 二进制**，必须通过 `tc plugin pack` 编译为纯静态 `linux/amd64` ELF。

---

## 2. 标准开发闭环流程

每次开发新插件时，严格执行以下 4 步：

### 步骤 1：初始化脚手架
```bash
tc plugin init ./plugins/<plugin-id> --sdk-path <TinyCron仓库/sdk路径>
```
生成的标准目录包含：`manifest.yaml`、`go.mod`、`main.go`、`test.input.json`。

### 步骤 2：定义 `manifest.yaml`
`id` 须匹配 `^[a-z0-9][a-z0-9-]{1,48}$`。参数仅支持强类型子集：`string` | `int` | `bool` | `select` | `textarea`。

```yaml
id: example-task
name: 示例自动化任务
version: 0.1.0
description: 简述任务功能
runtime: binary          # binary | shell
entrypoint: example-task
default_timeout_sec: 30
max_recommended_mem_mb: 16

params:
  - key: target_url
    label: 目标地址
    type: string
    required: true
  - key: mode
    label: 运行模式
    type: select
    default: normal
    options: [normal, strict]

secrets:
  - key: cookie
    label: 登录凭证
    required: true
```

### 步骤 3：编写 `main.go`（`sdk.Run` 规范）
```go
package main

import (
	"context"
	"fmt"
	"time"

	"github.com/tinycron/tinycron/sdk"
)

func main() {
	sdk.Run(func(ctx context.Context, in *sdk.Input, log *sdk.Logger) error {
		url := in.GetString("target_url", "")
		if url == "" {
			return fmt.Errorf("缺少参数 target_url")
		}
		cookie := in.GetSecret("cookie", "")
		if cookie == "" {
			// 若业务条件不满足无需执行，可返回 sdk.ErrSkipped（退出码 78，不触发失败告警）
			return fmt.Errorf("未配置 cookie: %w", sdk.ErrSkipped)
		}

		client := sdk.NewHTTPClient(15 * time.Second)
		_ = client
		_ = ctx

		// 通过 log.Summary 输出简明摘要，将直接展示在 Web 任务历史列中
		log.Summary("执行完成", sdk.F("target", url))
		return nil
	})
}
```

### 步骤 4：本地干跑验证与静态打包（强制）
在交付给用户前，必须在本机完成测试并校验 JSONL 输出合法：
```bash
# 1. 构造 test.input.json 后本地模拟调度器环境干跑
tc plugin test ./plugins/<plugin-id> --input ./plugins/<plugin-id>/test.input.json --json

# 2. 交叉编译并校验 ELF x86_64 静态链接打包
tc plugin pack ./plugins/<plugin-id> -o ./dist/<plugin-id>.tar.gz --json
```
确认 `tc plugin test --json` 返回 `"ok": true` 且 `"invalid_json_lines": 0`，且 `tc plugin pack --json` 返回 `"target_arch": "linux/amd64 (static)"` 后，方可进入部署阶段。
