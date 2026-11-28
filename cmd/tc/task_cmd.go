package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
)

func handleTaskCmd(args []string, jsonMode bool) int {
	if len(args) == 0 {
		return failCLI(jsonMode, errors.New("用法: tc task <list|create|update|set-secret|run|toggle|webhook-rotate|delete> [参数]"))
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return failCLI(jsonMode, err)
	}
	client, err := NewAPIClient(cfg)
	if err != nil {
		return failCLI(jsonMode, err)
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "list":
		var res map[string]any
		if err := client.DoJSON("GET", "/api/v1/tasks", nil, &res); err != nil {
			return failCLI(jsonMode, err)
		}
		outputJSON(res)
		return 0
	case "create":
		return cmdTaskCreate(client, rest, jsonMode)
	case "update":
		return cmdTaskUpdate(client, rest, jsonMode)
	case "set-secret":
		return cmdTaskSetSecret(client, rest, jsonMode)
	case "run":
		return cmdTaskSimpleAction(client, "POST", rest, "/run", nil, jsonMode)
	case "toggle":
		return cmdTaskSimpleAction(client, "POST", rest, "/toggle", nil, jsonMode)
	case "webhook-rotate":
		return cmdTaskSimpleAction(client, "POST", rest, "/webhook/rotate", nil, jsonMode)
	case "delete":
		return cmdTaskSimpleAction(client, "DELETE", rest, "", nil, jsonMode)
	default:
		return failCLI(jsonMode, fmt.Errorf("未知命令: task %s", sub))
	}
}

func cmdTaskSimpleAction(client *APIClient, method string, args []string, suffix string, body any, jsonMode bool) int {
	if len(args) < 1 {
		return failCLI(jsonMode, errors.New("请指定 task_id"))
	}
	var res map[string]any
	if err := client.DoJSON(method, "/api/v1/tasks/"+args[0]+suffix, body, &res); err != nil {
		return failCLI(jsonMode, err)
	}
	outputJSON(res)
	return 0
}

func cmdTaskCreate(client *APIClient, args []string, jsonMode bool) int {
	fs := flag.NewFlagSet("task create", flag.ContinueOnError)
	filePath := fs.String("file", "", "任务定义 JSON 文件路径")
	pluginID := fs.String("plugin", "", "插件 ID")
	name := fs.String("name", "", "任务名称")
	cronExpr := fs.String("cron", "", "Cron 表达式")
	overlap := fs.String("overlap", "skip", "重叠策略 (skip|queue|replace)")
	timeoutSec := fs.Int("timeout", 0, "超时秒数（0使用插件默认值）")
	cfgStr := fs.String("config", "{}", "配置参数 JSON 字符串")
	secretsFile := fs.String("secrets-file", "", "Secrets JSON 文件路径（避免明文留在命令行）")
	if err := parseFlagsFlex(fs, args); err != nil {
		return 2
	}

	payload := map[string]any{}
	if *filePath != "" {
		raw, err := os.ReadFile(*filePath)
		if err != nil {
			return failCLI(jsonMode, err)
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return failCLI(jsonMode, fmt.Errorf("解析任务 JSON 失败: %w", err))
		}
	} else {
		if *pluginID == "" || *name == "" {
			return failCLI(jsonMode, errors.New("请提供 --file 或同时指定 --plugin 和 --name"))
		}
		cfgMap := map[string]any{}
		if err := json.Unmarshal([]byte(*cfgStr), &cfgMap); err != nil {
			return failCLI(jsonMode, fmt.Errorf("解析 --config JSON 失败: %w", err))
		}
		payload = map[string]any{
			"plugin_id":      *pluginID,
			"name":           *name,
			"cron_expr":      *cronExpr,
			"overlap_policy": *overlap,
			"timeout_sec":    *timeoutSec,
			"config":         cfgMap,
		}
	}

	if *secretsFile != "" {
		secRaw, err := os.ReadFile(*secretsFile)
		if err != nil {
			return failCLI(jsonMode, err)
		}
		var secMap map[string]any
		if err := json.Unmarshal(secRaw, &secMap); err != nil {
			return failCLI(jsonMode, fmt.Errorf("解析 secrets 文件失败: %w", err))
		}
		payload["secrets"] = secMap
	}

	var res map[string]any
	if err := client.DoJSON("POST", "/api/v1/tasks", payload, &res); err != nil {
		return failCLI(jsonMode, err)
	}
	outputJSON(res)
	return 0
}

func cmdTaskUpdate(client *APIClient, args []string, jsonMode bool) int {
	fs := flag.NewFlagSet("task update", flag.ContinueOnError)
	filePath := fs.String("file", "", "任务更新 JSON 文件路径")
	if err := parseFlagsFlex(fs, args); err != nil {
		return 2
	}
	if fs.NArg() < 1 || *filePath == "" {
		return failCLI(jsonMode, errors.New("用法: tc task update <task_id> --file task.json"))
	}
	raw, err := os.ReadFile(*filePath)
	if err != nil {
		return failCLI(jsonMode, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return failCLI(jsonMode, err)
	}
	var res map[string]any
	if err := client.DoJSON("PUT", "/api/v1/tasks/"+fs.Arg(0), payload, &res); err != nil {
		return failCLI(jsonMode, err)
	}
	outputJSON(res)
	return 0
}

func cmdTaskSetSecret(client *APIClient, args []string, jsonMode bool) int {
	fs := flag.NewFlagSet("task set-secret", flag.ContinueOnError)
	fromStdin := fs.Bool("stdin", false, "从标准输入读取 Secret 值（推荐）")
	if err := parseFlagsFlex(fs, args); err != nil {
		return 2
	}
	if fs.NArg() < 2 || !*fromStdin {
		return failCLI(jsonMode, errors.New("用法: echo \"secret_val\" | tc task set-secret <task_id> <key> --stdin"))
	}
	taskID := fs.Arg(0)
	secKey := fs.Arg(1)

	valBytes, err := io.ReadAll(io.LimitReader(os.Stdin, 256*1024))
	if err != nil {
		return failCLI(jsonMode, err)
	}
	secVal := strings.TrimRight(string(valBytes), "\r\n")

	// 先读取现有任务参数，确保 PUT 更新时保留全部已有 Config 与其他 Secrets
	var listRes struct {
		Tasks []map[string]any `json:"tasks"`
	}
	if err := client.DoJSON("GET", "/api/v1/tasks", nil, &listRes); err != nil {
		return failCLI(jsonMode, err)
	}
	var target map[string]any
	for _, t := range listRes.Tasks {
		if t["id"] == taskID {
			target = t
			break
		}
	}
	if target == nil {
		return failCLI(jsonMode, fmt.Errorf("未找到任务 %s", taskID))
	}

	target["secrets"] = map[string]any{secKey: secVal}
	var res map[string]any
	if err := client.DoJSON("PUT", "/api/v1/tasks/"+taskID, target, &res); err != nil {
		return failCLI(jsonMode, err)
	}
	outputJSON(res)
	return 0
}

func handleRunsCmd(args []string, jsonMode bool) int {
	if len(args) == 0 {
		return failCLI(jsonMode, errors.New("用法: tc runs <list|cancel> [参数]"))
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return failCLI(jsonMode, err)
	}
	client, err := NewAPIClient(cfg)
	if err != nil {
		return failCLI(jsonMode, err)
	}

	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("runs list", flag.ContinueOnError)
		taskID := fs.String("task", "", "按 task_id 过滤")
		status := fs.String("status", "", "按状态过滤")
		limit := fs.Int("limit", 20, "返回条数")
		if err := parseFlagsFlex(fs, args[1:]); err != nil {
			return 2
		}
		q := url.Values{}
		if *taskID != "" {
			q.Set("task_id", *taskID)
		}
		if *status != "" {
			q.Set("status", *status)
		}
		q.Set("limit", fmt.Sprintf("%d", *limit))
		var res map[string]any
		if err := client.DoJSON("GET", "/api/v1/runs?"+q.Encode(), nil, &res); err != nil {
			return failCLI(jsonMode, err)
		}
		outputJSON(res)
		return 0
	case "cancel":
		if len(args) < 2 {
			return failCLI(jsonMode, errors.New("用法: tc runs cancel <run_id>"))
		}
		var res map[string]any
		if err := client.DoJSON("POST", "/api/v1/runs/"+args[1]+"/cancel", nil, &res); err != nil {
			return failCLI(jsonMode, err)
		}
		outputJSON(res)
		return 0
	default:
		return failCLI(jsonMode, fmt.Errorf("未知命令: runs %s", args[0]))
	}
}
