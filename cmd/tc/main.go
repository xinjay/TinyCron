package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

const cliVersion = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(rawArgs []string) int {
	jsonMode := false
	args := make([]string, 0, len(rawArgs))
	for _, a := range rawArgs {
		if a == "--json" {
			jsonMode = true
			continue
		}
		args = append(args, a)
	}

	if len(args) == 0 {
		printHelp()
		return 0
	}

	switch args[0] {
	case "-h", "--help", "help":
		printHelp()
		return 0
	case "version":
		if jsonMode {
			outputJSON(map[string]any{"version": cliVersion})
		} else {
			fmt.Printf("tc version %s\n", cliVersion)
		}
		return 0
	case "auth":
		return handleAuthCmd(args[1:], jsonMode)
	case "status":
		return handleStatusCmd(jsonMode)
	case "plugin":
		return handlePluginCmd(args[1:], jsonMode)
	case "task":
		return handleTaskCmd(args[1:], jsonMode)
	case "logs":
		return handleLogsCmd(args[1:], jsonMode)
	default:
		return failCLI(jsonMode, fmt.Errorf("未知命令 %q，运行 tc --help 查看用法", args[0]))
	}
}

func printHelp() {
	fmt.Println(`TinyCron CLI (tc) - 轻量 VPS 自动化调度管理工具

用法:
  tc [--json] <command> [subcommand] [args]

核心命令:
  auth login --endpoint <url> --token <token>   保存并验证远程连接配置
  status                                        查看远程 VPS 内存与调度状态
  plugin init <dir> [--sdk-path <path>]         生成新插件脚手架
  plugin test <dir> [--input file.json]         本地模拟 stdin/环境变量干跑测试
  plugin pack <dir> [-o pkg.tar.gz]             交叉编译 linux/amd64 静态二进制并校验打包
  plugin push <pkg.tar.gz>                      上传插件包到远程调度器热部署
  plugin list | delete <id>                     列出或删除已安装插件
  task list | run <id> | toggle <id> | delete <id>   任务管理（详见阶段三完善）
  logs <run_id> [-f]                            查看历史日志或实时 SSE 跟踪
  version                                       打印 CLI 版本`)
}

func handleAuthCmd(args []string, jsonMode bool) int {
	if len(args) == 0 || args[0] != "login" {
		return failCLI(jsonMode, errors.New("用法: tc auth login --endpoint https://... --token tc_..."))
	}
	fs := flag.NewFlagSet("auth login", flag.ContinueOnError)
	endpoint := fs.String("endpoint", "", "TinyCron 服务端 HTTPS 地址")
	token := fs.String("token", "", "API Token")
	if err := parseFlagsFlex(fs, args[1:]); err != nil {
		return 2
	}
	if *endpoint == "" || *token == "" {
		return failCLI(jsonMode, errors.New("必须同时提供 --endpoint 和 --token"))
	}
	cfg := &CLIConfig{
		Endpoint: strings.TrimRight(*endpoint, "/"),
		Token:    *token,
	}
	client, err := NewAPIClient(cfg)
	if err != nil {
		return failCLI(jsonMode, err)
	}
	var status map[string]any
	if err := client.DoJSON("GET", "/api/v1/system/status", nil, &status); err != nil {
		return failCLI(jsonMode, fmt.Errorf("连接验证失败: %w", err))
	}
	if err := saveCLIConfig(cfg); err != nil {
		return failCLI(jsonMode, err)
	}
	if jsonMode {
		outputJSON(map[string]any{"ok": true, "endpoint": cfg.Endpoint, "status": status})
	} else {
		fmt.Printf("登录验证成功并已保存配置至 ~/.tinycron/config.json\n")
	}
	return 0
}

func handleStatusCmd(jsonMode bool) int {
	cfg, err := loadCLIConfig()
	if err != nil {
		return failCLI(jsonMode, err)
	}
	client, err := NewAPIClient(cfg)
	if err != nil {
		return failCLI(jsonMode, err)
	}
	var status map[string]any
	if err := client.DoJSON("GET", "/api/v1/system/status", nil, &status); err != nil {
		return failCLI(jsonMode, err)
	}
	outputJSON(status)
	return 0
}

func handleTaskCmd(args []string, jsonMode bool) int {
	if len(args) == 0 {
		return failCLI(jsonMode, errors.New("用法: tc task <list|run|toggle|delete> [args]"))
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return failCLI(jsonMode, err)
	}
	client, err := NewAPIClient(cfg)
	if err != nil {
		return failCLI(jsonMode, err)
	}

	var res map[string]any
	switch args[0] {
	case "list":
		err = client.DoJSON("GET", "/api/v1/tasks", nil, &res)
	case "run":
		if len(args) < 2 {
			return failCLI(jsonMode, errors.New("请指定 task_id"))
		}
		err = client.DoJSON("POST", "/api/v1/tasks/"+args[1]+"/run", nil, &res)
	case "toggle":
		if len(args) < 2 {
			return failCLI(jsonMode, errors.New("请指定 task_id"))
		}
		err = client.DoJSON("POST", "/api/v1/tasks/"+args[1]+"/toggle", nil, &res)
	case "delete":
		if len(args) < 2 {
			return failCLI(jsonMode, errors.New("请指定 task_id"))
		}
		err = client.DoJSON("DELETE", "/api/v1/tasks/"+args[1], nil, &res)
	default:
		return failCLI(jsonMode, fmt.Errorf("未知命令: task %s", args[0]))
	}
	if err != nil {
		return failCLI(jsonMode, err)
	}
	outputJSON(res)
	return 0
}

func handleLogsCmd(args []string, jsonMode bool) int {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	follow := fs.Bool("f", false, "实时流式跟踪 (SSE)")
	if err := parseFlagsFlex(fs, args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		return failCLI(jsonMode, errors.New("用法: tc logs <run_id> [-f]"))
	}
	runID := fs.Arg(0)

	cfg, err := loadCLIConfig()
	if err != nil {
		return failCLI(jsonMode, err)
	}
	client, err := NewAPIClient(cfg)
	if err != nil {
		return failCLI(jsonMode, err)
	}

	if *follow {
		err = client.StreamSSE("/api/v1/runs/"+runID+"/stream", func(event, data string) bool {
			fmt.Println(data)
			return event != "done"
		})
		if err != nil {
			return failCLI(jsonMode, err)
		}
		return 0
	}

	var res map[string]any
	if err := client.DoJSON("GET", "/api/v1/runs/"+runID+"/logs", nil, &res); err != nil {
		return failCLI(jsonMode, err)
	}
	outputJSON(res)
	return 0
}
