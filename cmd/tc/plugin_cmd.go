package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/xinjay/TinyCron/internal/plugin"
	"gopkg.in/yaml.v3"
)

func handlePluginCmd(args []string, jsonMode bool) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: tc plugin <init|test|pack|push|search|install|upgrade|list|delete> [参数]")
		return 2
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "init":
		return cmdPluginInit(rest, jsonMode)
	case "test":
		return cmdPluginTest(rest, jsonMode)
	case "pack":
		return cmdPluginPack(rest, jsonMode)
	case "push":
		return cmdPluginPush(rest, jsonMode)
	case "search":
		return cmdPluginSearch(rest, jsonMode)
	case "install", "upgrade":
		return cmdPluginInstall(rest, jsonMode)
	case "list":
		return cmdPluginList(jsonMode)
	case "delete":
		return cmdPluginDelete(rest, jsonMode)
	default:
		return failCLI(jsonMode, fmt.Errorf("未知子命令: plugin %s", sub))
	}
}

func cmdPluginInit(args []string, jsonMode bool) int {
	fs := flag.NewFlagSet("plugin init", flag.ContinueOnError)
	sdkPath := fs.String("sdk-path", "", "可选：本地 sdk 目录路径（用于生成 replace）")
	sdkVersion := fs.String("sdk-version", "v0.1.0", "TinyCron SDK 版本 Tag")
	arch := fs.String("arch", "linux/amd64", "默认目标架构（linux/amd64 或 linux/arm64）")
	noReplace := fs.Bool("no-replace", false, "禁用自动本地 sdk replace，强制引用远程发布版本")
	if err := parseFlagsFlex(fs, args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		return failCLI(jsonMode, errors.New("请指定插件目录，例如: tc plugin init my-plugin"))
	}
	dir := fs.Arg(0)
	id := strings.ToLower(filepath.Base(dir))

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return failCLI(jsonMode, err)
	}

	manifestContent := fmt.Sprintf(`id: %s
name: %s
version: 0.1.0
description: 基于 tinycron-sdk 的自动化插件
runtime: binary
arch: %s
entrypoint: %s
license: MIT
default_timeout_sec: 60
max_recommended_mem_mb: 32

params:
  - key: target
    label: 目标地址
    type: string
    required: true
    description: 示例配置参数

secrets:
  - key: api_key
    label: API 密钥
    required: false
`, id, id, *arch, id)

	goModContent := fmt.Sprintf("module %s\n\ngo 1.22\n\nrequire github.com/xinjay/TinyCron/sdk %s\n", id, *sdkVersion)
	resolvedSDK := *sdkPath
	if resolvedSDK == "" && !*noReplace {
		resolvedSDK = detectLocalSDKDir()
	}
	if resolvedSDK != "" {
		absSDK, err := filepath.Abs(resolvedSDK)
		if err != nil {
			return failCLI(jsonMode, err)
		}
		goModContent += fmt.Sprintf("\nreplace github.com/xinjay/TinyCron/sdk => %s\n", filepath.ToSlash(absSDK))
	}

	mainGoContent := `package main

import (
	"context"
	"fmt"

	"github.com/xinjay/TinyCron/sdk"
)

func main() {
	sdk.Run(func(ctx context.Context, in *sdk.Input, log *sdk.Logger) error {
		target := in.GetString("target", "")
		if target == "" {
			return fmt.Errorf("缺少必填参数 target")
		}
		log.Info("开始执行插件任务", sdk.F("target", target), sdk.F("trigger", in.Trigger))

		// TODO: 在此编写自动化业务逻辑，注意响应 ctx.Done()

		log.Summary("执行成功: " + target)
		return nil
	})
}
`
	testInputContent := `{
  "trigger": "manual",
  "config": {
    "target": "https://example.com"
  },
  "secrets": {
    "api_key": "demo-secret"
  }
}
`

	files := map[string]string{
		"manifest.yaml":   manifestContent,
		"go.mod":          goModContent,
		"main.go":         mainGoContent,
		"test.input.json": testInputContent,
	}
	for name, content := range files {
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); err == nil {
			return failCLI(jsonMode, fmt.Errorf("文件已存在，为防覆盖中止初始化: %s", p))
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			return failCLI(jsonMode, err)
		}
	}

	if jsonMode {
		outputJSON(map[string]any{"ok": true, "dir": dir, "id": id})
	} else {
		fmt.Printf("插件脚手架已生成在 %s\n", dir)
	}
	return 0
}

func detectLocalSDKDir() string {
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	cur := cwd
	for i := 0; i < 5; i++ {
		cand := filepath.Join(cur, "sdk", "go.mod")
		if _, err := os.Stat(cand); err == nil {
			return filepath.Join(cur, "sdk")
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return ""
}

func cmdPluginTest(args []string, jsonMode bool) int {
	fs := flag.NewFlagSet("plugin test", flag.ContinueOnError)
	inputFile := fs.String("input", "", "传入插件 stdin 的 JSON 文件路径")
	timeoutSec := fs.Int("timeout", 30, "干跑超时秒数")
	if err := parseFlagsFlex(fs, args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		return failCLI(jsonMode, errors.New("请指定插件目录，例如: tc plugin test ./my-plugin"))
	}
	dir := fs.Arg(0)

	rawManifest, err := os.ReadFile(filepath.Join(dir, "manifest.yaml"))
	if err != nil {
		return failCLI(jsonMode, err)
	}
	m, err := plugin.ParseManifest(rawManifest)
	if err != nil {
		return failCLI(jsonMode, err)
	}

	stdinBytes := []byte(`{"trigger":"manual","config":{},"secrets":{}}`)
	if *inputFile != "" {
		stdinBytes, err = os.ReadFile(*inputFile)
		if err != nil {
			return failCLI(jsonMode, err)
		}
	} else {
		defaultInput := filepath.Join(dir, "test.input.json")
		if b, readErr := os.ReadFile(defaultInput); readErr == nil {
			stdinBytes = b
		}
	}

	tmpDir, err := os.MkdirTemp("", "tc-test-*")
	if err != nil {
		return failCLI(jsonMode, err)
	}
	defer os.RemoveAll(tmpDir)

	dataDir := filepath.Join(tmpDir, "data")
	_ = os.MkdirAll(dataDir, 0o755)

	var execPath string
	if m.Runtime == "binary" {
		ext := ""
		if runtime.GOOS == "windows" {
			ext = ".exe"
		}
		execPath = filepath.Join(tmpDir, m.Entrypoint+ext)
		buildCmd := exec.Command("go", "build", "-o", execPath, ".")
		buildCmd.Dir = dir
		if out, err := buildCmd.CombinedOutput(); err != nil {
			return failCLI(jsonMode, fmt.Errorf("本地测试编译失败: %w\n%s", err, string(out)))
		}
	} else {
		execPath = filepath.Join(dir, filepath.FromSlash(m.Entrypoint))
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeoutSec)*time.Second)
	defer cancel()

	runCmd := exec.CommandContext(ctx, execPath)
	runCmd.Stdin = bytes.NewReader(stdinBytes)
	runCmd.Env = append(os.Environ(),
		"TC_TASK_ID=tsk_local_test",
		"TC_RUN_ID=run_local_test",
		fmt.Sprintf("TC_TIMEOUT_SEC=%d", *timeoutSec),
		"TC_DATA_DIR="+dataDir,
		"TC_TRIGGER=manual",
	)

	var stdoutBuf, stderrBuf bytes.Buffer
	runCmd.Stdout = &stdoutBuf
	runCmd.Stderr = &stderrBuf

	start := time.Now()
	runErr := runCmd.Run()
	durationMs := time.Since(start).Milliseconds()

	exitCode := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			return failCLI(jsonMode, fmt.Errorf("执行插件失败: %w", runErr))
		}
	}

	var logs []any
	var summary string
	invalidJSONLines := 0
	scanner := bufio.NewScanner(&stdoutBuf)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var obj map[string]any
		if json.Unmarshal([]byte(line), &obj) == nil {
			logs = append(logs, obj)
			if s, ok := obj["summary"].(string); ok && s != "" {
				summary = s
			}
		} else {
			invalidJSONLines++
			logs = append(logs, map[string]any{"raw": line})
		}
	}

	if jsonMode {
		outputJSON(map[string]any{
			"ok":                 exitCode == 0 || exitCode == 78,
			"plugin_id":          m.ID,
			"exit_code":          exitCode,
			"duration_ms":        durationMs,
			"summary":            summary,
			"invalid_json_lines": invalidJSONLines,
			"logs":               logs,
			"stderr":             stderrBuf.String(),
		})
	} else {
		fmt.Printf("[本地干跑完成] plugin=%s exit_code=%d duration=%dms summary=%q\n", m.ID, exitCode, durationMs, summary)
		if stdoutBuf.Len() > 0 {
			fmt.Printf("--- stdout ---\n%s", stdoutBuf.String())
		}
		if stderrBuf.Len() > 0 {
			fmt.Printf("--- stderr ---\n%s", stderrBuf.String())
		}
	}
	if exitCode != 0 && exitCode != 78 {
		return exitCode
	}
	return 0
}

func cmdPluginPack(args []string, jsonMode bool) int {
	fs := flag.NewFlagSet("plugin pack", flag.ContinueOnError)
	outPath := fs.String("o", "", "输出 .tar.gz 路径（默认 <plugin-id>-<version>.tar.gz）")
	archFlag := fs.String("arch", "", "覆盖目标编译架构（linux/amd64 或 linux/arm64）")
	if err := parseFlagsFlex(fs, args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		return failCLI(jsonMode, errors.New("请指定插件目录，例如: tc plugin pack ./my-plugin"))
	}
	dir := fs.Arg(0)

	rawManifest, err := os.ReadFile(filepath.Join(dir, "manifest.yaml"))
	if err != nil {
		return failCLI(jsonMode, err)
	}
	m, err := plugin.ParseManifest(rawManifest)
	if err != nil {
		return failCLI(jsonMode, err)
	}

	targetArch := m.Arch
	stagedManifestBytes := rawManifest
	if *archFlag != "" {
		targetArch = strings.TrimSpace(*archFlag)
		m.Arch = targetArch
		if err := m.Validate(); err != nil {
			return failCLI(jsonMode, err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(rawManifest, &doc); err != nil {
			return failCLI(jsonMode, err)
		}
		doc["arch"] = targetArch
		stagedManifestBytes, err = yaml.Marshal(doc)
		if err != nil {
			return failCLI(jsonMode, err)
		}
	}

	targetPkg := *outPath
	if targetPkg == "" {
		targetPkg = fmt.Sprintf("%s-%s.tar.gz", m.ID, m.Version)
	}

	stageDir, err := os.MkdirTemp("", "tc-pack-*")
	if err != nil {
		return failCLI(jsonMode, err)
	}
	defer os.RemoveAll(stageDir)

	if err := os.WriteFile(filepath.Join(stageDir, "manifest.yaml"), stagedManifestBytes, 0o644); err != nil {
		return failCLI(jsonMode, err)
	}

	stageEntry := filepath.Join(stageDir, filepath.FromSlash(m.Entrypoint))
	if err := os.MkdirAll(filepath.Dir(stageEntry), 0o755); err != nil {
		return failCLI(jsonMode, err)
	}

	if m.Runtime == "binary" {
		goArch := "amd64"
		if targetArch == "linux/arm64" {
			goArch = "arm64"
		}
		buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", stageEntry, ".")
		buildCmd.Dir = dir
		buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goArch)
		if out, err := buildCmd.CombinedOutput(); err != nil {
			return failCLI(jsonMode, fmt.Errorf("%s 静态交叉编译失败: %w\n%s", targetArch, err, string(out)))
		}
	} else {
		srcEntry := filepath.Join(dir, filepath.FromSlash(m.Entrypoint))
		b, err := os.ReadFile(srcEntry)
		if err != nil {
			return failCLI(jsonMode, err)
		}
		if err := os.WriteFile(stageEntry, b, 0o755); err != nil {
			return failCLI(jsonMode, err)
		}
	}

	if err := plugin.PackTarGz(stageDir, targetPkg); err != nil {
		return failCLI(jsonMode, err)
	}
	sha, err := plugin.ValidateEntrypointForArch(stageEntry, m.Runtime, m.Arch)
	if err != nil {
		return failCLI(jsonMode, err)
	}
	info, _ := os.Stat(targetPkg)
	var sizeBytes int64
	if info != nil {
		sizeBytes = info.Size()
	}

	if jsonMode {
		outputJSON(map[string]any{
			"ok":          true,
			"plugin_id":   m.ID,
			"version":     m.Version,
			"package":     targetPkg,
			"size_bytes":  sizeBytes,
			"bin_sha256":  sha,
			"target_arch": m.Arch + " (static)",
		})
	} else {
		fmt.Printf("打包成功: %s (size=%dB, sha256=%s, %s static verified)\n", targetPkg, sizeBytes, sha[:12], m.Arch)
	}
	return 0
}

func cmdPluginPush(args []string, jsonMode bool) int {
	if len(args) < 1 {
		return failCLI(jsonMode, errors.New("请指定待上传的插件包路径，例如: tc plugin push my-plugin-0.1.0.tar.gz"))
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
	if err := client.UploadFile("/api/v1/plugins/upload", "file", args[0], &res); err != nil {
		return failCLI(jsonMode, err)
	}
	if jsonMode {
		outputJSON(res)
	} else {
		fmt.Printf("插件上传部署成功: %v\n", res)
	}
	return 0
}

func cmdPluginList(jsonMode bool) int {
	cfg, err := loadCLIConfig()
	if err != nil {
		return failCLI(jsonMode, err)
	}
	client, err := NewAPIClient(cfg)
	if err != nil {
		return failCLI(jsonMode, err)
	}
	var res map[string]any
	if err := client.DoJSON("GET", "/api/v1/plugins", nil, &res); err != nil {
		return failCLI(jsonMode, err)
	}
	outputJSON(res)
	return 0
}

func cmdPluginDelete(args []string, jsonMode bool) int {
	if len(args) < 1 {
		return failCLI(jsonMode, errors.New("请指定插件 ID，例如: tc plugin delete hello-http"))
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
	if err := client.DoJSON("DELETE", "/api/v1/plugins/"+args[0], nil, &res); err != nil {
		return failCLI(jsonMode, err)
	}
	outputJSON(res)
	return 0
}

func cmdPluginSearch(args []string, jsonMode bool) int {
	keyword := ""
	if len(args) > 0 {
		keyword = strings.ToLower(strings.TrimSpace(args[0]))
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return failCLI(jsonMode, err)
	}
	client, err := NewAPIClient(cfg)
	if err != nil {
		return failCLI(jsonMode, err)
	}
	var res struct {
		OK       bool             `json:"ok"`
		Enabled  bool             `json:"enabled"`
		HostArch string           `json:"host_arch"`
		Plugins  []map[string]any `json:"plugins"`
	}
	if err := client.DoJSON("GET", "/api/v1/registry/plugins", nil, &res); err != nil {
		return failCLI(jsonMode, err)
	}
	var matched []map[string]any
	for _, p := range res.Plugins {
		if keyword == "" {
			matched = append(matched, p)
			continue
		}
		hay := strings.ToLower(fmt.Sprintf("%v %v %v", p["id"], p["name"], p["description"]))
		if strings.Contains(hay, keyword) {
			matched = append(matched, p)
		}
	}
	if jsonMode {
		outputJSON(map[string]any{
			"ok":        true,
			"enabled":   res.Enabled,
			"host_arch": res.HostArch,
			"plugins":   matched,
		})
		return 0
	}
	if !res.Enabled {
		fmt.Println("服务端已禁用公共插件仓库 (registry.enabled=false)")
		return 0
	}
	if len(matched) == 0 {
		fmt.Println("未匹配到符合条件的官方插件")
		return 0
	}
	for _, p := range matched {
		inst, _ := p["installed_version"].(string)
		status := "未安装"
		if inst != "" {
			if upd, _ := p["update_available"].(bool); upd {
				status = fmt.Sprintf("可升级 (%s -> %v)", inst, p["version"])
			} else {
				status = "已安装 v" + inst
			}
		}
		fmt.Printf("%-18s v%-8v [%-6s] %s - %v\n", p["id"], p["version"], status, p["name"], p["description"])
	}
	return 0
}

func cmdPluginInstall(args []string, jsonMode bool) int {
	if len(args) < 1 {
		return failCLI(jsonMode, errors.New("请指定官方插件 ID，例如: tc plugin install ssl-cert-watch"))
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
	if err := client.DoJSON("POST", "/api/v1/registry/install", map[string]any{"id": args[0]}, &res); err != nil {
		return failCLI(jsonMode, err)
	}
	outputJSON(res)
	return 0
}
