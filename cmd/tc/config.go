package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type CLIConfig struct {
	Endpoint string `json:"endpoint"`
	Token    string `json:"token"`
}

func configFilePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".tinycron", "config.json"), nil
}

func loadCLIConfig() (*CLIConfig, error) {
	cfg := &CLIConfig{}
	p, err := configFilePath()
	if err == nil {
		if raw, readErr := os.ReadFile(p); readErr == nil {
			_ = json.Unmarshal(raw, cfg)
		}
	}
	if v := os.Getenv("TC_ENDPOINT"); v != "" {
		cfg.Endpoint = v
	}
	if v := os.Getenv("TC_TOKEN"); v != "" {
		cfg.Token = v
	}
	return cfg, nil
}

func saveCLIConfig(cfg *CLIConfig) error {
	p, err := configFilePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, raw, 0o600)
}

func (c *CLIConfig) ValidateRemote() error {
	if c.Endpoint == "" {
		return errors.New("未配置服务器地址，请先运行 `tc auth login --endpoint https://... --token ...` 或设置 TC_ENDPOINT")
	}
	if c.Token == "" {
		return errors.New("未配置 API Token，请先运行 `tc auth login` 或设置 TC_TOKEN")
	}
	return nil
}

func outputJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func failCLI(jsonMode bool, err error) int {
	if jsonMode {
		outputJSON(map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
	} else {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
	}
	return 1
}

// readJSONFile 读取本地 JSON 文件并自动剥离 Windows UTF-8 BOM。
func readJSONFile(path string, dst any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	return json.Unmarshal(raw, dst)
}

// parseFlagsFlex 允许 flag 出现在位置参数之前或之后（弥补标准库 flag 遇到首个位置参数即停止的限制）。
func parseFlagsFlex(fs *flag.FlagSet, args []string) error {
	boolFlags := make(map[string]bool)
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		}
	})

	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				flagArgs = append(flagArgs, a)
				continue
			}
			flagArgs = append(flagArgs, a)
			if !boolFlags[name] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			posArgs = append(posArgs, a)
		}
	}
	return fs.Parse(append(flagArgs, posArgs...))
}
