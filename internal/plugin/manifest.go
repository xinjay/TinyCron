package plugin

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	idRegex      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,48}$`)
	paramKeyRe   = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,63}$`)
	validRuntime = map[string]bool{"binary": true, "shell": true}
	validArch    = map[string]bool{"linux/amd64": true, "linux/arm64": true}
	validTypes   = map[string]bool{"string": true, "int": true, "bool": true, "select": true, "textarea": true}
)

// ParamSpec 定义插件在 manifest.yaml 中声明的普通配置参数。
type ParamSpec struct {
	Key         string   `yaml:"key" json:"key"`
	Label       string   `yaml:"label" json:"label"`
	Type        string   `yaml:"type" json:"type"`
	Required    bool     `yaml:"required" json:"required"`
	Default     any      `yaml:"default,omitempty" json:"default,omitempty"`
	Options     []string `yaml:"options,omitempty" json:"options,omitempty"`
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
}

// SecretSpec 定义插件在 manifest.yaml 中声明的敏感参数（加密存储）。
type SecretSpec struct {
	Key         string `yaml:"key" json:"key"`
	Label       string `yaml:"label" json:"label"`
	Required    bool   `yaml:"required" json:"required"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

// Manifest 描述插件包的元数据、运行入口与参数/密钥 Schema。
type Manifest struct {
	ID                 string       `yaml:"id" json:"id"`
	Name               string       `yaml:"name" json:"name"`
	Version            string       `yaml:"version" json:"version"`
	Description        string       `yaml:"description,omitempty" json:"description,omitempty"`
	Runtime            string       `yaml:"runtime" json:"runtime"`
	Arch               string       `yaml:"arch,omitempty" json:"arch,omitempty"`
	Entrypoint         string       `yaml:"entrypoint" json:"entrypoint"`
	Author             string       `yaml:"author,omitempty" json:"author,omitempty"`
	License            string       `yaml:"license,omitempty" json:"license,omitempty"`
	SourceURL          string       `yaml:"source_url,omitempty" json:"source_url,omitempty"`
	MinTinyCronVersion string       `yaml:"min_tinycron_version,omitempty" json:"min_tinycron_version,omitempty"`
	Tags               []string     `yaml:"tags,omitempty" json:"tags,omitempty"`
	DefaultTimeoutSec  int          `yaml:"default_timeout_sec,omitempty" json:"default_timeout_sec,omitempty"`
	MaxRecommendedMemMB int         `yaml:"max_recommended_mem_mb,omitempty" json:"max_recommended_mem_mb,omitempty"`
	Params             []ParamSpec  `yaml:"params,omitempty" json:"params,omitempty"`
	Secrets            []SecretSpec `yaml:"secrets,omitempty" json:"secrets,omitempty"`
}

// ParseManifest 解析并校验 manifest.yaml 字节流。
func ParseManifest(data []byte) (*Manifest, error) {
	var m Manifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("解析 manifest.yaml 失败: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Validate 校验 Manifest 字段合法性并填充安全默认值。
func (m *Manifest) Validate() error {
	if !idRegex.MatchString(m.ID) {
		return fmt.Errorf("无效的插件 id %q（须匹配 ^[a-z0-9][a-z0-9-]{1,48}$）", m.ID)
	}
	if strings.TrimSpace(m.Name) == "" {
		return fmt.Errorf("插件 name 不能为空")
	}
	if strings.TrimSpace(m.Version) == "" {
		return fmt.Errorf("插件 version 不能为空")
	}
	if !validRuntime[m.Runtime] {
		return fmt.Errorf("不支持的 runtime %q（仅允许 binary 或 shell）", m.Runtime)
	}
	m.Arch = strings.TrimSpace(m.Arch)
	if m.Arch == "" {
		if m.Runtime == "shell" {
			m.Arch = "any"
		} else {
			m.Arch = "linux/amd64"
		}
	}
	if m.Runtime == "binary" && !validArch[m.Arch] {
		return fmt.Errorf("不支持的目标架构 %q（binary 插件仅支持 linux/amd64 或 linux/arm64）", m.Arch)
	}
	if m.Runtime == "shell" && m.Arch != "any" && !validArch[m.Arch] {
		return fmt.Errorf("不支持的目标架构 %q", m.Arch)
	}
	if m.SourceURL != "" && !strings.HasPrefix(m.SourceURL, "https://") && !strings.HasPrefix(m.SourceURL, "http://") {
		return fmt.Errorf("无效的 source_url %q（须为 http/https 地址）", m.SourceURL)
	}
	if strings.TrimSpace(m.Entrypoint) == "" || strings.Contains(m.Entrypoint, "..") || strings.HasPrefix(m.Entrypoint, "/") || strings.Contains(m.Entrypoint, "\\") {
		return fmt.Errorf("无效的 entrypoint 路径 %q", m.Entrypoint)
	}
	if m.DefaultTimeoutSec <= 0 {
		m.DefaultTimeoutSec = 60
	}
	if m.MaxRecommendedMemMB <= 0 {
		m.MaxRecommendedMemMB = 32
	}

	seenKeys := make(map[string]bool)
	for i := range m.Params {
		p := &m.Params[i]
		if !paramKeyRe.MatchString(p.Key) {
			return fmt.Errorf("无效的参数 key %q", p.Key)
		}
		if seenKeys[p.Key] {
			return fmt.Errorf("重复的参数 key %q", p.Key)
		}
		seenKeys[p.Key] = true
		if p.Type == "" {
			p.Type = "string"
		}
		if !validTypes[p.Type] {
			return fmt.Errorf("参数 %q 的类型 %q 不合法", p.Key, p.Type)
		}
		if p.Type == "select" && len(p.Options) == 0 {
			return fmt.Errorf("select 参数 %q 必须提供 options", p.Key)
		}
	}

	seenSecrets := make(map[string]bool)
	for _, s := range m.Secrets {
		if !paramKeyRe.MatchString(s.Key) {
			return fmt.Errorf("无效的 secret key %q", s.Key)
		}
		if seenSecrets[s.Key] {
			return fmt.Errorf("重复的 secret key %q", s.Key)
		}
		seenSecrets[s.Key] = true
	}
	return nil
}

// ValidateTaskInputs 根据 Manifest 校验并规范化任务提交的 config 与 secrets。
func (m *Manifest) ValidateTaskInputs(rawConfig map[string]any, rawSecrets map[string]any) (map[string]any, map[string]any, error) {
	normConfig := make(map[string]any, len(m.Params))
	for _, p := range m.Params {
		val, exists := rawConfig[p.Key]
		if !exists || val == nil || val == "" {
			if p.Default != nil {
				val = p.Default
				exists = true
			} else if p.Required {
				return nil, nil, fmt.Errorf("缺少必填参数 %q", p.Key)
			}
		}
		if !exists {
			continue
		}
		coerced, err := coerceParamValue(p, val)
		if err != nil {
			return nil, nil, err
		}
		normConfig[p.Key] = coerced
	}

	normSecrets := make(map[string]any, len(m.Secrets))
	for _, s := range m.Secrets {
		val, exists := rawSecrets[s.Key]
		strVal := ""
		if exists && val != nil {
			strVal = fmt.Sprint(val)
		}
		if strVal == "" {
			if s.Required {
				return nil, nil, fmt.Errorf("缺少必填敏感参数 %q", s.Key)
			}
			continue
		}
		normSecrets[s.Key] = strVal
	}
	return normConfig, normSecrets, nil
}

func coerceParamValue(p ParamSpec, val any) (any, error) {
	switch p.Type {
	case "string", "textarea":
		return fmt.Sprint(val), nil
	case "select":
		s := fmt.Sprint(val)
		for _, opt := range p.Options {
			if s == opt {
				return s, nil
			}
		}
		return nil, fmt.Errorf("参数 %q 的值 %q 不在允许选项 %v 内", p.Key, s, p.Options)
	case "int":
		switch n := val.(type) {
		case int:
			return n, nil
		case int64:
			return int(n), nil
		case float64:
			return int(n), nil
		case string:
			parsed, err := strconv.Atoi(strings.TrimSpace(n))
			if err != nil {
				return nil, fmt.Errorf("参数 %q 必须是整数: %w", p.Key, err)
			}
			return parsed, nil
		default:
			return nil, fmt.Errorf("参数 %q 必须是整数", p.Key)
		}
	case "bool":
		switch b := val.(type) {
		case bool:
			return b, nil
		case string:
			parsed, err := strconv.ParseBool(strings.TrimSpace(b))
			if err != nil {
				return nil, fmt.Errorf("参数 %q 必须是布尔值: %w", p.Key, err)
			}
			return parsed, nil
		default:
			return nil, fmt.Errorf("参数 %q 必须是布尔值", p.Key)
		}
	default:
		return val, nil
	}
}

// CheckMinTinyCronVersion 校验当前服务端版本是否满足插件声明的最小版本要求。
func CheckMinTinyCronVersion(current, minRequired string) error {
	minReq := strings.TrimSpace(minRequired)
	if minReq == "" {
		return nil
	}
	curVer, err := parseSemverTuple(current)
	if err != nil {
		return nil
	}
	reqVer, err := parseSemverTuple(minReq)
	if err != nil {
		return fmt.Errorf("插件 min_tinycron_version 格式非法: %q", minRequired)
	}
	for i := 0; i < 3; i++ {
		if curVer[i] > reqVer[i] {
			return nil
		}
		if curVer[i] < reqVer[i] {
			return fmt.Errorf("当前 TinyCron 版本 (%s) 低于插件最低要求 (%s)", current, minRequired)
		}
	}
	return nil
}

func parseSemverTuple(raw string) ([3]int, error) {
	var out [3]int
	s := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return out, fmt.Errorf("invalid semver %q", raw)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, fmt.Errorf("invalid semver component %q", p)
		}
		out[i] = n
	}
	return out, nil
}
