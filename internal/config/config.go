package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"github.com/xinjay/TinyCron/internal/registry"
)

// Config 定义 TinyCron 服务端的全部运行配置。
type Config struct {
	Server    ServerConfig    `yaml:"server"`
	Storage   StorageConfig   `yaml:"storage"`
	Scheduler SchedulerConfig `yaml:"scheduler"`
	Security  SecurityConfig  `yaml:"security"`
	Registry  RegistryConfig  `yaml:"registry"`
}

type ServerConfig struct {
	// Domain 为空时进入本地开发/安全降级模式，绑定 ListenAddr（默认 127.0.0.1:8080）。
	// 填写域名后启用内置 ACME (Let's Encrypt) 自动 HTTPS（监听 :80 与 :443）。
	Domain     string `yaml:"domain"`
	ListenAddr string `yaml:"listen_addr"`
	ACMEEmail  string `yaml:"acme_email"`
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
}

type StorageConfig struct {
	DataDir          string `yaml:"data_dir"`
	LogRetentionDays int    `yaml:"log_retention_days"`
	MaxLogTotalMB    int    `yaml:"max_log_total_mb"`
	MaxRunLogBytes   int    `yaml:"max_run_log_bytes"`
}

type SchedulerConfig struct {
	MaxConcurrent      int `yaml:"max_concurrent"`
	AlertMemThresholdMB int `yaml:"alert_mem_threshold_mb"`
	GraceKillSec       int `yaml:"grace_kill_sec"`
}

type SecurityConfig struct {
	SessionTTLHours  int    `yaml:"session_ttl_hours"`
	LoginMaxFailures int    `yaml:"login_max_failures"`
	LoginLockMinutes int    `yaml:"login_lock_minutes"`
	TrustCFHeader    bool   `yaml:"trust_cf_header"`
	MasterKeyHex     string `yaml:"master_key"`
}

// RegistryConfig 配置官方/自定义插件仓库索引与签名校验参数。
type RegistryConfig struct {
	Enabled      bool   `yaml:"enabled"`
	IndexURL     string `yaml:"index_url"`
	PublicKeyHex string `yaml:"public_key"`
	MirrorPrefix string `yaml:"mirror_prefix"`
}

// Default 返回针对 512MB VPS 调优后的默认配置。
func Default() *Config {
	return &Config{
		Server: ServerConfig{
			ListenAddr: "127.0.0.1:8080",
		},
		Storage: StorageConfig{
			DataDir:          "./data",
			LogRetentionDays: 14,
			MaxLogTotalMB:    200,
			MaxRunLogBytes:   1024 * 1024, // 1MB / run
		},
		Scheduler: SchedulerConfig{
			MaxConcurrent:       2,
			AlertMemThresholdMB: 64,
			GraceKillSec:        5,
		},
		Security: SecurityConfig{
			SessionTTLHours:  168, // 7 天
			LoginMaxFailures: 5,
			LoginLockMinutes: 10,
		},
		Registry: RegistryConfig{
			Enabled:      true,
			IndexURL:     registry.DefaultIndexURL,
			PublicKeyHex: registry.DefaultPublicKeyHex,
		},
	}
}

// Load 从配置文件和环境变量加载配置，并初始化必需目录。
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("读取配置文件失败: %w", err)
		}
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("解析配置文件失败: %w", err)
		}
	}

	if v := os.Getenv("TINYCRON_DOMAIN"); v != "" {
		cfg.Server.Domain = v
	}
	if v := os.Getenv("TINYCRON_LISTEN"); v != "" {
		cfg.Server.ListenAddr = v
	}
	if v := os.Getenv("TINYCRON_DATA_DIR"); v != "" {
		cfg.Storage.DataDir = v
	}
	if v := os.Getenv("TINYCRON_MASTER_KEY"); v != "" {
		cfg.Security.MasterKeyHex = v
	}
	if v := os.Getenv("TINYCRON_TRUST_CF_HEADER"); v == "1" || v == "true" || v == "TRUE" {
		cfg.Security.TrustCFHeader = true
	}
	if v := os.Getenv("TINYCRON_REGISTRY_URL"); v != "" {
		cfg.Registry.IndexURL = v
	}
	if v := os.Getenv("TINYCRON_REGISTRY_PUBKEY"); v != "" {
		cfg.Registry.PublicKeyHex = v
	}
	if v := os.Getenv("TINYCRON_REGISTRY_MIRROR"); v != "" {
		cfg.Registry.MirrorPrefix = v
	}
	if v := os.Getenv("TINYCRON_REGISTRY_ENABLED"); v == "0" || v == "false" || v == "FALSE" {
		cfg.Registry.Enabled = false
	}

	if cfg.Registry.IndexURL == "" {
		cfg.Registry.IndexURL = registry.DefaultIndexURL
	}
	if cfg.Registry.PublicKeyHex == "" {
		cfg.Registry.PublicKeyHex = registry.DefaultPublicKeyHex
	}

	if cfg.Scheduler.MaxConcurrent <= 0 {
		cfg.Scheduler.MaxConcurrent = 2
	}
	if cfg.Storage.MaxRunLogBytes <= 0 {
		cfg.Storage.MaxRunLogBytes = 1024 * 1024
	}
	if cfg.Storage.LogRetentionDays <= 0 {
		cfg.Storage.LogRetentionDays = 14
	}
	if cfg.Storage.MaxLogTotalMB <= 0 {
		cfg.Storage.MaxLogTotalMB = 200
	}
	if cfg.Scheduler.GraceKillSec <= 0 {
		cfg.Scheduler.GraceKillSec = 5
	}
	if cfg.Security.SessionTTLHours <= 0 {
		cfg.Security.SessionTTLHours = 168
	}
	if cfg.Security.LoginMaxFailures <= 0 {
		cfg.Security.LoginMaxFailures = 5
	}
	if cfg.Security.LoginLockMinutes <= 0 {
		cfg.Security.LoginLockMinutes = 10
	}

	if err := cfg.EnsureDirs(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// EnsureDirs 创建运行时数据子目录结构。
func (c *Config) EnsureDirs() error {
	absData, err := filepath.Abs(c.Storage.DataDir)
	if err != nil {
		return err
	}
	c.Storage.DataDir = absData
	for _, sub := range []string{"", "certs", "plugins", "plugin_data", "logs"} {
		p := filepath.Join(absData, sub)
		if err := os.MkdirAll(p, 0o750); err != nil {
			return fmt.Errorf("初始化目录 %s 失败: %w", p, err)
		}
	}
	return nil
}

func (c *Config) DBPath() string         { return filepath.Join(c.Storage.DataDir, "tinycron.db") }
func (c *Config) MasterKeyPath() string  { return filepath.Join(c.Storage.DataDir, "master.key") }
func (c *Config) CertsDir() string       { return filepath.Join(c.Storage.DataDir, "certs") }
func (c *Config) PluginsDir() string     { return filepath.Join(c.Storage.DataDir, "plugins") }
func (c *Config) PluginDataDir() string  { return filepath.Join(c.Storage.DataDir, "plugin_data") }
func (c *Config) LogsDir() string        { return filepath.Join(c.Storage.DataDir, "logs") }
