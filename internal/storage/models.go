package storage

// AdminUser 表示后台管理员账号记录。
type AdminUser struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	PasswordHash  string `json:"-"`
	TOTPSecretEnc string `json:"-"`
	TOTPEnabled   bool   `json:"totp_enabled"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

// Session 表示 Web 登录会话。
type Session struct {
	TokenHash string `json:"-"`
	UserID    string `json:"user_id"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	ExpiresAt int64  `json:"expires_at"`
	CreatedAt int64  `json:"created_at"`
}

// APIToken 表示用于 CLI 与自动化工具的分级 API Token。
type APIToken struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	TokenPrefix string `json:"token_prefix"`
	TokenHash   string `json:"-"`
	Scope       string `json:"scope"`
	ExpiresAt   *int64 `json:"expires_at,omitempty"`
	LastUsedAt  *int64 `json:"last_used_at,omitempty"`
	RevokedAt   *int64 `json:"revoked_at,omitempty"`
	CreatedAt   int64  `json:"created_at"`
}

// PluginRecord 表示已部署到调度器的插件元数据。
type PluginRecord struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Version      string `json:"version"`
	Description  string `json:"description"`
	RuntimeType  string `json:"runtime_type"`
	Entrypoint   string `json:"entrypoint"`
	ManifestJSON string `json:"manifest_json"`
	BinSHA256    string `json:"bin_sha256"`
	Enabled      bool   `json:"enabled"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

// TaskRecord 表示绑定到插件的调度任务实例。
type TaskRecord struct {
	ID               string `json:"id"`
	PluginID         string `json:"plugin_id"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	CronExpr         string `json:"cron_expr"`
	Enabled          bool   `json:"enabled"`
	OverlapPolicy    string `json:"overlap_policy"`
	TimeoutSec       int    `json:"timeout_sec"`
	MaxRetries       int    `json:"max_retries"`
	RetryDelaySec    int    `json:"retry_delay_sec"`
	ConfigJSON       string `json:"config_json"`
	SecretsEnc       string `json:"-"`
	WebhookEnabled   bool   `json:"webhook_enabled"`
	WebhookTokenHash string `json:"-"`
	NextRunAt        *int64 `json:"next_run_at,omitempty"`
	CreatedAt        int64  `json:"created_at"`
	UpdatedAt        int64  `json:"updated_at"`
}

// TaskRun 表示单次任务执行流水与结果摘要。
type TaskRun struct {
	ID          string `json:"id"`
	TaskID      string `json:"task_id"`
	PluginID    string `json:"plugin_id"`
	TriggerType string `json:"trigger_type"`
	Status      string `json:"status"`
	ExitCode    *int   `json:"exit_code,omitempty"`
	Attempt     int    `json:"attempt"`
	Summary     string `json:"summary"`
	LogPath     string `json:"log_path"`
	LogBytes    int64  `json:"log_bytes"`
	Truncated   bool   `json:"truncated"`
	StartedAt   int64  `json:"started_at"`
	FinishedAt  *int64 `json:"finished_at,omitempty"`
	DurationMs  *int64 `json:"duration_ms,omitempty"`
	ErrorMsg    string `json:"error_msg"`
}

// NotifyChannel 表示全局告警通知渠道。
type NotifyChannel struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Enabled    bool   `json:"enabled"`
	ConfigEnc  string `json:"-"`
	EventsJSON string `json:"events_json"`
	CreatedAt  int64  `json:"created_at"`
	UpdatedAt  int64  `json:"updated_at"`
}
