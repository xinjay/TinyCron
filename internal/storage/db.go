package storage

import (
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

// Store 封装纯 Go SQLite 存储引擎与低内存事务参数。
type Store struct {
	db      *sql.DB
	logsDir string
}

// Open 初始化 SQLite 数据库连接，启用低内存 PRAGMA 并执行 Schema 迁移。
func Open(dbPath, logsDir string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("打开 SQLite 失败: %w", err)
	}
	// 单写连接避免并发写锁冲突并减少内存占用
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA cache_size = -2000;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA temp_store = FILE;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("执行 SQLite PRAGMA (%s) 失败: %w", p, err)
		}
	}

	s := &Store{db: db, logsDir: logsDir}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("数据库迁移失败: %w", err)
	}
	return s, nil
}

// Close 关闭数据库连接。
func (s *Store) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS admin_users (
			id TEXT PRIMARY KEY,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			totp_secret_enc TEXT NOT NULL DEFAULT '',
			totp_enabled INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS sessions (
			token_hash TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
			ip TEXT NOT NULL,
			user_agent TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			created_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);`,
		`CREATE TABLE IF NOT EXISTS api_tokens (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			token_prefix TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			scope TEXT NOT NULL CHECK (scope IN ('readonly', 'operator', 'admin')),
			expires_at INTEGER,
			last_used_at INTEGER,
			revoked_at INTEGER,
			created_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS plugins (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			version TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			runtime_type TEXT NOT NULL CHECK (runtime_type IN ('binary', 'shell')),
			entrypoint TEXT NOT NULL,
			manifest_json TEXT NOT NULL,
			bin_sha256 TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS tasks (
			id TEXT PRIMARY KEY,
			plugin_id TEXT NOT NULL REFERENCES plugins(id) ON DELETE RESTRICT,
			name TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			cron_expr TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			overlap_policy TEXT NOT NULL DEFAULT 'skip' CHECK (overlap_policy IN ('skip', 'queue', 'replace')),
			timeout_sec INTEGER NOT NULL DEFAULT 60,
			max_retries INTEGER NOT NULL DEFAULT 0,
			retry_delay_sec INTEGER NOT NULL DEFAULT 10,
			config_json TEXT NOT NULL DEFAULT '{}',
			secrets_enc TEXT NOT NULL DEFAULT '',
			webhook_enabled INTEGER NOT NULL DEFAULT 0,
			webhook_token_hash TEXT NOT NULL DEFAULT '',
			next_run_at INTEGER,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_tasks_plugin ON tasks(plugin_id);`,
		`CREATE TABLE IF NOT EXISTS task_runs (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			plugin_id TEXT NOT NULL,
			trigger_type TEXT NOT NULL CHECK (trigger_type IN ('cron', 'manual', 'webhook', 'retry')),
			status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'success', 'failed', 'skipped', 'timeout', 'canceled', 'rejected_oom')),
			exit_code INTEGER,
			attempt INTEGER NOT NULL DEFAULT 1,
			summary TEXT NOT NULL DEFAULT '',
			log_path TEXT NOT NULL DEFAULT '',
			log_bytes INTEGER NOT NULL DEFAULT 0,
			truncated INTEGER NOT NULL DEFAULT 0,
			started_at INTEGER NOT NULL,
			finished_at INTEGER,
			duration_ms INTEGER,
			error_msg TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE INDEX IF NOT EXISTS idx_runs_task_started ON task_runs(task_id, started_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_runs_status ON task_runs(status);`,
		`CREATE TABLE IF NOT EXISTS notify_channels (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			type TEXT NOT NULL CHECK (type IN ('webhook', 'telegram', 'bark')),
			enabled INTEGER NOT NULL DEFAULT 1,
			config_enc TEXT NOT NULL,
			events_json TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS system_settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
	}

	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

func nowMilli() int64 {
	return time.Now().UnixMilli()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
