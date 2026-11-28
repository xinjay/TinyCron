package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

var ErrPluginInUse = errors.New("插件正被调度任务引用，请先删除或解绑相关任务")

func (s *Store) UpsertPlugin(p *PluginRecord) error {
	now := nowMilli()
	if p.CreatedAt == 0 {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	_, err := s.db.Exec(`
		INSERT INTO plugins (id, name, version, description, runtime_type, entrypoint, manifest_json, bin_sha256, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			version = excluded.version,
			description = excluded.description,
			runtime_type = excluded.runtime_type,
			entrypoint = excluded.entrypoint,
			manifest_json = excluded.manifest_json,
			bin_sha256 = excluded.bin_sha256,
			enabled = excluded.enabled,
			updated_at = excluded.updated_at`,
		p.ID, p.Name, p.Version, p.Description, p.RuntimeType, p.Entrypoint, p.ManifestJSON, p.BinSHA256, boolToInt(p.Enabled), p.CreatedAt, p.UpdatedAt,
	)
	return err
}

func (s *Store) ListPlugins() ([]PluginRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, name, version, description, runtime_type, entrypoint, manifest_json, bin_sha256, enabled, created_at, updated_at
		FROM plugins ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PluginRecord
	for rows.Next() {
		var p PluginRecord
		var en int
		if err := rows.Scan(&p.ID, &p.Name, &p.Version, &p.Description, &p.RuntimeType, &p.Entrypoint, &p.ManifestJSON, &p.BinSHA256, &en, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		p.Enabled = en == 1
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetPlugin(id string) (*PluginRecord, error) {
	var p PluginRecord
	var en int
	err := s.db.QueryRow(`
		SELECT id, name, version, description, runtime_type, entrypoint, manifest_json, bin_sha256, enabled, created_at, updated_at
		FROM plugins WHERE id = ?`, id,
	).Scan(&p.ID, &p.Name, &p.Version, &p.Description, &p.RuntimeType, &p.Entrypoint, &p.ManifestJSON, &p.BinSHA256, &en, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	p.Enabled = en == 1
	return &p, err
}

func (s *Store) DeletePlugin(id string) error {
	var refCount int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM tasks WHERE plugin_id = ?`, id).Scan(&refCount); err != nil {
		return err
	}
	if refCount > 0 {
		return ErrPluginInUse
	}
	res, err := s.db.Exec(`DELETE FROM plugins WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateTask(t *TaskRecord) error {
	now := nowMilli()
	if t.CreatedAt == 0 {
		t.CreatedAt = now
	}
	t.UpdatedAt = now
	_, err := s.db.Exec(`
		INSERT INTO tasks (id, plugin_id, name, description, cron_expr, enabled, overlap_policy, timeout_sec, max_retries, retry_delay_sec, config_json, secrets_enc, webhook_enabled, webhook_token_hash, next_run_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.PluginID, t.Name, t.Description, t.CronExpr, boolToInt(t.Enabled), t.OverlapPolicy,
		t.TimeoutSec, t.MaxRetries, t.RetryDelaySec, t.ConfigJSON, t.SecretsEnc,
		boolToInt(t.WebhookEnabled), t.WebhookTokenHash, t.NextRunAt, t.CreatedAt, t.UpdatedAt,
	)
	return err
}

func (s *Store) UpdateTask(t *TaskRecord) error {
	t.UpdatedAt = nowMilli()
	res, err := s.db.Exec(`
		UPDATE tasks SET
			name = ?, description = ?, cron_expr = ?, enabled = ?, overlap_policy = ?,
			timeout_sec = ?, max_retries = ?, retry_delay_sec = ?, config_json = ?,
			secrets_enc = ?, webhook_enabled = ?, webhook_token_hash = ?, next_run_at = ?, updated_at = ?
		WHERE id = ?`,
		t.Name, t.Description, t.CronExpr, boolToInt(t.Enabled), t.OverlapPolicy,
		t.TimeoutSec, t.MaxRetries, t.RetryDelaySec, t.ConfigJSON,
		t.SecretsEnc, boolToInt(t.WebhookEnabled), t.WebhookTokenHash, t.NextRunAt, t.UpdatedAt, t.ID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateTaskNextRun(id string, nextRun *int64) error {
	_, err := s.db.Exec(`UPDATE tasks SET next_run_at = ? WHERE id = ?`, nextRun, id)
	return err
}

func (s *Store) ListTasks() ([]TaskRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, plugin_id, name, description, cron_expr, enabled, overlap_policy, timeout_sec, max_retries, retry_delay_sec, config_json, secrets_enc, webhook_enabled, webhook_token_hash, next_run_at, created_at, updated_at
		FROM tasks ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TaskRecord
	for rows.Next() {
		var t TaskRecord
		var en, wh int
		if err := rows.Scan(&t.ID, &t.PluginID, &t.Name, &t.Description, &t.CronExpr, &en, &t.OverlapPolicy, &t.TimeoutSec, &t.MaxRetries, &t.RetryDelaySec, &t.ConfigJSON, &t.SecretsEnc, &wh, &t.WebhookTokenHash, &t.NextRunAt, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		t.Enabled = en == 1
		t.WebhookEnabled = wh == 1
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetTask(id string) (*TaskRecord, error) {
	var t TaskRecord
	var en, wh int
	err := s.db.QueryRow(`
		SELECT id, plugin_id, name, description, cron_expr, enabled, overlap_policy, timeout_sec, max_retries, retry_delay_sec, config_json, secrets_enc, webhook_enabled, webhook_token_hash, next_run_at, created_at, updated_at
		FROM tasks WHERE id = ?`, id,
	).Scan(&t.ID, &t.PluginID, &t.Name, &t.Description, &t.CronExpr, &en, &t.OverlapPolicy, &t.TimeoutSec, &t.MaxRetries, &t.RetryDelaySec, &t.ConfigJSON, &t.SecretsEnc, &wh, &t.WebhookTokenHash, &t.NextRunAt, &t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	t.Enabled = en == 1
	t.WebhookEnabled = wh == 1
	return &t, err
}

func (s *Store) DeleteTask(id string) error {
	res, err := s.db.Exec(`DELETE FROM tasks WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateTaskRun(r *TaskRun) error {
	if r.StartedAt == 0 {
		r.StartedAt = nowMilli()
	}
	_, err := s.db.Exec(`
		INSERT INTO task_runs (id, task_id, plugin_id, trigger_type, status, exit_code, attempt, summary, log_path, log_bytes, truncated, started_at, finished_at, duration_ms, error_msg)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.TaskID, r.PluginID, r.TriggerType, r.Status, r.ExitCode, r.Attempt, r.Summary, r.LogPath, r.LogBytes, boolToInt(r.Truncated), r.StartedAt, r.FinishedAt, r.DurationMs, r.ErrorMsg,
	)
	return err
}

func (s *Store) UpdateTaskRunResult(r *TaskRun) error {
	_, err := s.db.Exec(`
		UPDATE task_runs SET
			status = ?, exit_code = ?, summary = ?, log_path = ?, log_bytes = ?, truncated = ?,
			finished_at = ?, duration_ms = ?, error_msg = ?
		WHERE id = ?`,
		r.Status, r.ExitCode, r.Summary, r.LogPath, r.LogBytes, boolToInt(r.Truncated),
		r.FinishedAt, r.DurationMs, r.ErrorMsg, r.ID,
	)
	return err
}

func (s *Store) GetTaskRun(id string) (*TaskRun, error) {
	var r TaskRun
	var trunc int
	err := s.db.QueryRow(`
		SELECT id, task_id, plugin_id, trigger_type, status, exit_code, attempt, summary, log_path, log_bytes, truncated, started_at, finished_at, duration_ms, error_msg
		FROM task_runs WHERE id = ?`, id,
	).Scan(&r.ID, &r.TaskID, &r.PluginID, &r.TriggerType, &r.Status, &r.ExitCode, &r.Attempt, &r.Summary, &r.LogPath, &r.LogBytes, &trunc, &r.StartedAt, &r.FinishedAt, &r.DurationMs, &r.ErrorMsg)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	r.Truncated = trunc == 1
	return &r, err
}

func (s *Store) ListTaskRuns(taskID, status string, limit, offset int) ([]TaskRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	var conds []string
	var args []any
	if taskID != "" {
		conds = append(conds, "task_id = ?")
		args = append(args, taskID)
	}
	if status != "" {
		conds = append(conds, "status = ?")
		args = append(args, status)
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit, offset)

	query := fmt.Sprintf(`
		SELECT id, task_id, plugin_id, trigger_type, status, exit_code, attempt, summary, log_path, log_bytes, truncated, started_at, finished_at, duration_ms, error_msg
		FROM task_runs %s ORDER BY started_at DESC LIMIT ? OFFSET ?`, where)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TaskRun
	for rows.Next() {
		var r TaskRun
		var trunc int
		if err := rows.Scan(&r.ID, &r.TaskID, &r.PluginID, &r.TriggerType, &r.Status, &r.ExitCode, &r.Attempt, &r.Summary, &r.LogPath, &r.LogBytes, &trunc, &r.StartedAt, &r.FinishedAt, &r.DurationMs, &r.ErrorMsg); err != nil {
			return nil, err
		}
		r.Truncated = trunc == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecoverOrphanedRuns 服务启动时将异常中断遗留的 queued/running 记录标记为 canceled。
func (s *Store) RecoverOrphanedRuns() (int64, error) {
	now := nowMilli()
	res, err := s.db.Exec(`
		UPDATE task_runs
		SET status = 'canceled', finished_at = ?, error_msg = '调度服务重启，运行被中断'
		WHERE status IN ('queued', 'running')`, now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) CreateNotifyChannel(ch *NotifyChannel) error {
	now := nowMilli()
	if ch.CreatedAt == 0 {
		ch.CreatedAt = now
	}
	ch.UpdatedAt = now
	_, err := s.db.Exec(`
		INSERT INTO notify_channels (id, name, type, enabled, config_enc, events_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ch.ID, ch.Name, ch.Type, boolToInt(ch.Enabled), ch.ConfigEnc, ch.EventsJSON, ch.CreatedAt, ch.UpdatedAt,
	)
	return err
}

func (s *Store) ListNotifyChannels() ([]NotifyChannel, error) {
	rows, err := s.db.Query(`
		SELECT id, name, type, enabled, config_enc, events_json, created_at, updated_at
		FROM notify_channels ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NotifyChannel
	for rows.Next() {
		var c NotifyChannel
		var en int
		if err := rows.Scan(&c.ID, &c.Name, &c.Type, &en, &c.ConfigEnc, &c.EventsJSON, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Enabled = en == 1
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) DeleteNotifyChannel(id string) error {
	res, err := s.db.Exec(`DELETE FROM notify_channels WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`
		INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, nowMilli(),
	)
	return err
}

func (s *Store) GetAllSettings() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key, value FROM system_settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}
