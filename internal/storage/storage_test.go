package storage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreLifecycleAndConstraints(t *testing.T) {
	tmp := t.TempDir()
	logsDir := filepath.Join(tmp, "logs")
	_ = os.MkdirAll(logsDir, 0o755)

	st, err := Open(filepath.Join(tmp, "tinycron.db"), logsDir)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	// 1. Admin + Session + Token
	if err := st.CreateAdminUser(&AdminUser{
		ID: "adm_1", Username: "admin", PasswordHash: "hash1",
	}); err != nil {
		t.Fatal(err)
	}
	u, err := st.GetAdminByUsername("admin")
	if err != nil || u.Username != "admin" {
		t.Fatalf("GetAdminByUsername failed: %v", err)
	}

	if err := st.CreateAPIToken(&APIToken{
		ID: "tok_1", Name: "cli", TokenPrefix: "tc_op_123456", TokenHash: "sha_tok_1", Scope: "operator",
	}); err != nil {
		t.Fatal(err)
	}
	tok, err := st.GetActiveTokenByHash("sha_tok_1", time.Now().UnixMilli())
	if err != nil || tok.Scope != "operator" {
		t.Fatalf("GetActiveTokenByHash failed: %v", err)
	}
	if err := st.RevokeAPIToken("tok_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetActiveTokenByHash("sha_tok_1", time.Now().UnixMilli()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected revoked token ErrNotFound, got %v", err)
	}

	// 2. Plugin -> Task -> Foreign Key Protect
	if err := st.UpsertPlugin(&PluginRecord{
		ID: "hello-http", Name: "HTTP", Version: "1.0.0", RuntimeType: "binary",
		Entrypoint: "hello-http", ManifestJSON: "{}", BinSHA256: "abc", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateTask(&TaskRecord{
		ID: "tsk_1", PluginID: "hello-http", Name: "探测", OverlapPolicy: "skip",
		TimeoutSec: 30, ConfigJSON: "{}", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.DeletePlugin("hello-http"); !errors.Is(err, ErrPluginInUse) {
		t.Fatalf("expected ErrPluginInUse when deleting referenced plugin, got %v", err)
	}

	// 3. TaskRun + Orphan Recovery
	if err := st.CreateTaskRun(&TaskRun{
		ID: "run_1", TaskID: "tsk_1", PluginID: "hello-http", TriggerType: "manual", Status: "running", Attempt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	n, err := st.RecoverOrphanedRuns()
	if err != nil || n != 1 {
		t.Fatalf("expected 1 recovered run, got n=%d err=%v", n, err)
	}
	r, err := st.GetTaskRun("run_1")
	if err != nil || r.Status != "canceled" {
		t.Fatalf("expected canceled status, got %+v, err=%v", r, err)
	}

	// 4. PruneLogs
	logFile := st.RunLogPath("tsk_1", "run_old")
	_ = os.MkdirAll(filepath.Dir(logFile), 0o755)
	_ = os.WriteFile(logFile, []byte("old log\n"), 0o644)
	oldTime := time.Now().Add(-20 * 24 * time.Hour)
	_ = os.Chtimes(logFile, oldTime, oldTime)
	deleted, _, err := st.PruneLogs(14, 200)
	if err != nil || deleted != 1 {
		t.Fatalf("expected 1 pruned log, got deleted=%d err=%v", deleted, err)
	}
}
