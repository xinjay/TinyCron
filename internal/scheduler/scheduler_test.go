package scheduler

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xinjay/TinyCron/internal/config"
	"github.com/xinjay/TinyCron/internal/crypto"
	"github.com/xinjay/TinyCron/internal/notify"
	"github.com/xinjay/TinyCron/internal/storage"
)

func setupTestEngine(t *testing.T, memAvailMB int) (*Engine, *storage.Store, *config.Config) {
	t.Helper()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = tmp
	cfg.Scheduler.AlertMemThresholdMB = 64
	if err := cfg.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	st, err := storage.Open(cfg.DBPath(), cfg.LogsDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	key, _, err := crypto.LoadOrCreateMasterKey("", cfg.MasterKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	notifier := notify.NewDispatcher(st, key)
	t.Cleanup(notifier.Close)

	eng := NewEngine(cfg, st, key, notifier)
	eng.memChecker = func() (MemStats, error) {
		return MemStats{TotalMB: 512, AvailableMB: memAvailMB}, nil
	}
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Stop)
	return eng, st, cfg
}

func buildExamplePluginForHost(t *testing.T, cfg *config.Config) {
	t.Helper()
	plugDir := filepath.Join(cfg.PluginsDir(), "hello-http")
	if err := os.MkdirAll(plugDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	outBin := filepath.Join(plugDir, "hello-http"+ext)
	srcDir := filepath.Join("..", "..", "examples", "hello-http")
	cmd := exec.Command("go", "build", "-o", outBin, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build hello-http failed: %v\n%s", err, string(out))
	}
}

func TestSchedulerOOMProtection(t *testing.T) {
	eng, st, _ := setupTestEngine(t, 32) // 低于 64MB 阈值

	if err := st.UpsertPlugin(&storage.PluginRecord{
		ID: "hello-http", Name: "HTTP", Version: "1.0.0", RuntimeType: "binary",
		Entrypoint: "hello-http", ManifestJSON: "{}", BinSHA256: "x", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateTask(&storage.TaskRecord{
		ID: "tsk_oom", PluginID: "hello-http", Name: "OOM测试",
		OverlapPolicy: "skip", TimeoutSec: 10, ConfigJSON: `{}`, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	runID, err := eng.TriggerTask("tsk_oom", "manual", nil)
	if err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r, err := st.GetTaskRun(runID)
		if err == nil && r.Status == "rejected_oom" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	r, _ := st.GetTaskRun(runID)
	t.Fatalf("expected status rejected_oom, got %+v", r)
}

func TestSchedulerExecutesBinaryPluginAndCapturesLog(t *testing.T) {
	eng, st, cfg := setupTestEngine(t, 256)
	buildExamplePluginForHost(t, cfg)

	if err := st.UpsertPlugin(&storage.PluginRecord{
		ID: "hello-http", Name: "HTTP", Version: "1.0.0", RuntimeType: "binary",
		Entrypoint: "hello-http", ManifestJSON: "{}", BinSHA256: "x", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	// 故意传入空 url 让插件返回失败，验证日志捕获与退出码
	if err := st.CreateTask(&storage.TaskRecord{
		ID: "tsk_run", PluginID: "hello-http", Name: "执行测试",
		OverlapPolicy: "skip", TimeoutSec: 10, ConfigJSON: `{}`, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	runID, err := eng.TriggerTask("tsk_run", "manual", nil)
	if err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		r, err := st.GetTaskRun(runID)
		if err == nil && r.Status != "queued" && r.Status != "running" {
			if r.Status != "failed" || r.ExitCode == nil || *r.ExitCode != 1 {
				t.Fatalf("expected failed exit code 1, got %+v", r)
			}
			lines, logErr := storage.ReadLogLines(r.LogPath, 20)
			if logErr != nil || len(lines) == 0 {
				t.Fatalf("expected captured log lines, err=%v lines=%v", logErr, lines)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("run did not finish in time")
}

func TestFilteredHostEnvStripsTinyCronSecrets(t *testing.T) {
	t.Setenv("TINYCRON_MASTER_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	t.Setenv("TINYCRON_INIT_ADMIN_PASS", "super-secret")
	t.Setenv("SAFE_VAR", "ok")

	env := filteredHostEnv()
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "TINYCRON_MASTER_KEY") || strings.Contains(joined, "TINYCRON_INIT_ADMIN_PASS") {
		t.Fatalf("TINYCRON_* secrets leaked in child env: %s", joined)
	}
	if !strings.Contains(joined, "SAFE_VAR=ok") {
		t.Fatalf("expected non-sensitive env preserved")
	}
}

func TestSchedulerConcurrentSkipAndRetryCancel(t *testing.T) {
	eng, st, cfg := setupTestEngine(t, 256)
	buildExamplePluginForHost(t, cfg)

	if err := st.UpsertPlugin(&storage.PluginRecord{
		ID: "hello-http", Name: "HTTP", Version: "1.0.0", RuntimeType: "binary",
		Entrypoint: "hello-http", ManifestJSON: "{}", BinSHA256: "x", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. 测试高并发 TriggerTask 下 overlap=skip 不会漏判
	if err := st.CreateTask(&storage.TaskRecord{
		ID: "tsk_conc_skip", PluginID: "hello-http", Name: "并发skip测试",
		OverlapPolicy: "skip", TimeoutSec: 10, ConfigJSON: `{}`, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	const n = 5
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			_, _ = eng.TriggerTask("tsk_conc_skip", "manual", nil)
		}()
	}
	wg.Wait()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		runs, _ := st.ListTaskRuns("tsk_conc_skip", "", 20, 0)
		doneCnt := 0
		for _, r := range runs {
			if r.Status != "queued" && r.Status != "running" {
				doneCnt++
			}
		}
		if len(runs) == n && doneCnt == n {
			skipped := 0
			for _, r := range runs {
				if r.Status == "skipped" {
					skipped++
				}
			}
			if skipped != n-1 {
				t.Fatalf("expected %d skipped runs under concurrent trigger, got %d (runs=%+v)", n-1, skipped, runs)
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 2. 测试失败进入重试冷却期后，CancelTask 能立即取消待重试流程
	if err := st.CreateTask(&storage.TaskRecord{
		ID: "tsk_retry_cancel", PluginID: "hello-http", Name: "重试取消测试",
		OverlapPolicy: "skip", TimeoutSec: 10, MaxRetries: 2, RetryDelaySec: 5, ConfigJSON: `{}`, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.TriggerTask("tsk_retry_cancel", "manual", nil); err != nil {
		t.Fatal(err)
	}

	// 等待首次失败并进入 5s 冷却期
	enteredCooldown := false
	for i := 0; i < 100; i++ {
		runs, _ := st.ListTaskRuns("tsk_retry_cancel", "", 10, 0)
		if len(runs) == 1 && runs[0].Status == "failed" {
			enteredCooldown = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !enteredCooldown {
		t.Fatalf("first attempt did not finish as failed in time")
	}
	if !eng.CancelTask("tsk_retry_cancel") {
		t.Fatalf("expected CancelTask to return true during retry cooldown")
	}
	time.Sleep(250 * time.Millisecond)
	runsAfter, _ := st.ListTaskRuns("tsk_retry_cancel", "", 10, 0)
	if len(runsAfter) != 1 {
		t.Fatalf("expected retry canceled cleanly with only 1 run, got %d", len(runsAfter))
	}
}
