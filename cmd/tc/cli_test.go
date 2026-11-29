package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xinjay/TinyCron/internal/config"
	"github.com/xinjay/TinyCron/internal/crypto"
	"github.com/xinjay/TinyCron/internal/notify"
	"github.com/xinjay/TinyCron/internal/scheduler"
	"github.com/xinjay/TinyCron/internal/server"
	"github.com/xinjay/TinyCron/internal/storage"
)

func TestPluginInitTestAndPackWorkflow(t *testing.T) {
	tmp := t.TempDir()
	pluginDir := filepath.Join(tmp, "demo-probe")
	sdkAbs, err := filepath.Abs(filepath.Join("..", "..", "sdk"))
	if err != nil {
		t.Fatal(err)
	}

	if code := run([]string{"plugin", "init", pluginDir, "--sdk-path", sdkAbs, "--json"}); code != 0 {
		t.Fatalf("plugin init failed with code %d", code)
	}

	// 验证干跑 test（flag 后置）
	if code := run([]string{"plugin", "test", pluginDir, "--timeout", "10", "--json"}); code != 0 {
		t.Fatalf("plugin test failed with code %d", code)
	}

	// 验证交叉编译与打包（-o flag 放在位置参数之后）
	outPkg := filepath.Join(tmp, "out", "demo.tar.gz")
	if code := run([]string{"plugin", "pack", pluginDir, "-o", outPkg, "--json"}); code != 0 {
		t.Fatalf("plugin pack failed with code %d", code)
	}
	if _, err := os.Stat(outPkg); err != nil {
		t.Fatalf("expected packed archive at %s: %v", outPkg, err)
	}
}

func TestExampleHelloHTTPWithLocalServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	inputPath := filepath.Join(t.TempDir(), "input.json")
	payload := fmt.Sprintf(`{"trigger":"manual","config":{"url":%q,"method":"GET","expect_status":200},"secrets":{"auth_header":"Bearer test-tok"}}`, srv.URL)
	if err := os.WriteFile(inputPath, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}

	exampleDir := filepath.Join("..", "..", "examples", "hello-http")
	if code := run([]string{"plugin", "test", exampleDir, "--input", inputPath}); code != 0 {
		t.Fatalf("hello-http local test failed with code %d", code)
	}
}

func TestTCRemoteEndToEndWithServer(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = tmp
	if err := cfg.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	st, err := storage.Open(cfg.DBPath(), cfg.LogsDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	key, _, _ := crypto.LoadOrCreateMasterKey("", cfg.MasterKeyPath())
	notifier := notify.NewDispatcher(st, key)
	defer notifier.Close()
	sched := scheduler.NewEngine(cfg, st, key, notifier)
	if err := sched.Start(); err != nil {
		t.Fatal(err)
	}
	defer sched.Stop()

	srv, err := server.New(cfg, st, key, sched, notifier)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	rawTok, prefix, hash, _ := crypto.GenerateScopedToken("admin")
	if err := st.CreateAPIToken(&storage.APIToken{
		ID: "tok_cli_e2e", Name: "e2e", TokenPrefix: prefix, TokenHash: hash, Scope: "admin",
	}); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TC_ENDPOINT", ts.URL)
	t.Setenv("TC_TOKEN", rawTok)

	// 1. 打包并推送插件
	pkgPath := filepath.Join(t.TempDir(), "hello.tar.gz")
	if code := run([]string{"plugin", "pack", filepath.Join("..", "..", "examples", "hello-http"), "-o", pkgPath, "--json"}); code != 0 {
		t.Fatalf("pack failed: %d", code)
	}
	if code := run([]string{"plugin", "push", pkgPath, "--json"}); code != 0 {
		t.Fatalf("push failed: %d", code)
	}

	// 2. 创建任务
	if code := run([]string{"task", "create", "--plugin", "hello-http", "--name", "cli-job", "--cron", "*/5 * * * *", "--config", `{"url":"https://example.com"}`, "--json"}); code != 0 {
		t.Fatalf("task create failed: %d", code)
	}
	tasks, err := st.ListTasks()
	if err != nil || len(tasks) != 1 {
		t.Fatalf("expected 1 task, got %d err=%v", len(tasks), err)
	}

	// 3. 通过 stdin 注入 Secret（验证不留命令行）
	oldStdin := os.Stdin
	r, w, _ := os.Pipe()
	_, _ = w.WriteString("Bearer from-stdin-secret\n")
	_ = w.Close()
	os.Stdin = r
	code := run([]string{"task", "set-secret", tasks[0].ID, "auth_header", "--stdin", "--json"})
	os.Stdin = oldStdin
	_ = r.Close()
	if code != 0 {
		t.Fatalf("set-secret failed: %d", code)
	}

	// 验证数据库已加密存储 Secret 且能解密还原
	updated, _ := st.GetTask(tasks[0].ID)
	plainSec, decErr := crypto.DecryptGCM(key, updated.SecretsEnc)
	if decErr != nil || !strings.Contains(string(plainSec), "from-stdin-secret") {
		t.Fatalf("expected encrypted secret stored, got err=%v plain=%s", decErr, plainSec)
	}

	// 验证空输入被拦截防误删，--clear 可显式清空
	rEmpty, wEmpty, _ := os.Pipe()
	_, _ = wEmpty.WriteString("\n")
	_ = wEmpty.Close()
	os.Stdin = rEmpty
	emptyCode := run([]string{"task", "set-secret", tasks[0].ID, "auth_header", "--stdin", "--json"})
	os.Stdin = oldStdin
	_ = rEmpty.Close()
	if emptyCode == 0 {
		t.Fatalf("expected empty stdin secret to be rejected")
	}
	if clrCode := run([]string{"task", "set-secret", tasks[0].ID, "auth_header", "--clear", "--json"}); clrCode != 0 {
		t.Fatalf("expected --clear to succeed, got %d", clrCode)
	}
	clearedTask, _ := st.GetTask(tasks[0].ID)
	if clearedTask.SecretsEnc != "" {
		t.Fatalf("expected secret cleared, got %q", clearedTask.SecretsEnc)
	}

	// 4. 查询 status 与 runs list
	if code := run([]string{"status", "--json"}); code != 0 {
		t.Fatalf("status failed: %d", code)
	}
	if code := run([]string{"runs", "list", "--task", tasks[0].ID, "--limit", "5", "--json"}); code != 0 {
		t.Fatalf("runs list failed: %d", code)
	}
	_ = time.Millisecond
}
