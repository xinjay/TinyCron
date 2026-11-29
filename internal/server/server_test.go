package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xinjay/TinyCron/internal/config"
	"github.com/xinjay/TinyCron/internal/crypto"
	"github.com/xinjay/TinyCron/internal/notify"
	"github.com/xinjay/TinyCron/internal/plugin"
	"github.com/xinjay/TinyCron/internal/registry"
	"github.com/xinjay/TinyCron/internal/scheduler"
	"github.com/xinjay/TinyCron/internal/storage"
)

func setupTestServer(t *testing.T) (*Server, *httptest.Server, *storage.Store) {
	t.Helper()
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.Storage.DataDir = tmp
	cfg.Security.LoginMaxFailures = 3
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
	passHash, _ := crypto.HashPassword("admin123456")
	if err := st.CreateAdminUser(&storage.AdminUser{
		ID: "adm_test", Username: "admin", PasswordHash: passHash,
	}); err != nil {
		t.Fatal(err)
	}

	notifier := notify.NewDispatcher(st, key)
	t.Cleanup(notifier.Close)

	sched := scheduler.NewEngine(cfg, st, key, notifier)
	if err := sched.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sched.Stop)

	srv, err := New(cfg, st, key, sched, notifier)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts, st
}

func TestAuthLimiterAndWebPages(t *testing.T) {
	_, ts, _ := setupTestServer(t)

	// 1. 未登录访问 /api/v1/tasks -> 401
	res, err := http.Get(ts.URL + "/api/v1/tasks")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", res.StatusCode)
	}

	// 2. 连续 3 次错误密码触发 IP 锁定 (429)
	for i := 0; i < 3; i++ {
		r, _ := http.Post(ts.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"wrong"}`))
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on attempt %d, got %d", i+1, r.StatusCode)
		}
	}
	rLocked, _ := http.Post(ts.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"admin123456"}`))
	rLocked.Body.Close()
	if rLocked.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 locked, got %d", rLocked.StatusCode)
	}
}

func TestScopedTokensPluginUploadTasksAndWebhook(t *testing.T) {
	_, ts, st := setupTestServer(t)

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	// 登录获取 Admin Session
	loginRes, err := client.Post(ts.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"admin123456"}`))
	if err != nil || loginRes.StatusCode != http.StatusOK {
		t.Fatalf("login failed: err=%v status=%v", err, loginRes.StatusCode)
	}
	loginRes.Body.Close()

	// 检查所有 Web UI 页面渲染无 500 且携带安全响应头
	for _, p := range []string{"/", "/plugins", "/tasks", "/runs", "/settings"} {
		pageRes, err := client.Get(ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		bodyBytes, _ := io.ReadAll(pageRes.Body)
		pageRes.Body.Close()
		if pageRes.StatusCode != http.StatusOK || len(bodyBytes) < 100 {
			t.Fatalf("page %s render failed: status=%d len=%d", p, pageRes.StatusCode, len(bodyBytes))
		}
		if pageRes.Header.Get("X-Frame-Options") != "DENY" || pageRes.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing security headers on %s", p)
		}
	}

	// 签发 readonly / operator / admin Token 测试 RBAC
	roRaw, roPrefix, roHash, _ := crypto.GenerateScopedToken("readonly")
	opRaw, opPrefix, opHash, _ := crypto.GenerateScopedToken("operator")
	_ = st.CreateAPIToken(&storage.APIToken{ID: "t_ro", Name: "ro", TokenPrefix: roPrefix, TokenHash: roHash, Scope: "readonly"})
	_ = st.CreateAPIToken(&storage.APIToken{ID: "t_op", Name: "op", TokenPrefix: opPrefix, TokenHash: opHash, Scope: "operator"})

	reqRO, _ := http.NewRequest("GET", ts.URL+"/api/v1/system/status", nil)
	reqRO.Header.Set("Authorization", "Bearer "+roRaw)
	resRO, _ := http.DefaultClient.Do(reqRO)
	resRO.Body.Close()
	if resRO.StatusCode != http.StatusOK {
		t.Fatalf("readonly token should read status, got %d", resRO.StatusCode)
	}

	reqROWrite, _ := http.NewRequest("POST", ts.URL+"/api/v1/tasks", strings.NewReader(`{}`))
	reqROWrite.Header.Set("Authorization", "Bearer "+roRaw)
	resROWrite, _ := http.DefaultClient.Do(reqROWrite)
	resROWrite.Body.Close()
	if resROWrite.StatusCode != http.StatusForbidden {
		t.Fatalf("readonly token must get 403 on write, got %d", resROWrite.StatusCode)
	}

	reqOPWrite, _ := http.NewRequest("POST", ts.URL+"/api/v1/tasks", strings.NewReader(`{}`))
	reqOPWrite.Header.Set("Authorization", "Bearer "+opRaw)
	resOPWrite, _ := http.DefaultClient.Do(reqOPWrite)
	resOPWrite.Body.Close()
	if resOPWrite.StatusCode != http.StatusForbidden {
		t.Fatalf("operator token must get 403 on create task, got %d", resOPWrite.StatusCode)
	}

	// 交叉编译 hello-http 并上传到 /api/v1/plugins/upload
	tmpPkg := filepath.Join(t.TempDir(), "hello-http.tar.gz")
	stageDir := filepath.Join(t.TempDir(), "stage")
	_ = os.MkdirAll(stageDir, 0o755)
	srcDir := filepath.Join("..", "..", "examples", "hello-http")
	buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", filepath.Join(stageDir, "hello-http"), ".")
	buildCmd.Dir = srcDir
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("cross build failed: %v\n%s", err, string(out))
	}
	mBytes, _ := os.ReadFile(filepath.Join(srcDir, "manifest.yaml"))
	_ = os.WriteFile(filepath.Join(stageDir, "manifest.yaml"), mBytes, 0o644)
	if err := plugin.PackTarGz(stageDir, tmpPkg); err != nil {
		t.Fatal(err)
	}

	var upBuf bytes.Buffer
	mw := multipart.NewWriter(&upBuf)
	fw, _ := mw.CreateFormFile("file", "hello-http.tar.gz")
	pkgBytes, _ := os.ReadFile(tmpPkg)
	_, _ = fw.Write(pkgBytes)
	_ = mw.Close()

	upReq, _ := http.NewRequest("POST", ts.URL+"/api/v1/plugins/upload", &upBuf)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.Header.Set("Origin", ts.URL)
	upRes, err := client.Do(upReq)
	if err != nil || upRes.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(upRes.Body)
		t.Fatalf("upload failed: err=%v status=%d body=%s", err, upRes.StatusCode, string(b))
	}
	upRes.Body.Close()

	// 创建带 Secret 的 Task，验证列表接口绝不回传明文 Secret
	createBody := `{"plugin_id":"hello-http","name":"安全任务","cron_expr":"*/5 * * * *","config":{"url":"https://example.com"},"secrets":{"auth_header":"Bearer super-secret-xyz"}}`
	cReq, _ := http.NewRequest("POST", ts.URL+"/api/v1/tasks", strings.NewReader(createBody))
	cReq.Header.Set("Content-Type", "application/json")
	cReq.Header.Set("Origin", ts.URL)
	cRes, err := client.Do(cReq)
	if err != nil || cRes.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(cRes.Body)
		t.Fatalf("create task failed: err=%v status=%d body=%s", err, cRes.StatusCode, string(b))
	}
	var cData struct {
		Task struct {
			ID         string   `json:"id"`
			SecretKeys []string `json:"secret_keys"`
		} `json:"task"`
	}
	_ = json.NewDecoder(cRes.Body).Decode(&cData)
	cRes.Body.Close()

	listRes, _ := client.Get(ts.URL + "/api/v1/tasks")
	listRaw, _ := io.ReadAll(listRes.Body)
	listRes.Body.Close()
	if strings.Contains(string(listRaw), "super-secret-xyz") {
		t.Fatalf("plaintext secret leaked in /api/v1/tasks response!")
	}

	// 轮换并测试 Webhook 触发
	rotReq, _ := http.NewRequest("POST", ts.URL+"/api/v1/tasks/"+cData.Task.ID+"/webhook/rotate", nil)
	rotReq.Header.Set("Origin", ts.URL)
	rotRes, _ := client.Do(rotReq)
	var rotData struct {
		HookPath string `json:"hook_path"`
	}
	_ = json.NewDecoder(rotRes.Body).Decode(&rotData)
	rotRes.Body.Close()

	hkRes, err := http.Post(ts.URL+rotData.HookPath, "application/json", nil)
	if err != nil || hkRes.StatusCode != http.StatusAccepted {
		t.Fatalf("webhook trigger failed: err=%v status=%d", err, hkRes.StatusCode)
	}
	hkRes.Body.Close()

	// 验证 CSRF Referer/Origin 伪造绕过被严格拦截 (403)
	evilReq, _ := http.NewRequest("POST", ts.URL+"/api/v1/tasks/"+cData.Task.ID+"/toggle", nil)
	evilReq.Header.Set("Referer", "https://evil.com/?bypass=://"+strings.TrimPrefix(ts.URL, "http://")+"/")
	evilRes, err := client.Do(evilReq)
	if err != nil {
		t.Fatal(err)
	}
	evilRes.Body.Close()
	if evilRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for forged Referer CSRF attempt, got %d", evilRes.StatusCode)
	}

	// 验证 /runs 页面正确解引用 ExitCode 指针（显示 (0) 而非指针地址 0x...）
	exitZero := 0
	_ = st.CreateTaskRun(&storage.TaskRun{
		ID: "run_exit_render", TaskID: cData.Task.ID, PluginID: "hello-http",
		TriggerType: "manual", Status: "success", ExitCode: &exitZero, Attempt: 1,
	})
	runsPage, err := client.Get(ts.URL + "/runs")
	if err != nil {
		t.Fatal(err)
	}
	runsHTML, _ := io.ReadAll(runsPage.Body)
	runsPage.Body.Close()
	if !strings.Contains(string(runsHTML), "(0)") || strings.Contains(string(runsHTML), "(0x") {
		t.Fatalf("expected dereferenced exit code (0) in /runs HTML")
	}
}

func TestTrustCFHeaderLoginLimiter(t *testing.T) {
	srv, ts, _ := setupTestServer(t)
	srv.cfg.Security.TrustCFHeader = true

	sendLogin := func(cfIP, pass string) int {
		req, _ := http.NewRequest("POST", ts.URL+"/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"`+pass+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("CF-Connecting-IP", cfIP)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}

	for i := 0; i < 3; i++ {
		if code := sendLogin("198.51.100.10", "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", code)
		}
	}
	if code := sendLogin("198.51.100.10", "admin123456"); code != http.StatusTooManyRequests {
		t.Fatalf("expected attacker CF IP locked (429), got %d", code)
	}
	// 另一真实用户虽经过同一本地连接代理，但 CF-Connecting-IP 不同，应正常放行
	if code := sendLogin("203.0.113.20", "admin123456"); code != http.StatusOK {
		t.Fatalf("expected legitimate user CF IP allowed (200), got %d", code)
	}
}

func TestRegistryMarketplaceInstall(t *testing.T) {
	srv, ts, store := setupTestServer(t)

	// 打包一个轻量 shell 插件作为模拟仓库构件
	srcDir := t.TempDir()
	manifestRaw := []byte("id: market-demo\nname: 市场测试插件\nversion: 1.2.3\ndescription: demo\nruntime: shell\narch: any\nentrypoint: run.sh\n")
	if err := os.WriteFile(filepath.Join(srcDir, "manifest.yaml"), manifestRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "run.sh"), []byte("#!/bin/sh\necho '{\"msg\":\"ok\",\"summary\":\"ok\"}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	pkgPath := filepath.Join(t.TempDir(), "market-demo-1.2.3.tar.gz")
	if err := plugin.PackTarGz(srcDir, pkgPath); err != nil {
		t.Fatal(err)
	}
	pkgSHA, pkgSize, err := registry.VerifyFileSHA256(pkgPath)
	if err != nil {
		t.Fatal(err)
	}
	pkgBytes, err := os.ReadFile(pkgPath)
	if err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var regURL, sigText string
	var rawIdx []byte
	regTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.json":
			_, _ = w.Write(rawIdx)
		case "/index.json.sig":
			_, _ = w.Write([]byte(sigText))
		case "/market-demo-1.2.3.tar.gz":
			_, _ = w.Write(pkgBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer regTS.Close()
	regURL = regTS.URL

	idxObj := registry.Index{
		SchemaVersion: 1,
		GeneratedAt:   "2026-11-29T12:30:00Z",
		Plugins: []registry.PluginEntry{
			{
				ID:        "market-demo",
				Name:      "市场测试插件",
				Version:   "1.2.3",
				Runtime:   "shell",
				Privilege: "standard",
				Artifacts: map[string]registry.Artifact{
					"any": {
						URL:       regURL + "/market-demo-1.2.3.tar.gz",
						PkgSHA256: pkgSHA,
						SizeBytes: pkgSize,
					},
				},
			},
		},
	}
	rawIdx, _ = json.Marshal(idxObj)
	sigText, err = registry.SignIndex(rawIdx, hex.EncodeToString(priv))
	if err != nil {
		t.Fatal(err)
	}

	srv.cfg.Registry.Enabled = true
	srv.cfg.Registry.IndexURL = regURL + "/index.json"
	srv.cfg.Registry.PublicKeyHex = hex.EncodeToString(pub)
	srv.registryClient = regTS.Client()

	admRaw, admPrefix, admHash, _ := crypto.GenerateScopedToken("admin")
	if err := store.CreateAPIToken(&storage.APIToken{
		ID:          "t_reg_adm",
		Name:        "reg-admin",
		TokenPrefix: admPrefix,
		TokenHash:   admHash,
		Scope:       "admin",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. 拉取市场列表
	listReq, _ := http.NewRequest("GET", ts.URL+"/api/v1/registry/plugins", nil)
	listReq.Header.Set("Authorization", "Bearer "+admRaw)
	listRes, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	defer listRes.Body.Close()
	if listRes.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 listing registry, got %d", listRes.StatusCode)
	}
	var listBody map[string]any
	_ = json.NewDecoder(listRes.Body).Decode(&listBody)
	items, _ := listBody["plugins"].([]any)
	if len(items) != 1 {
		t.Fatalf("expected 1 plugin from registry, got %v", listBody)
	}

	// 2. 一键验签安装
	instReq, _ := http.NewRequest("POST", ts.URL+"/api/v1/registry/install", strings.NewReader(`{"id":"market-demo"}`))
	instReq.Header.Set("Authorization", "Bearer "+admRaw)
	instReq.Header.Set("Content-Type", "application/json")
	instRes, err := http.DefaultClient.Do(instReq)
	if err != nil {
		t.Fatal(err)
	}
	defer instRes.Body.Close()
	if instRes.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(instRes.Body)
		t.Fatalf("expected 200 installing registry plugin, got %d: %s", instRes.StatusCode, b)
	}

	installed, err := store.GetPlugin("market-demo")
	if err != nil || installed.Version != "1.2.3" {
		t.Fatalf("expected installed plugin version 1.2.3, got err=%v plugin=%+v", err, installed)
	}
}
