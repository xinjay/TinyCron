package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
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
