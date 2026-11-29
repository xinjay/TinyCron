package plugin

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestManifestParseAndValidateInputs(t *testing.T) {
	yamlRaw := []byte(`
id: daily-checkin
name: 每日签到
version: 1.0.0
runtime: binary
entrypoint: daily-checkin
params:
  - key: retries
    type: int
    default: 3
  - key: mode
    type: select
    required: true
    options: [fast, safe]
secrets:
  - key: cookie
    required: true
`)
	m, err := ParseManifest(yamlRaw)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if m.DefaultTimeoutSec != 60 {
		t.Fatalf("expected default timeout 60, got %d", m.DefaultTimeoutSec)
	}

	cfg, sec, err := m.ValidateTaskInputs(
		map[string]any{"mode": "fast", "retries": "5"},
		map[string]any{"cookie": "abc=123"},
	)
	if err != nil {
		t.Fatalf("unexpected validate error: %v", err)
	}
	if cfg["retries"] != 5 || cfg["mode"] != "fast" || sec["cookie"] != "abc=123" {
		t.Fatalf("unexpected normalized values: cfg=%v sec=%v", cfg, sec)
	}

	if _, _, err := m.ValidateTaskInputs(map[string]any{"mode": "invalid"}, map[string]any{"cookie": "x"}); err == nil {
		t.Fatalf("expected error for invalid select option")
	}
	if _, _, err := m.ValidateTaskInputs(map[string]any{"mode": "fast"}, map[string]any{}); err == nil {
		t.Fatalf("expected error for missing required secret")
	}

	if err := CheckMinTinyCronVersion("0.1.0", "0.1.0"); err != nil {
		t.Fatalf("expected 0.1.0 >= 0.1.0 pass, got %v", err)
	}
	if err := CheckMinTinyCronVersion("0.1.0", "0.2.0"); err == nil {
		t.Fatalf("expected 0.1.0 < 0.2.0 rejected")
	}
}

func TestCrossCompilePackAndValidateHelloHTTP(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go binary not in PATH")
	}

	srcDir := filepath.Join("..", "..", "examples", "hello-http")
	tmpOut := t.TempDir()
	binPath := filepath.Join(tmpOut, "hello-http")

	cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", binPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cross-compile failed: %v\n%s", err, out)
	}

	// 验证 PackTarGz & ExtractAndValidate
	stageDir := filepath.Join(tmpOut, "stage")
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := os.ReadFile(filepath.Join(srcDir, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "manifest.yaml"), manifestBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	binBytes, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "hello-http"), binBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	pkgPath := filepath.Join(tmpOut, "hello-http.tar.gz")
	if err := PackTarGz(stageDir, pkgPath); err != nil {
		t.Fatalf("PackTarGz failed: %v", err)
	}

	pkgData, err := os.ReadFile(pkgPath)
	if err != nil {
		t.Fatal(err)
	}
	extractDir := filepath.Join(tmpOut, "extracted")
	m, sha, err := ExtractAndValidate(pkgData, "hello-http.tar.gz", extractDir)
	if err != nil {
		t.Fatalf("ExtractAndValidate failed: %v", err)
	}
	if m.ID != "hello-http" || len(sha) != 64 {
		t.Fatalf("unexpected extracted manifest/sha: id=%s sha=%s", m.ID, sha)
	}

	// 验证 linux/arm64 交叉编译及架构声明校验
	armBin := filepath.Join(tmpOut, "hello-http-arm64")
	armCmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", armBin, ".")
	armCmd.Dir = srcDir
	armCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=arm64")
	if out, err := armCmd.CombinedOutput(); err != nil {
		t.Fatalf("arm64 cross-compile failed: %v\n%s", err, out)
	}
	if _, err := ValidateEntrypointForArch(armBin, "binary", "linux/arm64"); err != nil {
		t.Fatalf("expected valid linux/arm64 ELF, got: %v", err)
	}
	if _, err := ValidateEntrypointForArch(armBin, "binary", "linux/amd64"); err == nil {
		t.Fatalf("expected architecture mismatch error when validating arm64 ELF as amd64")
	}
}
