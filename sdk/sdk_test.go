package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecuteSuccessAndSummary(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TC_TASK_ID", "tsk_1")
	t.Setenv("TC_RUN_ID", "run_1")
	t.Setenv("TC_DATA_DIR", tmpDir)
	t.Setenv("TC_TIMEOUT_SEC", "10")

	stdin := strings.NewReader("\xEF\xBB\xBF" + `{"trigger":"manual","config":{"url":"https://example.com","retries":2,"dry_run":true},"secrets":{"token":"sec123"}}`)
	var stdout bytes.Buffer

	code := execute(func(ctx context.Context, in *Input, log *Logger) error {
		if in.GetString("url", "") != "https://example.com" {
			return fmt.Errorf("unexpected url: %s", in.GetString("url", ""))
		}
		if in.GetInt("retries", 0) != 2 || !in.GetBool("dry_run", false) {
			return errors.New("unexpected config values")
		}
		if in.GetSecret("token", "") != "sec123" {
			return errors.New("missing secret")
		}
		if err := in.State().SaveJSON("state.json", map[string]int{"count": 1}); err != nil {
			return err
		}
		var loaded map[string]int
		ok, err := in.State().LoadJSON("state.json", &loaded)
		if err != nil || !ok || loaded["count"] != 1 {
			return fmt.Errorf("state mismatch: ok=%v err=%v", ok, err)
		}
		log.Summary("探测通过", F("count", loaded["count"]))
		return nil
	}, stdin, &stdout)

	if code != ExitCodeSuccess {
		t.Fatalf("expected exit 0, got %d, output: %s", code, stdout.String())
	}
	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &rec); err != nil {
		t.Fatalf("invalid jsonl output: %v, raw: %s", err, stdout.String())
	}
	if rec["summary"] != "探测通过" {
		t.Fatalf("expected summary 探测通过, got %v", rec["summary"])
	}
}

func TestExecuteSkippedAndPanic(t *testing.T) {
	var stdout bytes.Buffer
	code := execute(func(ctx context.Context, in *Input, log *Logger) error {
		return fmt.Errorf("already signed in: %w", ErrSkipped)
	}, strings.NewReader(`{}`), &stdout)
	if code != ExitCodeSkipped {
		t.Fatalf("expected exit %d, got %d", ExitCodeSkipped, code)
	}

	stdout.Reset()
	code = execute(func(ctx context.Context, in *Input, log *Logger) error {
		panic("boom")
	}, strings.NewReader(`{}`), &stdout)
	if code != ExitCodeFailed {
		t.Fatalf("expected exit %d on panic, got %d", ExitCodeFailed, code)
	}
	if !strings.Contains(stdout.String(), "boom") {
		t.Fatalf("expected panic message in log, got %s", stdout.String())
	}
}

func TestStateStorePathTraversal(t *testing.T) {
	base := t.TempDir()
	s := NewStateStore(base)
	for _, bad := range []string{"", "../escape.json", filepath.Join(base, "abs.json")} {
		if _, err := s.ResolvePath(bad); err == nil {
			t.Fatalf("expected error for path %q", bad)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(base), "escape.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected escaped file")
	}
}
