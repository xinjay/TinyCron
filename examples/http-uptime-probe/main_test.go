package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/xinjay/TinyCron/sdk"
)

func TestRunProbeStateTransitionAndWebhook(t *testing.T) {
	var healthy atomic.Bool
	healthy.Store(true)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("service ok"))
	}))
	defer target.Close()

	var events []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
			if ev, ok := body["event"].(string); ok {
				events = append(events, ev)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()

	dataDir := t.TempDir()
	in := &sdk.Input{
		Config: map[string]any{
			"url":           target.URL,
			"method":        "GET",
			"expect_status": 200,
			"keyword":       "service ok",
		},
		Secrets: map[string]any{
			"webhook_url": hook.URL,
		},
		DataDir: dataDir,
	}

	// 1. 首次健康：不发送告警
	if err := runProbe(context.Background(), in, sdk.NewLogger(&bytes.Buffer{})); err != nil {
		t.Fatalf("expected healthy probe, got: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("expected no webhook on initial UP, got %v", events)
	}

	// 2. 变为 DOWN：触发一次 service_down
	healthy.Store(false)
	if err := runProbe(context.Background(), in, sdk.NewLogger(&bytes.Buffer{})); err == nil {
		t.Fatalf("expected probe failure")
	}
	// 连续第二次 DOWN：不应重复发送 Webhook
	if err := runProbe(context.Background(), in, sdk.NewLogger(&bytes.Buffer{})); err == nil {
		t.Fatalf("expected second probe failure")
	}
	if len(events) != 1 || events[0] != "service_down" {
		t.Fatalf("expected exactly one service_down webhook, got %v", events)
	}

	// 3. 恢复为 UP：触发一次 service_recovered
	healthy.Store(true)
	if err := runProbe(context.Background(), in, sdk.NewLogger(&bytes.Buffer{})); err != nil {
		t.Fatalf("expected recovered probe, got: %v", err)
	}
	if len(events) != 2 || events[1] != "service_recovered" {
		t.Fatalf("expected [service_down service_recovered], got %v", events)
	}
}
