package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/xinjay/TinyCron/sdk"
)

const stateFile = "probe_state.json"

type probeState struct {
	LastStatus          string `json:"last_status"` // "up" | "down"
	ConsecutiveFailures int    `json:"consecutive_failures"`
	LastChangedAt       string `json:"last_changed_at,omitempty"`
	LastError           string `json:"last_error,omitempty"`
}

func main() {
	sdk.Run(runProbe)
}

func runProbe(ctx context.Context, in *sdk.Input, log *sdk.Logger) error {
	targetURL := strings.TrimSpace(in.GetString("url", ""))
	if targetURL == "" {
		return fmt.Errorf("缺少必填参数 url")
	}

	method := strings.ToUpper(in.GetString("method", http.MethodGet))
	expectStatus := in.GetInt("expect_status", http.StatusOK)
	keyword := in.GetString("keyword", "")
	timeoutSec := in.GetInt("timeout_sec", 10)
	if timeoutSec <= 0 {
		timeoutSec = 10
	}

	authHeader := in.GetSecret("auth_header", "")
	webhookURL := in.GetSecret("webhook_url", "")

	latencyMs, probeErr := executeProbe(ctx, targetURL, method, expectStatus, keyword, authHeader, time.Duration(timeoutSec)*time.Second)

	prev := loadState(in, log)
	nowStr := time.Now().UTC().Format(time.RFC3339)

	currentStatus := "up"
	errMsg := ""
	if probeErr != nil {
		currentStatus = "down"
		errMsg = probeErr.Error()
	}

	stateChanged := prev.LastStatus != "" && prev.LastStatus != currentStatus
	firstFailure := prev.LastStatus == "" && currentStatus == "down"

	next := probeState{
		LastStatus:    currentStatus,
		LastChangedAt: prev.LastChangedAt,
		LastError:     errMsg,
	}
	if currentStatus == "down" {
		next.ConsecutiveFailures = prev.ConsecutiveFailures + 1
	}
	if stateChanged || next.LastChangedAt == "" {
		next.LastChangedAt = nowStr
	}

	saveState(in, log, next)

	if (stateChanged || firstFailure) && webhookURL != "" {
		event := "service_down"
		if currentStatus == "up" {
			event = "service_recovered"
		}
		if err := notifyStatusChange(ctx, webhookURL, event, targetURL, latencyMs, next); err != nil {
			log.Warn("发送状态变更 Webhook 失败", sdk.F("error", err.Error()))
		} else {
			log.Info("已发送状态变更 Webhook", sdk.F("event", event))
		}
	}

	if probeErr != nil {
		log.Error("拨测失败",
			sdk.F("url", targetURL),
			sdk.F("latency_ms", latencyMs),
			sdk.F("consecutive_failures", next.ConsecutiveFailures),
			sdk.F("error", errMsg),
		)
		log.Summary(fmt.Sprintf("DOWN (%s, 连续失败 %d 次)", errMsg, next.ConsecutiveFailures),
			sdk.F("status", "down"),
			sdk.F("latency_ms", latencyMs),
		)
		return probeErr
	}

	log.Info("拨测正常",
		sdk.F("url", targetURL),
		sdk.F("latency_ms", latencyMs),
		sdk.F("recovered", stateChanged),
	)
	summary := fmt.Sprintf("UP %d (%dms)", expectStatus, latencyMs)
	if stateChanged {
		summary = fmt.Sprintf("RECOVERED %d (%dms)", expectStatus, latencyMs)
	}
	log.Summary(summary,
		sdk.F("status", "up"),
		sdk.F("latency_ms", latencyMs),
		sdk.F("recovered", stateChanged),
	)
	return nil
}

func executeProbe(ctx context.Context, targetURL, method string, expectStatus int, keyword, authHeader string, timeout time.Duration) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
	if err != nil {
		return 0, fmt.Errorf("构造请求失败: %w", err)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}

	client := sdk.NewHTTPClient(timeout)
	start := time.Now()
	resp, err := client.Do(req)
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		return latencyMs, fmt.Errorf("请求异常: %w", err)
	}
	defer resp.Body.Close()

	// 限制读取前 64KB，兼顾关键词校验与 512MB 低内存安全
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return latencyMs, fmt.Errorf("读取响应体失败: %w", err)
	}

	if resp.StatusCode != expectStatus {
		return latencyMs, fmt.Errorf("状态码不匹配: expect=%d actual=%d", expectStatus, resp.StatusCode)
	}

	if keyword != "" && method != http.MethodHead && !strings.Contains(string(bodyBytes), keyword) {
		return latencyMs, fmt.Errorf("响应体未包含关键词 %q", keyword)
	}
	return latencyMs, nil
}

func loadState(in *sdk.Input, log *sdk.Logger) probeState {
	var st probeState
	if in == nil || in.DataDir == "" {
		return st
	}
	if _, err := in.State().LoadJSON(stateFile, &st); err != nil {
		log.Warn("读取持久化状态失败，将按初始状态处理", sdk.F("error", err.Error()))
		return probeState{}
	}
	return st
}

func saveState(in *sdk.Input, log *sdk.Logger, st probeState) {
	if in == nil || in.DataDir == "" {
		return
	}
	if err := in.State().SaveJSON(stateFile, st); err != nil {
		log.Warn("保存持久化状态失败", sdk.F("error", err.Error()))
	}
}

func notifyStatusChange(ctx context.Context, webhookURL, event, targetURL string, latencyMs int64, st probeState) error {
	payload := map[string]any{
		"plugin":               "http-uptime-probe",
		"event":                event,
		"url":                  targetURL,
		"status":               st.LastStatus,
		"latency_ms":           latencyMs,
		"consecutive_failures": st.ConsecutiveFailures,
		"error":                st.LastError,
		"timestamp":            time.Now().UTC().Format(time.RFC3339),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	client := sdk.NewHTTPClient(10 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8*1024))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook HTTP %d", resp.StatusCode)
	}
	return nil
}
