package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/xinjay/TinyCron/sdk"
)

type certCheckResult struct {
	Target        string `json:"target"`
	RemainingDays int    `json:"remaining_days,omitempty"`
	NotAfter      string `json:"not_after,omitempty"`
	Issuer        string `json:"issuer,omitempty"`
	Alert         bool   `json:"alert"`
	Error         string `json:"error,omitempty"`
}

func main() {
	sdk.Run(runCheck)
}

func runCheck(ctx context.Context, in *sdk.Input, log *sdk.Logger) error {
	rawDomains := in.GetString("domains", "")
	targets := parseTargets(rawDomains)
	if len(targets) == 0 {
		return fmt.Errorf("缺少有效的目标域名参数 domains")
	}

	warnDays := in.GetInt("warn_days", 14)
	if warnDays < 0 {
		warnDays = 0
	}
	timeoutSec := in.GetInt("timeout_sec", 10)
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	failOnAlert := in.GetBool("fail_on_alert", true)
	webhookURL := in.GetSecret("webhook_url", "")

	now := time.Now()
	perTimeout := time.Duration(timeoutSec) * time.Second

	results := make([]certCheckResult, 0, len(targets))
	alerts := make([]certCheckResult, 0)
	minDays := -1

	for _, target := range targets {
		res := checkTargetCert(ctx, target, warnDays, perTimeout, now, nil)
		results = append(results, res)

		if res.Error != "" {
			alerts = append(alerts, res)
			log.Warn("TLS 证书检查异常", sdk.F("target", res.Target), sdk.F("error", res.Error))
			continue
		}

		if minDays == -1 || res.RemainingDays < minDays {
			minDays = res.RemainingDays
		}

		if res.Alert {
			alerts = append(alerts, res)
			log.Warn("TLS 证书临期或已过期",
				sdk.F("target", res.Target),
				sdk.F("remaining_days", res.RemainingDays),
				sdk.F("not_after", res.NotAfter),
			)
		} else {
			log.Info("TLS 证书正常",
				sdk.F("target", res.Target),
				sdk.F("remaining_days", res.RemainingDays),
				sdk.F("not_after", res.NotAfter),
			)
		}
	}

	if len(alerts) > 0 && webhookURL != "" {
		if err := sendWebhook(ctx, webhookURL, alerts); err != nil {
			log.Warn("发送 Webhook 告警失败", sdk.F("error", err.Error()))
		} else {
			log.Info("已发送 Webhook 告警通知", sdk.F("alert_count", len(alerts)))
		}
	}

	summary := fmt.Sprintf("检查 %d 个域名，正常 %d，告警 %d", len(results), len(results)-len(alerts), len(alerts))
	if minDays >= 0 {
		summary = fmt.Sprintf("%s（最短剩余 %d 天）", summary, minDays)
	}
	log.Summary(summary,
		sdk.F("total", len(results)),
		sdk.F("alerts", len(alerts)),
		sdk.F("min_remaining_days", minDays),
	)

	if len(alerts) > 0 && failOnAlert {
		return fmt.Errorf("发现 %d 个域名证书临期或检测异常", len(alerts))
	}
	return nil
}

// parseTargets 解析换行或逗号分隔的目标域名列表并去重。
func parseTargets(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';' || r == ' ' || r == '\t'
	})
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		p = strings.TrimPrefix(p, "https://")
		p = strings.TrimPrefix(p, "http://")
		if idx := strings.IndexByte(p, '/'); idx >= 0 {
			p = p[:idx]
		}
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

// checkTargetCert 拨号校验单目标 TLS 证书有效期，支持自定义 tls.Config 便于单元测试。
func checkTargetCert(ctx context.Context, target string, warnDays int, timeout time.Duration, now time.Time, tlsCfg *tls.Config) certCheckResult {
	addr := target
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	} else {
		addr = net.JoinHostPort(target, "443")
	}

	cfg := &tls.Config{ServerName: host}
	if tlsCfg != nil {
		cfg = tlsCfg.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    cfg,
	}
	conn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return certCheckResult{Target: target, Alert: true, Error: err.Error()}
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return certCheckResult{Target: target, Alert: true, Error: "非 TLS 连接"}
	}
	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return certCheckResult{Target: target, Alert: true, Error: "对端未返回任何证书"}
	}

	leaf := certs[0]
	remaining := int(leaf.NotAfter.Sub(now).Hours() / 24)
	if leaf.NotAfter.Before(now) {
		remaining = -1
	}

	return certCheckResult{
		Target:        target,
		RemainingDays: remaining,
		NotAfter:      leaf.NotAfter.UTC().Format("2006-01-02 15:04:05Z"),
		Issuer:        leaf.Issuer.CommonName,
		Alert:         remaining <= warnDays,
	}
}

func sendWebhook(ctx context.Context, webhookURL string, alerts []certCheckResult) error {
	payload := map[string]any{
		"plugin":      "ssl-expiry-watch",
		"event":       "ssl_expiry_alert",
		"alert_count": len(alerts),
		"alerts":      alerts,
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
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
