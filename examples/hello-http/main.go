package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/tinycron/tinycron/sdk"
)

func main() {
	sdk.Run(func(ctx context.Context, in *sdk.Input, log *sdk.Logger) error {
		targetURL := in.GetString("url", "")
		if targetURL == "" {
			return fmt.Errorf("缺少必填参数 url")
		}
		method := in.GetString("method", http.MethodGet)
		expectStatus := in.GetInt("expect_status", http.StatusOK)
		authHeader := in.GetSecret("auth_header", "")

		req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
		if err != nil {
			return fmt.Errorf("构造请求失败: %w", err)
		}
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}

		client := sdk.NewHTTPClient(15 * time.Second)
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("请求失败: %w", err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))

		latency := time.Since(start).Milliseconds()
		log.Info("收到 HTTP 响应",
			sdk.F("url", targetURL),
			sdk.F("status", resp.StatusCode),
			sdk.F("latency_ms", latency),
		)

		if resp.StatusCode != expectStatus {
			return fmt.Errorf("状态码不匹配: expect=%d actual=%d", expectStatus, resp.StatusCode)
		}

		log.Summary(fmt.Sprintf("HTTP %d (%dms)", resp.StatusCode, latency),
			sdk.F("status", resp.StatusCode),
			sdk.F("latency_ms", latency),
		)
		return nil
	})
}
