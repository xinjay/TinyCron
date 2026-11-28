package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/tinycron/tinycron/internal/crypto"
	"github.com/tinycron/tinycron/internal/storage"
)

// Event 表示触发告警通知的事件载荷。
type Event struct {
	Type      string `json:"type"` // task_failed | task_timeout | oom_rejected | test
	TaskID    string `json:"task_id,omitempty"`
	TaskName  string `json:"task_name,omitempty"`
	RunID     string `json:"run_id,omitempty"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
}

// Dispatcher 使用有界异步队列发送通知，避免外部网络阻塞调度器。
type Dispatcher struct {
	store     *storage.Store
	masterKey []byte
	client    *http.Client
	ch        chan Event
	wg        sync.WaitGroup
	stopOnce  sync.Once
}

// NewDispatcher 创建异步通知分发器。
func NewDispatcher(store *storage.Store, masterKey []byte) *Dispatcher {
	d := &Dispatcher{
		store:     store,
		masterKey: masterKey,
		client:    &http.Client{Timeout: 10 * time.Second},
		ch:        make(chan Event, 64),
	}
	d.wg.Add(1)
	go d.loop()
	return d
}

// Enqueue 非阻塞投递告警事件（队列满时丢弃并记录日志）。
func (d *Dispatcher) Enqueue(ev Event) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	select {
	case d.ch <- ev:
	default:
		slog.Warn("通知队列已满，丢弃告警事件", "type", ev.Type, "task_id", ev.TaskID)
	}
}

// Close 停止分发器并等待已入队事件处理完毕。
func (d *Dispatcher) Close() {
	d.stopOnce.Do(func() {
		close(d.ch)
		d.wg.Wait()
	})
}

func (d *Dispatcher) loop() {
	defer d.wg.Done()
	for ev := range d.ch {
		d.dispatchEvent(ev)
	}
}

func (d *Dispatcher) dispatchEvent(ev Event) {
	channels, err := d.store.ListNotifyChannels()
	if err != nil {
		slog.Error("读取通知渠道失败", "error", err)
		return
	}
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		if !matchEvent(ch.EventsJSON, ev.Type) {
			continue
		}
		cfgBytes, err := crypto.DecryptGCM(d.masterKey, ch.ConfigEnc)
		if err != nil {
			slog.Error("解密通知渠道配置失败", "channel_id", ch.ID, "error", err)
			continue
		}
		var cfg map[string]string
		if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
			slog.Error("解析通知渠道配置失败", "channel_id", ch.ID, "error", err)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := d.SendDirect(ctx, ch.Type, cfg, ev); err != nil {
			slog.Error("发送通知失败", "channel", ch.Name, "type", ch.Type, "error", err)
		}
		cancel()
	}
}

func matchEvent(eventsJSON, evType string) bool {
	if evType == "test" {
		return true
	}
	var events []string
	if err := json.Unmarshal([]byte(eventsJSON), &events); err != nil || len(events) == 0 {
		return true
	}
	for _, e := range events {
		if e == evType || e == "*" {
			return true
		}
	}
	return false
}

// SendDirect 直接同步向指定渠道配置发送一条通知（也用于后台测试按钮）。
func (d *Dispatcher) SendDirect(ctx context.Context, chType string, cfg map[string]string, ev Event) error {
	switch chType {
	case "webhook":
		return d.sendWebhook(ctx, cfg, ev)
	case "telegram":
		return d.sendTelegram(ctx, cfg, ev)
	case "bark":
		return d.sendBark(ctx, cfg, ev)
	default:
		return fmt.Errorf("不支持的通知渠道类型: %s", chType)
	}
}

func (d *Dispatcher) sendWebhook(ctx context.Context, cfg map[string]string, ev Event) error {
	targetURL := strings.TrimSpace(cfg["url"])
	if targetURL == "" {
		return fmt.Errorf("webhook 缺少 url")
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if secret := cfg["secret"]; secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write(payload)
		req.Header.Set("X-TinyCron-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	return d.doRequest(req)
}

func (d *Dispatcher) sendTelegram(ctx context.Context, cfg map[string]string, ev Event) error {
	token := strings.TrimSpace(cfg["bot_token"])
	chatID := strings.TrimSpace(cfg["chat_id"])
	if token == "" || chatID == "" {
		return fmt.Errorf("telegram 缺少 bot_token 或 chat_id")
	}
	apiBase := strings.TrimRight(strings.TrimSpace(cfg["api_base"]), "/")
	if apiBase == "" {
		apiBase = "https://api.telegram.org"
	}
	text := fmt.Sprintf("[TinyCron] %s\n%s", ev.Title, ev.Message)
	body, _ := json.Marshal(map[string]string{
		"chat_id": chatID,
		"text":    text,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/bot%s/sendMessage", apiBase, token), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return d.doRequest(req)
}

func (d *Dispatcher) sendBark(ctx context.Context, cfg map[string]string, ev Event) error {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg["url"]), "/")
	if baseURL == "" {
		return fmt.Errorf("bark 缺少推送 url")
	}
	u := fmt.Sprintf("%s/%s/%s", baseURL, url.PathEscape(ev.Title), url.PathEscape(ev.Message))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	return d.doRequest(req)
}

func (d *Dispatcher) doRequest(req *http.Request) error {
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("通知接口返回 HTTP %d", resp.StatusCode)
	}
	return nil
}
