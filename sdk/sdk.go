package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"syscall"
	"time"
)

const (
	// ExitCodeSuccess 表示任务执行成功。
	ExitCodeSuccess = 0
	// ExitCodeFailed 表示任务执行失败。
	ExitCodeFailed = 1
	// ExitCodeSkipped 表示条件不满足，跳过本次执行（不触发告警与重试）。
	ExitCodeSkipped = 78

	maxStdinBytes = 4 * 1024 * 1024 // 4MB 上限，防止异常输入占用过多内存
)

// ErrSkipped 可由插件处理函数返回，用于通知调度器将本次运行标记为 skipped。
var ErrSkipped = errors.New("task skipped")

// Input 封装调度器注入到插件进程的所有运行上下文与参数。
type Input struct {
	TaskID     string         `json:"task_id"`
	RunID      string         `json:"run_id"`
	Trigger    string         `json:"trigger"`
	Config     map[string]any `json:"config"`
	Secrets    map[string]any `json:"secrets"`
	DataDir    string         `json:"-"`
	TimeoutSec int            `json:"-"`
}

// GetString 从 Config 中读取字符串参数，不存在或类型不匹配时返回 fallback。
func (in *Input) GetString(key, fallback string) string {
	return getStringFromMap(in.Config, key, fallback)
}

// GetSecret 从 Secrets 中读取敏感字符串参数，不存在或类型不匹配时返回 fallback。
func (in *Input) GetSecret(key, fallback string) string {
	return getStringFromMap(in.Secrets, key, fallback)
}

// GetInt 从 Config 中读取整数参数，不存在或类型不匹配时返回 fallback。
func (in *Input) GetInt(key string, fallback int) int {
	if in == nil || in.Config == nil {
		return fallback
	}
	v, ok := in.Config[key]
	if !ok || v == nil {
		return fallback
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case string:
		if parsed, err := strconv.Atoi(n); err == nil {
			return parsed
		}
	}
	return fallback
}

// GetBool 从 Config 中读取布尔参数，不存在或类型不匹配时返回 fallback。
func (in *Input) GetBool(key string, fallback bool) bool {
	if in == nil || in.Config == nil {
		return fallback
	}
	v, ok := in.Config[key]
	if !ok || v == nil {
		return fallback
	}
	switch b := v.(type) {
	case bool:
		return b
	case string:
		if parsed, err := strconv.ParseBool(b); err == nil {
			return parsed
		}
	}
	return fallback
}

// State 返回绑定到当前任务隔离目录（TC_DATA_DIR）的轻量状态存储助手。
func (in *Input) State() *StateStore {
	return NewStateStore(in.DataDir)
}

func getStringFromMap(m map[string]any, key, fallback string) string {
	if m == nil {
		return fallback
	}
	v, ok := m[key]
	if !ok || v == nil {
		return fallback
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// Handler 定义插件核心业务处理函数签名。
type Handler func(ctx context.Context, in *Input, log *Logger) error

// Run 是插件的标准生命周期入口：
// 1. 解析环境变量与 stdin JSON 输入；
// 2. 监听 SIGTERM/SIGINT 并结合 TC_TIMEOUT_SEC 构建可控 Context；
// 3. 捕获 panic 并按标准退出码（0 / 78 / 1）退出进程。
func Run(fn Handler) {
	os.Exit(execute(fn, os.Stdin, os.Stdout))
}

func execute(fn Handler, stdin io.Reader, stdout io.Writer) int {
	log := NewLogger(stdout)

	in, err := loadInput(stdin)
	if err != nil {
		log.Error("解析插件输入失败", F("error", err.Error()))
		return ExitCodeFailed
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if in.TimeoutSec > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(in.TimeoutSec)*time.Second)
		defer cancel()
	}

	exitCode := ExitCodeSuccess
	func() {
		defer func() {
			if r := recover(); r != nil {
				log.Error("插件发生未捕获异常",
					F("panic", fmt.Sprint(r)),
					F("stack", string(debug.Stack())),
				)
				exitCode = ExitCodeFailed
			}
		}()

		if err := fn(ctx, in, log); err != nil {
			if errors.Is(err, ErrSkipped) {
				log.Info("任务条件跳过", F("reason", err.Error()))
				exitCode = ExitCodeSkipped
				return
			}
			log.Error("插件执行失败", F("error", err.Error()))
			exitCode = ExitCodeFailed
		}
	}()

	return exitCode
}

func loadInput(stdin io.Reader) (*Input, error) {
	raw, err := io.ReadAll(io.LimitReader(stdin, maxStdinBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	if len(raw) > maxStdinBytes {
		return nil, fmt.Errorf("stdin payload exceeds %d bytes limit", maxStdinBytes)
	}

	in := &Input{
		Config:  map[string]any{},
		Secrets: map[string]any{},
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, in); err != nil {
			return nil, fmt.Errorf("decode stdin json: %w", err)
		}
	}

	if in.TaskID == "" {
		in.TaskID = os.Getenv("TC_TASK_ID")
	}
	if in.RunID == "" {
		in.RunID = os.Getenv("TC_RUN_ID")
	}
	if in.Trigger == "" {
		in.Trigger = os.Getenv("TC_TRIGGER")
	}
	in.DataDir = os.Getenv("TC_DATA_DIR")
	if v := os.Getenv("TC_TIMEOUT_SEC"); v != "" {
		if sec, err := strconv.Atoi(v); err == nil && sec > 0 {
			in.TimeoutSec = sec
		}
	}
	if in.Config == nil {
		in.Config = map[string]any{}
	}
	if in.Secrets == nil {
		in.Secrets = map[string]any{}
	}
	return in, nil
}
