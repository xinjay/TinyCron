package sdk

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Field 表示单条结构化日志的附加键值对。
type Field struct {
	Key   string
	Value any
}

// F 构造一个结构化日志附加字段。
func F(key string, value any) Field {
	return Field{Key: key, Value: value}
}

// Logger 提供并发安全的 JSON Lines (JSONL) 日志输出。
type Logger struct {
	mu  sync.Mutex
	out io.Writer
}

// NewLogger 创建输出到指定 Writer 的 JSONL 日志记录器。
func NewLogger(w io.Writer) *Logger {
	return &Logger{out: w}
}

// Info 输出 info 级别日志。
func (l *Logger) Info(msg string, fields ...Field) {
	l.write("info", msg, "", fields...)
}

// Warn 输出 warn 级别日志。
func (l *Logger) Warn(msg string, fields ...Field) {
	l.write("warn", msg, "", fields...)
}

// Error 输出 error 级别日志。
func (l *Logger) Error(msg string, fields ...Field) {
	l.write("error", msg, "", fields...)
}

// Summary 输出携带任务执行摘要的日志，调度器将提取该摘要展示在任务历史中。
func (l *Logger) Summary(summary string, fields ...Field) {
	l.write("info", summary, summary, fields...)
}

func (l *Logger) write(level, msg, summary string, fields ...Field) {
	record := make(map[string]any, len(fields)+4)
	for _, f := range fields {
		if f.Key == "" || f.Key == "ts" || f.Key == "level" || f.Key == "msg" || f.Key == "summary" {
			continue
		}
		record[f.Key] = f.Value
	}
	record["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	record["level"] = level
	record["msg"] = msg
	if summary != "" {
		record["summary"] = summary
	}

	line, err := json.Marshal(record)
	if err != nil {
		return
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.out.Write(line)
}
