package scheduler

import "sync"

// LogBroadcaster 管理正在运行任务的 SSE 实时日志订阅者。
type LogBroadcaster struct {
	mu   sync.RWMutex
	subs map[string]map[chan string]struct{}
}

func NewLogBroadcaster() *LogBroadcaster {
	return &LogBroadcaster{
		subs: make(map[string]map[chan string]struct{}),
	}
}

// Subscribe 订阅指定 runID 的实时日志行，返回消息通道与取消订阅函数。
func (b *LogBroadcaster) Subscribe(runID string) (<-chan string, func()) {
	ch := make(chan string, 128)
	b.mu.Lock()
	if b.subs[runID] == nil {
		b.subs[runID] = make(map[chan string]struct{})
	}
	b.subs[runID][ch] = struct{}{}
	b.mu.Unlock()

	cancel := func() {
		b.mu.Lock()
		if m, ok := b.subs[runID]; ok {
			if _, exists := m[ch]; exists {
				delete(m, ch)
				close(ch)
			}
			if len(m) == 0 {
				delete(b.subs, runID)
			}
		}
		b.mu.Unlock()
	}
	return ch, cancel
}

// Publish 向所有正在观察 runID 的客户端广播一行日志（非阻塞，慢客户端自动跳过）。
func (b *LogBroadcaster) Publish(runID, line string) {
	b.mu.RLock()
	m := b.subs[runID]
	for ch := range m {
		select {
		case ch <- line:
		default:
		}
	}
	b.mu.RUnlock()
}

// CloseRun 任务结束时关闭该 runID 下所有 SSE 通道。
func (b *LogBroadcaster) CloseRun(runID string) {
	b.mu.Lock()
	if m, ok := b.subs[runID]; ok {
		for ch := range m {
			close(ch)
		}
		delete(b.subs, runID)
	}
	b.mu.Unlock()
}
