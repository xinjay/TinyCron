package scheduler

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/robfig/cron/v3"
	"github.com/xinjay/TinyCron/internal/config"
	"github.com/xinjay/TinyCron/internal/crypto"
	"github.com/xinjay/TinyCron/internal/notify"
	"github.com/xinjay/TinyCron/internal/storage"
)

const exitCodeSkipped = 78

var cronParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)

// ValidateCron 验证 Cron 表达式（支持标准 5 段与 @every/@hourly 等描述符）。
func ValidateCron(expr string) error {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil
	}
	_, err := cronParser.Parse(expr)
	return err
}

// Engine 统一管理 Cron 定时触发、并发排队、内存熔断与子进程生命周期。
type Engine struct {
	cfg        *config.Config
	store      *storage.Store
	masterKey  []byte
	notifier   *notify.Dispatcher
	broadcaster *LogBroadcaster
	memChecker func() (MemStats, error)

	cron *cron.Cron

	mu                sync.Mutex
	cond              *sync.Cond
	runningGlobal     int
	maxConcurrent     int
	alertMemMB        int
	activeTaskCancels map[string]map[string]context.CancelFunc // taskID -> (runID -> cancel)
	activeRunCancels  map[string]context.CancelFunc            // runID -> cancel
	taskLockMap       map[string]*sync.Mutex                   // 保证同任务串行写 TC_DATA_DIR
	cronEntries       map[string]cron.EntryID

	stopOnce sync.Once
	rootCtx  context.Context
	rootStop context.CancelFunc
	wg       sync.WaitGroup
}

// NewEngine 创建调度引擎实例。
func NewEngine(cfg *config.Config, store *storage.Store, masterKey []byte, notifier *notify.Dispatcher) *Engine {
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		cfg:              cfg,
		store:            store,
		masterKey:        masterKey,
		notifier:         notifier,
		broadcaster:      NewLogBroadcaster(),
		memChecker:       ReadMemStats,
		cron:             cron.New(cron.WithParser(cronParser)),
		maxConcurrent:     cfg.Scheduler.MaxConcurrent,
		alertMemMB:        cfg.Scheduler.AlertMemThresholdMB,
		activeTaskCancels: make(map[string]map[string]context.CancelFunc),
		activeRunCancels:  make(map[string]context.CancelFunc),
		taskLockMap:      make(map[string]*sync.Mutex),
		cronEntries:      make(map[string]cron.EntryID),
		rootCtx:          ctx,
		rootStop:         cancel,
	}
	e.cond = sync.NewCond(&e.mu)
	return e
}

// Broadcaster 返回 SSE 日志订阅中心。
func (e *Engine) Broadcaster() *LogBroadcaster {
	return e.broadcaster
}

// Start 启动 Cron 引擎与后台日常维护协程（Session/日志清理）。
func (e *Engine) Start() error {
	if recovered, err := e.store.RecoverOrphanedRuns(); err != nil {
		return err
	} else if recovered > 0 {
		slog.Info("已清理上次异常中断遗留的运行记录", "count", recovered)
	}

	e.applyDynamicSettings()
	if err := e.ReloadTasks(); err != nil {
		return err
	}
	e.cron.Start()

	e.wg.Add(1)
	go e.housekeepingLoop()
	return nil
}

// Stop 优雅关闭调度引擎，终止运行中任务并等待子协程退出。
func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		ctx := e.cron.Stop()
		<-ctx.Done()
		e.rootStop()

		e.mu.Lock()
		for _, cancel := range e.activeRunCancels {
			cancel()
		}
		e.cond.Broadcast()
		e.mu.Unlock()

		e.wg.Wait()
	})
}

func (e *Engine) applyDynamicSettings() {
	settings, err := e.store.GetAllSettings()
	if err != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if v, ok := settings["max_concurrent"]; ok {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n > 0 {
			e.maxConcurrent = n
		}
	}
	if v, ok := settings["alert_mem_threshold_mb"]; ok {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n >= 0 {
			e.alertMemMB = n
		}
	}
	e.cond.Broadcast()
}

// UpdateRuntimeLimits 动态更新并发上限与内存熔断阈值。
func (e *Engine) UpdateRuntimeLimits(maxConcurrent, alertMemMB int) {
	e.mu.Lock()
	if maxConcurrent > 0 {
		e.maxConcurrent = maxConcurrent
	}
	if alertMemMB >= 0 {
		e.alertMemMB = alertMemMB
	}
	e.cond.Broadcast()
	e.mu.Unlock()
}

// RuntimeStats 返回当前运行队列与配置快照。
func (e *Engine) RuntimeStats() (running int, maxConcurrent int, alertMemMB int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.runningGlobal, e.maxConcurrent, e.alertMemMB
}

// ReloadTasks 从数据库重载所有启用任务的 Cron 计划。
func (e *Engine) ReloadTasks() error {
	tasks, err := e.store.ListTasks()
	if err != nil {
		return err
	}

	e.mu.Lock()
	for _, entryID := range e.cronEntries {
		e.cron.Remove(entryID)
	}
	e.cronEntries = make(map[string]cron.EntryID)
	e.mu.Unlock()

	for _, t := range tasks {
		task := t
		if !task.Enabled || strings.TrimSpace(task.CronExpr) == "" {
			_ = e.store.UpdateTaskNextRun(task.ID, nil)
			continue
		}
		id, err := e.cron.AddFunc(task.CronExpr, func() {
			_, _ = e.TriggerTask(task.ID, "cron", nil)
			e.mu.Lock()
			eid := e.cronEntries[task.ID]
			e.mu.Unlock()
			if eid != 0 {
				if next := e.cron.Entry(eid).Next; !next.IsZero() {
					ms := next.UnixMilli()
					_ = e.store.UpdateTaskNextRun(task.ID, &ms)
				}
			}
		})
		if err != nil {
			slog.Error("注册任务 Cron 失败", "task_id", task.ID, "cron", task.CronExpr, "error", err)
			continue
		}
		e.mu.Lock()
		e.cronEntries[task.ID] = id
		e.mu.Unlock()

		entry := e.cron.Entry(id)
		if !entry.Next.IsZero() {
			nextMs := entry.Next.UnixMilli()
			_ = e.store.UpdateTaskNextRun(task.ID, &nextMs)
		}
	}
	return nil
}

// TriggerTask 触发指定任务执行，返回 run_id（若因 skip 策略被跳过同样记录并归档）。
func (e *Engine) TriggerTask(taskID, triggerType string, overrideConfig map[string]any) (string, error) {
	task, err := e.store.GetTask(taskID)
	if err != nil {
		return "", err
	}
	plug, err := e.store.GetPlugin(task.PluginID)
	if err != nil {
		return "", err
	}
	if !plug.Enabled {
		return "", fmt.Errorf("所属插件 %s 已被禁用", plug.ID)
	}
	if triggerType == "cron" && !task.Enabled {
		return "", fmt.Errorf("任务 %s 已禁用", task.ID)
	}

	runID := newID("run")

	runCtx, runCancel := context.WithCancel(e.rootCtx)

	e.mu.Lock()
	existing := e.activeTaskCancels[task.ID]
	if len(existing) > 0 {
		switch task.OverlapPolicy {
		case "skip":
			e.mu.Unlock()
			runCancel()
			now := time.Now().UnixMilli()
			_ = e.store.CreateTaskRun(&storage.TaskRun{
				ID:          runID,
				TaskID:      task.ID,
				PluginID:    task.PluginID,
				TriggerType: triggerType,
				Status:      "skipped",
				Attempt:     1,
				Summary:     "上一轮仍在运行或待重试，按 skip 策略跳过",
				StartedAt:   now,
				FinishedAt:  &now,
			})
			return runID, nil
		case "replace":
			for _, prevCancel := range existing {
				prevCancel()
			}
		}
	}
	e.registerRunLocked(task.ID, runID, runCancel)
	e.mu.Unlock()

	if err := e.store.CreateTaskRun(&storage.TaskRun{
		ID:          runID,
		TaskID:      task.ID,
		PluginID:    task.PluginID,
		TriggerType: triggerType,
		Status:      "queued",
		Attempt:     1,
		LogPath:     e.store.RunLogPath(task.ID, runID),
		StartedAt:   time.Now().UnixMilli(),
	}); err != nil {
		runCancel()
		e.mu.Lock()
		e.unregisterRunLocked(task.ID, runID)
		e.mu.Unlock()
		return "", err
	}

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.executeWithRetry(runCtx, runCancel, task, plug, runID, triggerType, overrideConfig)
	}()

	return runID, nil
}

func (e *Engine) registerRunLocked(taskID, runID string, cancel context.CancelFunc) {
	e.activeRunCancels[runID] = cancel
	if e.activeTaskCancels[taskID] == nil {
		e.activeTaskCancels[taskID] = make(map[string]context.CancelFunc)
	}
	e.activeTaskCancels[taskID][runID] = cancel
}

func (e *Engine) unregisterRunLocked(taskID, runID string) {
	delete(e.activeRunCancels, runID)
	if m, ok := e.activeTaskCancels[taskID]; ok {
		delete(m, runID)
		if len(m) == 0 {
			delete(e.activeTaskCancels, taskID)
		}
	}
}

// CancelRun 取消正在排队、运行或等待重试中的任务实例。
func (e *Engine) CancelRun(runID string) bool {
	e.mu.Lock()
	cancel, ok := e.activeRunCancels[runID]
	e.mu.Unlock()
	if ok {
		cancel()
		return true
	}
	return false
}

// CancelTask 取消指定任务当前关联的所有运行/排队/待重试实例（用于删除任务前清理）。
func (e *Engine) CancelTask(taskID string) bool {
	e.mu.Lock()
	m := e.activeTaskCancels[taskID]
	cancels := make([]context.CancelFunc, 0, len(m))
	for _, c := range m {
		cancels = append(cancels, c)
	}
	delete(e.taskLockMap, taskID)
	e.mu.Unlock()

	for _, c := range cancels {
		c()
	}
	return len(cancels) > 0
}

func (e *Engine) getTaskLock(taskID string) *sync.Mutex {
	e.mu.Lock()
	defer e.mu.Unlock()
	lk, ok := e.taskLockMap[taskID]
	if !ok {
		lk = &sync.Mutex{}
		e.taskLockMap[taskID] = lk
	}
	return lk
}

func (e *Engine) acquireSlot(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	stopWake := context.AfterFunc(ctx, func() {
		e.mu.Lock()
		e.cond.Broadcast()
		e.mu.Unlock()
	})
	defer stopWake()

	for e.runningGlobal >= e.maxConcurrent {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		e.cond.Wait()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	e.runningGlobal++
	return nil
}

func (e *Engine) releaseSlot() {
	e.mu.Lock()
	if e.runningGlobal > 0 {
		e.runningGlobal--
	}
	e.cond.Broadcast()
	e.mu.Unlock()
}

func (e *Engine) executeWithRetry(runCtx context.Context, runCancel context.CancelFunc, task *storage.TaskRecord, plug *storage.PluginRecord, initialRunID, triggerType string, overrideConfig map[string]any) {
	curRunID := initialRunID
	curTrigger := triggerType

	defer func() {
		runCancel()
		e.mu.Lock()
		e.unregisterRunLocked(task.ID, curRunID)
		e.mu.Unlock()
	}()

	for attempt := 1; ; attempt++ {
		// 按任务加锁确保 queue/replace 模式下不会同一任务并发写 TC_DATA_DIR
		taskMu := e.getTaskLock(task.ID)
		taskMu.Lock()

		if runCtx.Err() != nil {
			taskMu.Unlock()
			now := time.Now().UnixMilli()
			_ = e.store.UpdateTaskRunResult(&storage.TaskRun{
				ID:         curRunID,
				Status:     "canceled",
				FinishedAt: &now,
				ErrorMsg:   "排队阶段被取消",
			})
			e.broadcaster.CloseRun(curRunID)
			return
		}

		if err := e.acquireSlot(runCtx); err != nil {
			taskMu.Unlock()
			now := time.Now().UnixMilli()
			_ = e.store.UpdateTaskRunResult(&storage.TaskRun{
				ID:         curRunID,
				Status:     "canceled",
				FinishedAt: &now,
				ErrorMsg:   "排队阶段被取消",
			})
			e.broadcaster.CloseRun(curRunID)
			return
		}

		status := e.runOnce(runCtx, task, plug, curRunID, curTrigger, overrideConfig)
		e.releaseSlot()
		taskMu.Unlock()
		e.broadcaster.CloseRun(curRunID)

		canRetry := (status == "failed" || status == "timeout") && attempt <= task.MaxRetries && runCtx.Err() == nil
		if !canRetry {
			if (status == "failed" || status == "timeout") && e.notifier != nil {
				evType := "task_failed"
				if status == "timeout" {
					evType = "task_timeout"
				}
				e.notifier.Enqueue(notify.Event{
					Type:     evType,
					TaskID:   task.ID,
					TaskName: task.Name,
					RunID:    curRunID,
					Title:    fmt.Sprintf("任务执行%s: %s", map[string]string{"failed": "失败", "timeout": "超时"}[status], task.Name),
					Message:  fmt.Sprintf("TaskID=%s RunID=%s 状态=%s", task.ID, curRunID, status),
				})
			}
			return
		}

		delay := time.Duration(task.RetryDelaySec) * time.Second
		if delay <= 0 {
			delay = 5 * time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-runCtx.Done():
			timer.Stop()
			return
		}

		nextRunID := newID("run")
		e.mu.Lock()
		e.unregisterRunLocked(task.ID, curRunID)
		e.registerRunLocked(task.ID, nextRunID, runCancel)
		e.mu.Unlock()

		curRunID = nextRunID
		curTrigger = "retry"

		if err := e.store.CreateTaskRun(&storage.TaskRun{
			ID:          curRunID,
			TaskID:      task.ID,
			PluginID:    task.PluginID,
			TriggerType: "retry",
			Status:      "queued",
			Attempt:     attempt + 1,
			LogPath:     e.store.RunLogPath(task.ID, curRunID),
			StartedAt:   time.Now().UnixMilli(),
		}); err != nil {
			return
		}
	}
}

func (e *Engine) runOnce(runCtx context.Context, task *storage.TaskRecord, plug *storage.PluginRecord, runID, triggerType string, overrideConfig map[string]any) string {
	logPath := e.store.RunLogPath(task.ID, runID)
	startedAt := time.Now()

	// 1. 内存水位熔断检查
	e.mu.Lock()
	memThreshold := e.alertMemMB
	e.mu.Unlock()

	if memThreshold > 0 {
		if stats, err := e.memChecker(); err == nil && stats.AvailableMB < memThreshold {
			now := time.Now().UnixMilli()
			msg := fmt.Sprintf("宿主机可用内存仅剩 %dMB，低于安全阈值 %dMB，已熔断拒绝执行", stats.AvailableMB, memThreshold)
			_ = e.store.UpdateTaskRunResult(&storage.TaskRun{
				ID:         runID,
				Status:     "rejected_oom",
				LogPath:    logPath,
				FinishedAt: &now,
				ErrorMsg:   msg,
			})
			if e.notifier != nil {
				e.notifier.Enqueue(notify.Event{
					Type:     "oom_rejected",
					TaskID:   task.ID,
					TaskName: task.Name,
					RunID:    runID,
					Title:    "低内存保护熔断告警",
					Message:  msg,
				})
			}
			return "rejected_oom"
		}
	}

	// 2. 准备目录与解密参数
	dataDir := filepath.Join(e.cfg.PluginDataDir(), plug.ID, task.ID)
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return e.finishRunWithErr(runID, logPath, startedAt, "failed", nil, 0, false, "", err.Error())
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o750); err != nil {
		return e.finishRunWithErr(runID, logPath, startedAt, "failed", nil, 0, false, "", err.Error())
	}

	cfgMap := map[string]any{}
	if task.ConfigJSON != "" {
		_ = json.Unmarshal([]byte(task.ConfigJSON), &cfgMap)
	}
	for k, v := range overrideConfig {
		cfgMap[k] = v
	}

	secMap := map[string]any{}
	if task.SecretsEnc != "" {
		plain, err := crypto.DecryptGCM(e.masterKey, task.SecretsEnc)
		if err != nil {
			return e.finishRunWithErr(runID, logPath, startedAt, "failed", nil, 0, false, "", "解密任务 Secrets 失败: "+err.Error())
		}
		_ = json.Unmarshal(plain, &secMap)
	}

	stdinPayload, _ := json.Marshal(map[string]any{
		"task_id": task.ID,
		"run_id":  runID,
		"trigger": triggerType,
		"config":  cfgMap,
		"secrets": secMap,
	})

	// 3. 更新为 running 状态
	_ = e.store.UpdateTaskRunResult(&storage.TaskRun{
		ID:      runID,
		Status:  "running",
		LogPath: logPath,
	})

	execPath := resolveExecutablePath(filepath.Join(e.cfg.PluginsDir(), plug.ID), plug.Entrypoint)
	timeoutSec := task.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 60
	}
	execCtx, cancelTimeout := context.WithTimeout(runCtx, time.Duration(timeoutSec)*time.Second)
	defer cancelTimeout()

	var cmd *exec.Cmd
	if plug.RuntimeType == "shell" && runtime.GOOS != "windows" {
		cmd = exec.Command("/bin/sh", execPath)
	} else {
		cmd = exec.Command(execPath)
	}
	configureProcGroup(cmd)
	cmd.Stdin = bytes.NewReader(stdinPayload)
	cmd.Dir = dataDir
	cmd.Env = append(filteredHostEnv(),
		"TC_TASK_ID="+task.ID,
		"TC_RUN_ID="+runID,
		"TC_TRIGGER="+triggerType,
		"TC_DATA_DIR="+dataDir,
		fmt.Sprintf("TC_TIMEOUT_SEC=%d", timeoutSec),
	)

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return e.finishRunWithErr(runID, logPath, startedAt, "failed", nil, 0, false, "", err.Error())
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return e.finishRunWithErr(runID, logPath, startedAt, "failed", nil, 0, false, "", err.Error())
	}

	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return e.finishRunWithErr(runID, logPath, startedAt, "failed", nil, 0, false, "", err.Error())
	}
	defer logFile.Close()

	if err := cmd.Start(); err != nil {
		return e.finishRunWithErr(runID, logPath, startedAt, "failed", nil, 0, false, "", "启动插件进程失败: "+err.Error())
	}

	var logMu sync.Mutex
	var logBytes int64
	var truncated bool
	var summary string
	maxLogBytes := int64(e.cfg.Storage.MaxRunLogBytes)

	writeLine := func(stream, rawLine string) {
		formatted, parsedSummary := normalizeLogLine(stream, rawLine)
		e.broadcaster.Publish(runID, formatted)

		logMu.Lock()
		defer logMu.Unlock()
		if parsedSummary != "" {
			summary = parsedSummary
		}
		if truncated {
			return
		}
		lineLen := int64(len(formatted) + 1)
		if maxLogBytes > 0 && logBytes+lineLen > maxLogBytes {
			truncated = true
			notice, _ := json.Marshal(map[string]any{
				"ts":     time.Now().UTC().Format(time.RFC3339),
				"level":  "warn",
				"stream": "system",
				"msg":    "[TRUNCATED] 日志体积超出单次上限，后续输出已截断",
			})
			_, _ = logFile.Write(append(notice, '\n'))
			return
		}
		_, _ = logFile.WriteString(formatted + "\n")
		logBytes += lineLen
	}

	var pipeWG sync.WaitGroup
	pipeWG.Add(2)
	go func() {
		defer pipeWG.Done()
		drainPipe(stdoutPipe, func(line string) { writeLine("stdout", line) })
	}()
	go func() {
		defer pipeWG.Done()
		drainPipe(stderrPipe, func(line string) { writeLine("stderr", line) })
	}()

	// 监控超时或手动取消，执行优雅终止 + 进程组强杀
	waitDone := make(chan error, 1)
	go func() {
		pipeWG.Wait()
		waitDone <- cmd.Wait()
	}()

	var waitErr error
	timedOut := false
	canceled := false

	select {
	case waitErr = <-waitDone:
	case <-execCtx.Done():
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) && runCtx.Err() == nil {
			timedOut = true
		} else {
			canceled = true
		}
		_ = signalTerminateGroup(cmd)
		grace := time.Duration(e.cfg.Scheduler.GraceKillSec) * time.Second
		select {
		case waitErr = <-waitDone:
		case <-time.After(grace):
			_ = signalKillGroup(cmd)
			waitErr = <-waitDone
		}
	}

	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}

	status := "success"
	errMsg := ""
	switch {
	case timedOut:
		status = "timeout"
		errMsg = fmt.Sprintf("执行超时（>%ds）并已终止进程组", timeoutSec)
	case canceled:
		status = "canceled"
		errMsg = "任务被手动或服务停止取消"
	case exitCode == exitCodeSkipped:
		status = "skipped"
	case waitErr != nil || exitCode != 0:
		status = "failed"
		if waitErr != nil {
			errMsg = waitErr.Error()
		} else {
			errMsg = fmt.Sprintf("进程退出码 %d", exitCode)
		}
	}

	_ = logFile.Close()
	return e.finishRunWithErr(runID, logPath, startedAt, status, &exitCode, logBytes, truncated, summary, errMsg)
}

// filteredHostEnv 剔除 TINYCRON_* 服务端敏感环境变量（如 TINYCRON_MASTER_KEY），防止向子进程泄漏。
func filteredHostEnv() []string {
	raw := os.Environ()
	out := make([]string, 0, len(raw))
	for _, kv := range raw {
		if strings.HasPrefix(kv, "TINYCRON_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func (e *Engine) finishRunWithErr(runID, logPath string, startedAt time.Time, status string, exitCode *int, logBytes int64, truncated bool, summary, errMsg string) string {
	now := time.Now()
	nowMs := now.UnixMilli()
	durMs := now.Sub(startedAt).Milliseconds()
	_ = e.store.UpdateTaskRunResult(&storage.TaskRun{
		ID:         runID,
		Status:     status,
		ExitCode:   exitCode,
		Summary:    summary,
		LogPath:    logPath,
		LogBytes:   logBytes,
		Truncated:  truncated,
		FinishedAt: &nowMs,
		DurationMs: &durMs,
		ErrorMsg:   errMsg,
	})
	return status
}

func resolveExecutablePath(dir, entrypoint string) string {
	p := filepath.Join(dir, filepath.FromSlash(entrypoint))
	if runtime.GOOS == "windows" {
		if _, err := os.Stat(p); err != nil {
			if _, exeErr := os.Stat(p + ".exe"); exeErr == nil {
				return p + ".exe"
			}
		}
	}
	return p
}

func drainPipe(r io.Reader, onLine func(string)) {
	br := bufio.NewReaderSize(r, 16*1024)
	for {
		lineBytes, err := br.ReadBytes('\n')
		if len(lineBytes) > 0 {
			line := strings.TrimRight(string(lineBytes), "\r\n")
			if len(line) > 16*1024 {
				line = line[:16*1024] + "...[LINE_TRUNCATED]"
			}
			onLine(line)
		}
		if err != nil {
			break
		}
	}
}

func normalizeLogLine(stream, rawLine string) (formatted string, summary string) {
	trimmed := strings.TrimSpace(rawLine)
	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil {
			if _, hasMsg := obj["msg"]; hasMsg {
				if s, ok := obj["summary"].(string); ok && s != "" {
					summary = s
				}
				return trimmed, summary
			}
		}
	}
	level := "info"
	if stream == "stderr" {
		level = "error"
	}
	wrapped, _ := json.Marshal(map[string]any{
		"ts":     time.Now().UTC().Format(time.RFC3339),
		"level":  level,
		"stream": stream,
		"msg":    rawLine,
	})
	return string(wrapped), ""
}

func (e *Engine) housekeepingLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			_, _ = e.store.PruneExpiredSessions(time.Now().UnixMilli())
			_, _, _ = e.store.PruneLogs(e.cfg.Storage.LogRetentionDays, e.cfg.Storage.MaxLogTotalMB)
		case <-e.rootCtx.Done():
			return
		}
	}
}

func newID(prefix string) string {
	rnd, _ := crypto.RandomHex(8)
	return fmt.Sprintf("%s_%s", prefix, rnd)
}
