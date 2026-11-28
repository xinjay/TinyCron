package storage

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// RunLogPath 返回指定任务某次执行的独立日志绝对路径。
func (s *Store) RunLogPath(taskID, runID string) string {
	return filepath.Join(s.logsDir, taskID, runID+".jsonl")
}

// ReadLogLines 流式读取日志文件的行内容（避免大日志一次读爆内存）。
func ReadLogLines(logPath string, tailLines int) ([]string, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)

	var lines []string
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
		if tailLines > 0 && len(lines) > tailLines*2 {
			lines = append([]string(nil), lines[len(lines)-tailLines:]...)
		}
	}
	if err := scanner.Err(); err != nil && err != io.EOF {
		return nil, err
	}
	if tailLines > 0 && len(lines) > tailLines {
		lines = lines[len(lines)-tailLines:]
	}
	return lines, nil
}

// PruneLogs 按保留天数与总磁盘占用上限清理过期运行日志及对应历史记录。
func (s *Store) PruneLogs(retentionDays int, maxTotalMB int) (deletedFiles int, freedBytes int64, err error) {
	type fileEntry struct {
		path    string
		size    int64
		modTime time.Time
	}

	cutoff := time.Now().Add(-time.Duration(retentionDays) * 24 * time.Hour)
	var remaining []fileEntry
	var totalBytes int64

	walkErr := filepath.Walk(s.logsDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		if info.ModTime().Before(cutoff) {
			if rmErr := os.Remove(path); rmErr == nil {
				deletedFiles++
				freedBytes += info.Size()
			}
			return nil
		}
		totalBytes += info.Size()
		remaining = append(remaining, fileEntry{
			path:    path,
			size:    info.Size(),
			modTime: info.ModTime(),
		})
		return nil
	})
	if walkErr != nil {
		return deletedFiles, freedBytes, walkErr
	}

	maxBytes := int64(maxTotalMB) * 1024 * 1024
	if maxBytes > 0 && totalBytes > maxBytes {
		sort.Slice(remaining, func(i, j int) bool {
			return remaining[i].modTime.Before(remaining[j].modTime)
		})
		for _, item := range remaining {
			if totalBytes <= maxBytes {
				break
			}
			if rmErr := os.Remove(item.path); rmErr == nil {
				totalBytes -= item.size
				deletedFiles++
				freedBytes += item.size
			}
		}
	}

	// 同步清理早于保留天数*2 的纯元数据记录，保持 SQLite 小巧
	metaCutoffMs := time.Now().Add(-time.Duration(retentionDays*2) * 24 * time.Hour).UnixMilli()
	_, _ = s.db.Exec(`DELETE FROM task_runs WHERE started_at < ? AND status NOT IN ('queued', 'running')`, metaCutoffMs)

	// 清理变空的任务日志子目录
	if entries, rdErr := os.ReadDir(s.logsDir); rdErr == nil {
		for _, ent := range entries {
			if ent.IsDir() {
				sub := filepath.Join(s.logsDir, ent.Name())
				if subEnts, err := os.ReadDir(sub); err == nil && len(subEnts) == 0 {
					_ = os.Remove(sub)
				}
			}
		}
	}

	return deletedFiles, freedBytes, nil
}
