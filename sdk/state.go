package sdk

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// StateStore 管理当前任务在 TC_DATA_DIR 内的轻量持久化文件状态。
type StateStore struct {
	dir string
}

// NewStateStore 创建一个绑定到指定数据目录的状态存储器。
func NewStateStore(dir string) *StateStore {
	return &StateStore{dir: dir}
}

// ResolvePath 将相对路径安全解析为 TC_DATA_DIR 内的绝对路径，阻止路径穿越。
func (s *StateStore) ResolvePath(rel string) (string, error) {
	if s.dir == "" {
		return "", errors.New("TC_DATA_DIR is not set")
	}
	if rel == "" || filepath.IsAbs(rel) {
		return "", fmt.Errorf("invalid relative path: %q", rel)
	}
	base, err := filepath.Abs(s.dir)
	if err != nil {
		return "", err
	}
	target := filepath.Clean(filepath.Join(base, rel))
	if target != base && !strings.HasPrefix(target, base+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escapes TC_DATA_DIR: %q", rel)
	}
	return target, nil
}

// LoadJSON 读取 TC_DATA_DIR 内的 JSON 状态文件；文件不存在时返回 false, nil。
func (s *StateStore) LoadJSON(rel string, dst any) (bool, error) {
	p, err := s.ResolvePath(rel)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return false, fmt.Errorf("decode state %q: %w", rel, err)
	}
	return true, nil
}

// SaveJSON 以临时文件 + 原子重命名的方式将状态写入 TC_DATA_DIR，避免中途强杀损坏文件。
func (s *StateStore) SaveJSON(rel string, src any) error {
	p, err := s.ResolvePath(rel)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(src, "", "  ")
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-state-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, p); err != nil {
		return err
	}
	cleanup = false
	return nil
}
