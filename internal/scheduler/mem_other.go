//go:build !linux

package scheduler

// MemStats 描述宿主机内存水位（MB）。
type MemStats struct {
	TotalMB     int `json:"total_mb"`
	AvailableMB int `json:"available_mb"`
}

// ReadMemStats 在非 Linux 开发环境返回充足的模拟可用内存，便于本地调试。
func ReadMemStats() (MemStats, error) {
	return MemStats{
		TotalMB:     512,
		AvailableMB: 256,
	}, nil
}
