//go:build linux

package scheduler

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// MemStats 描述宿主机内存水位（MB）。
type MemStats struct {
	TotalMB     int `json:"total_mb"`
	AvailableMB int `json:"available_mb"`
}

// ReadMemStats 从 /proc/meminfo 读取实时内存水位（兼容 CentOS 7 3.10 内核）。
func ReadMemStats() (MemStats, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return MemStats{}, err
	}
	defer f.Close()

	var totalKB, availKB, freeKB, buffersKB, cachedKB int64
	hasAvail := false

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB = val
		case "MemAvailable:":
			availKB = val
			hasAvail = true
		case "MemFree:":
			freeKB = val
		case "Buffers:":
			buffersKB = val
		case "Cached:":
			cachedKB = val
		}
	}
	if !hasAvail {
		availKB = freeKB + buffersKB + cachedKB
	}
	return MemStats{
		TotalMB:     int(totalKB / 1024),
		AvailableMB: int(availKB / 1024),
	}, nil
}
