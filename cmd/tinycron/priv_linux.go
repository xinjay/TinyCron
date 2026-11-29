//go:build linux

package main

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// checkDataDirOwnership 防止在降权部署环境下误以 root 身份执行 CLI 运维命令导致 DB/密钥属主变为 root。
func checkDataDirOwnership(dataDir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	info, err := os.Stat(dataDir)
	if err != nil {
		return nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return nil
	}
	ownerName := strconv.FormatUint(uint64(st.Uid), 10)
	if u, err := user.LookupId(ownerName); err == nil && u.Username != "" {
		ownerName = u.Username
	}
	return fmt.Errorf("检测到数据目录 %s 属于低权限用户 %s (uid=%d)，直接以 root 运行会破坏文件属主；请改用: su -s /bin/sh %s -c '<原命令>'", dataDir, ownerName, st.Uid, ownerName)
}
