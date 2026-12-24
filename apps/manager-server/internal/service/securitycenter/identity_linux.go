package securitycenter

import (
	"fmt"
	"os"
	"syscall"
)

// Linux 容器中轮转重命名后按设备号和 inode 继续读取。
func fileIdentity(fi os.FileInfo, name string) string {
	stat := fi.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", stat.Dev, stat.Ino)
}
