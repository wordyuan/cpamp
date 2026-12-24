//go:build !linux

package securitycenter

import "os"

// 非 Linux 开发环境使用文件路径与偏移指纹。
func fileIdentity(_ os.FileInfo, name string) string { return name }
