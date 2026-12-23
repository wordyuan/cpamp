package ipregion

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
)

const (
	repoURL     = "https://api.github.com/repos/lionsoul2014/ip2region"
	maxFileSize = 100 << 20
)

var (
	names      = [2]string{"ip2region_v4.xdb", "ip2region_v6.xdb"}
	ErrBusy    = errors.New("IP region operation in progress")
	ErrChanged = errors.New("IP region version changed, check again")
)

type remoteFile struct {
	Name string `json:"name"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}

type snapshot [2]remoteFile

// Plan 只返回变化的协议和实际下载量。Version 用于确认用户看到的版本仍有效。
type Plan struct {
	Version string `json:"version"`
	IPv4    bool   `json:"ipv4"`
	IPv6    bool   `json:"ipv6"`
	Bytes   int64  `json:"bytes"`
}

// Check 只访问官方目录清单，仓库其他文件的提交不会触发下载。
func (m *Manager) Check(ctx context.Context) (Plan, error) {
	if !m.op.TryLock() {
		return Plan{}, ErrBusy
	}
	defer m.op.Unlock()
	_, plan, err := m.inspect(ctx)
	return plan, err
}

// Apply 在下载前重新比对已确认的版本，防止检查之后上游又替换文件。
func (m *Manager) Apply(ctx context.Context, version string) error {
	if !m.op.TryLock() {
		return ErrBusy
	}
	defer m.op.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	files, plan, err := m.inspect(ctx)
	if err != nil {
		return err
	}
	if version != plan.Version {
		return ErrChanged
	}
	if plan.Bytes == 0 {
		return nil
	}
	return m.install(ctx, files)
}

// inspect 仅接受两份已知名称的普通文件，忽略目录中的源码、示例和下载链接。
func (m *Manager) inspect(ctx context.Context) (snapshot, Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var files snapshot
	var plan Plan
	body, err := m.get(ctx, "/contents/data?ref=master", "application/vnd.github+json")
	if err != nil {
		return files, plan, err
	}
	defer body.Close()
	var entries []remoteFile
	data, err := io.ReadAll(io.LimitReader(body, 1<<20))
	if err != nil {
		return files, plan, err
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		return files, plan, err
	}
	for i, name := range names {
		for _, entry := range entries {
			if entry.Name != name {
				continue
			}
			id, err := hex.DecodeString(entry.SHA)
			if entry.Type != "file" || err != nil || len(id) != sha1.Size || entry.Size <= xdb.XdbBufferMinBytes ||
				entry.Size > maxFileSize || files[i].Name != "" {
				return files, plan, fmt.Errorf("invalid ip2region metadata for %s", name)
			}
			files[i] = entry
		}
		if files[i].Name == "" {
			return files, plan, fmt.Errorf("missing ip2region metadata for %s", name)
		}
		if files[i].SHA != m.ids[i] {
			plan.Bytes += files[i].Size
		}
	}
	plan.Version = files[0].SHA + "-" + files[1].SHA
	plan.IPv4 = files[0].SHA != m.ids[0]
	plan.IPv6 = files[1].SHA != m.ids[1]
	return files, plan, nil
}

// get 只请求固定的 GitHub 仓库，不转发面板认证或客户端地址。
func (m *Manager) get(ctx context.Context, path, accept string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, repoURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("ip2region GitHub API: %s", resp.Status)
	}
	return resp.Body, nil
}

// blobID 使用 Git blob 的对象格式，不能直接拿文件 SHA-256 与 GitHub 的 sha 字段比较。
func blobID(src io.Reader, size int64, dst io.Writer) (string, error) {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", size)
	n, err := io.Copy(io.MultiWriter(h, dst), io.LimitReader(src, size+1))
	if err != nil {
		return "", err
	}
	if n != size {
		return "", fmt.Errorf("ip2region file size mismatch: got %d, want %d", n, size)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// localID 只在启动时读取当前库，后续检查复用已验证的标识。
func localID(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return "", err
	}
	return blobID(f, stat.Size(), io.Discard)
}
