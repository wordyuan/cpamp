package ipregion

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Manager 串行处理手动检查与更新，下载期间继续使用当前查询器。
type Manager struct {
	op         sync.Mutex
	mu         sync.RWMutex
	generation uint64
	display    DisplaySettings // 初始化后由 mu 保护，写操作另由 op 串行化。
	active     *Resolver // 官方库独立更新，自定义库按协议覆盖。

	choices   [2]selection
	fallback  [2]bool
	override  [2]*Resolver
	root      string
	dir       string
	installed bool
	ids       [2]string
	client    *http.Client
}

// NewManager 先恢复官方快照，再独立加载每个协议已保存的数据源。
func NewManager(bundled, dataDir string) *Manager {
	m := &Manager{
		root: filepath.Join(dataDir, "ipregion"),
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
	m.restoreDisplay()
	defer m.restoreChoices()
	if err := m.restore(); err != nil {
		log.Printf("restore ip2region snapshot: %v", err)
	}
	if m.installed || bundled == "" {
		return m
	}
	m.dir = bundled
	var err error
	m.active, err = Open(bundled)
	if err != nil {
		log.Printf("load bundled ip2region databases: %v", err)
	}
	for i, name := range names {
		if m.active != nil && m.active.loaded[i] {
			m.ids[i], err = localID(filepath.Join(bundled, name))
			if err != nil {
				log.Printf("read bundled ip2region identity: %v", err)
			}
		}
	}
	return m
}

// restore 只信任本模块写入的快照目录名，并重新核对两份数据文件。
func (m *Manager) restore() error {
	data, err := os.ReadFile(filepath.Join(m.root, "current"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	dir, version, ok := strings.Cut(string(data), "\n")
	if !ok || !strings.HasPrefix(dir, "snapshot-") || !filepath.IsLocal(dir) || filepath.Base(dir) != dir {
		return errors.New("invalid ip2region snapshot name")
	}
	path := filepath.Join(m.root, dir)
	var ids [2]string
	for i, name := range names {
		ids[i], err = localID(filepath.Join(path, name))
		if err != nil {
			return fmt.Errorf("read installed %s: %w", name, err)
		}
	}
	if ids[0]+"-"+ids[1] != version {
		return errors.New("ip2region snapshot checksum mismatch")
	}
	r, err := Open(path)
	if err != nil {
		if r != nil {
			r.Close()
		}
		return err
	}
	m.active, m.dir, m.ids, m.installed = r, path, ids, true
	return nil
}

// Generation 供汇总缓存识别运行期间的数据源变更，未启用归属地查询时保持为零。
func (m *Manager) Generation() uint64 {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.generation
}

// Lookup 返回完整数据，不受展示设置影响。
func (m *Manager) Lookup(ip string) Result {
	record, _ := m.lookup(ip)
	return record.Result
}

// Locate 统一返回单 IP 展示信息和城市汇总键，两者共用同一次查库。
func (m *Manager) Locate(ip string) (Location, string) {
	record, settings := m.lookup(ip)
	return settings.location(record), record.Region
}

// 读锁覆盖文件访问和设置快照，防止切换时读取已关闭的文件。
func (m *Manager) lookup(ip string) (parsedRegion, DisplaySettings) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		if m != nil {
			return parsedRegion{}, m.Display()
		}
		return parsedRegion{}, defaultDisplay
	}
	addr = addr.Unmap()
	if m == nil {
		return (*Resolver)(nil).lookup(addr), defaultDisplay
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	r := m.override[familyIndex(addr)]
	if r == nil {
		r = m.active
	}
	return r.lookup(addr), m.display
}

// Close 等待正在安装的快照和查询完成后再关闭文件。
func (m *Manager) Close() {
	m.op.Lock()
	defer m.op.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, r := range m.override {
		if r != nil {
			r.Close()
			m.override[i] = nil
		}
	}
	if m.active != nil {
		m.active.Close()
		m.active = nil
	}
}

// install 在独立目录构造完整快照，先试读，再原子替换生效标记和内存查询器。
func (m *Manager) install(ctx context.Context, files snapshot) error {
	if err := os.MkdirAll(m.root, 0700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(m.root, "snapshot-")
	if err != nil {
		return err
	}
	defer func() {
		if m.dir != dir {
			removeSnapshot(dir)
		}
	}()
	for i, file := range files {
		if err := m.stage(ctx, dir, file, m.ids[i]); err != nil {
			return err
		}
	}
	next, err := Open(dir)
	if next != nil {
		defer func() {
			if m.active != next {
				next.Close()
			}
		}()
	}
	if err != nil {
		return err
	}
	for _, ip := range []string{"113.92.157.29", "240e:3b7:3272:d8d0:db09:c067:8d59:539e"} {
		if next.Lookup(ip).Region == "" {
			return errors.New("ip2region database failed lookup validation")
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ids := [2]string{files[0].SHA, files[1].SHA}
	marker := filepath.Join(dir, "ready")
	if err := os.WriteFile(marker, []byte(filepath.Base(dir)+"\n"+ids[0]+"-"+ids[1]), 0600); err != nil {
		return err
	}
	if err := os.Rename(marker, filepath.Join(m.root, "current")); err != nil {
		return err
	}
	m.mu.Lock()
	old, prev, installed := m.active, m.dir, m.installed
	m.active, m.dir, m.ids, m.installed = next, dir, ids, true
	m.generation++
	m.mu.Unlock()
	if old != nil {
		old.Close()
	}
	if installed {
		removeSnapshot(prev)
	}
	return nil
}

// stage 未变化的库从本机复制，变化的库按确定的 Git blob 下载，两者都校验内容。
func (m *Manager) stage(ctx context.Context, dir string, file remoteFile, current string) error {
	var src io.ReadCloser
	var err error
	if current == file.SHA {
		src, err = os.Open(filepath.Join(m.dir, file.Name))
	} else {
		src, err = m.get(ctx, "/git/blobs/"+file.SHA, "application/vnd.github.raw+json")
	}
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(filepath.Join(dir, file.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	id, err := blobID(src, file.Size, dst)
	if err == nil {
		err = dst.Sync()
	}
	if err = errors.Join(err, dst.Close()); err != nil {
		return err
	}
	if id != file.SHA {
		return fmt.Errorf("ip2region checksum mismatch for %s", file.Name)
	}
	return nil
}

// removeSnapshot 仅清理服务创建的文件，不递归删除目录中的其他内容。
func removeSnapshot(dir string) {
	for _, name := range []string{names[0], names[1], "ready", ""} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("remove old ip2region file: %v", err)
		}
	}
}
