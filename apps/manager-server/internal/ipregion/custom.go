package ipregion

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lionsoul2014/ip2region/binding/golang/service"
	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
)

// MaxUploadSize 仅限制手动上传，官方仓库仍沿用独立的下载限制。
const MaxUploadSize = 512 << 20

var (
	ErrDatabase = errors.New("invalid XDB or address family")
	ErrFormat   = errors.New("incompatible region format")
	ErrInput    = errors.New("invalid IP database request")
	ErrActive   = errors.New("database is in use")
	ErrTooLarge = errors.New("XDB too large")
)

// 只有服务端生成的文件标识可用于读写，原始名称仅供展示。
type databaseFile struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Layout
	Sample   string `json:"sample,omitempty"`
	Origin   string `json:"origin,omitempty"`
	ID       string `json:"id,omitempty"`
	Checksum string `json:"checksum,omitempty"`
}

// 校验持久化文件名，避免配置文件中的路径被用于打开或删除任意文件。
func validID(id string) bool {
	n, ok := strings.CutPrefix(id, "custom-")
	n, suffix := strings.CutSuffix(n, ".xdb")
	return ok && suffix && n != "" && strings.Trim(n, "0123456789") == ""
}

// 先由 SDK 检查版本、协议和索引，再检查向量指针并从有覆盖的网段试读。
// 稀疏库可能不包含常用测试 IP，因此同时尝试向量指向的实际起始地址。
func openSingle(path string, i int, layout Layout) (*Resolver, error) {
	var configs [2]*service.Config
	create := service.NewV4Config
	if i == 1 {
		create = service.NewV6Config
	}
	cfg, err := create(service.VIndexCache, path, 2)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDatabase, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	version, index := cfg.IPVersion(), cfg.VIndex()
	var first int64
	for len(index) > 0 {
		start := int64(binary.LittleEndian.Uint32(index))
		end := int64(binary.LittleEndian.Uint32(index[4:]))
		index = index[xdb.VectorIndexSize:]
		if start == 0 && end == 0 {
			continue
		}
		step := int64(version.SegmentIndexSize)
		// 官方库最后一个向量的结束指针可指向文件末尾，起点仍须包含完整索引记录。
		endMarker := len(index) == 0 && end == info.Size()
		if start < xdb.XdbBufferMinBytes || start+step > info.Size() || end < start ||
			(!endMarker && end+step > info.Size()) || (end-start)%step != 0 {
			return nil, ErrDatabase
		}
		if first == 0 {
			first = start
		}
	}
	if first == 0 {
		return nil, ErrDatabase
	}
	ip := make([]byte, version.Bytes)
	if _, err := f.ReadAt(ip, first); err != nil {
		return nil, ErrDatabase
	}
	if i == 0 {
		binary.BigEndian.PutUint32(ip, binary.LittleEndian.Uint32(ip))
	}
	configs[i] = cfg
	r, err := newResolver(configs[0], configs[1], layout, nil)
	if err != nil {
		return nil, err
	}
	probes := [2][]string{{"113.92.157.29", "8.8.8.8"}, {"240e:3b7:3272:d8d0:db09:c067:8d59:539e", "2001:4860:4860::8888"}}
	for _, address := range append(probes[i], xdb.IP2String(ip)) {
		raw, err := r.db.Search(address)
		if err != nil || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
			r.Close()
			return nil, ErrDatabase
		}
		if raw == "" {
			continue
		}
		// 五至八段只按列数推荐预设，用户仍可根据样本改用自定义映射。
		count := strings.Count(raw, "|") + 1
		r.sample = raw
		if count >= 2 && layout.Format == "" {
			switch count {
			case 5:
				r.layout.Format = standard
			case 6:
				r.layout.Format = extended
			case 7:
				r.layout.Format = asn7
			case 8:
				r.layout.Format = asn8
			default:
				r.layout.Format = "mapped"
			}
			return r, nil
		}
		if count >= 2 && layout.valid(count) {
			return r, nil
		}
		r.Close()
		return nil, ErrFormat
	}
	r.Close()
	return nil, ErrDatabase
}

// 上传文件采用独立名称，校验和配置落盘成功前不动现有查询器或旧文件。
func (m *Manager) Upload(ctx context.Context, family, revision, name string, body io.Reader) error {
	if !m.op.TryLock() {
		return ErrBusy
	}
	defer m.op.Unlock()
	i, err := m.checkRevision(family, revision)
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Ext(name), ".xdb") || len(name) > 255 || strings.ContainsAny(name, "/\\\x00") || !utf8.ValidString(name) {
		return ErrInput
	}
	if err := os.MkdirAll(m.root, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(m.root, "custom-*.xdb")
	if err != nil {
		return err
	}
	id := filepath.Base(f.Name())
	defer func() {
		if c := m.choices[i].Custom; c == nil || c.ID != id {
			m.removeCustom(id)
		}
	}()
	hash := sha256.New()
	// 接收耗时包含流式写入和摘要计算，单独记录文件同步与后续校验、保存的耗时。
	started := time.Now()
	n, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(body, MaxUploadSize+1))
	received := time.Now()
	if n > MaxUploadSize {
		err = ErrTooLarge
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	closed := time.Now()
	defer func() {
		log.Printf("ip2region upload family=%s bytes=%d receive=%s sync_close=%s validate_save=%s",
			family, n, received.Sub(started), closed.Sub(received), time.Since(closed))
	}()
	if err != nil {
		return err
	}
	r, err := openSingle(f.Name(), i, Layout{})
	if err != nil {
		return err
	}
	r.Close()
	next := m.choices[i]
	next.Custom = &databaseFile{Name: name, ID: id, Size: n, Layout: r.layout, Sample: r.sample, Checksum: hex.EncodeToString(hash.Sum(nil))}
	return m.save(ctx, i, next, m.override[i])
}

// TestIP 按地址选择协议。官方库和生效的自定义库使用各自的查询器，待应用配置仅临时试读。
func (m *Manager) TestIP(ip, family, revision, target string, layout Layout) (Preview, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || addr.Zone() != "" {
		return Preview{}, ErrInput
	}
	addr = addr.Unmap()
	i := familyIndex(addr)
	if !m.op.TryLock() {
		return Preview{}, ErrBusy
	}
	defer m.op.Unlock()
	if target == "" && family == "" && revision == "" {
		target = m.choices[i].Source
	} else if family != families[i] {
		return Preview{}, ErrInput
	} else if _, err := m.checkRevision(family, revision); err != nil {
		return Preview{}, err
	}
	p := Preview{IP: addr.String(), Family: families[i], Source: target}
	var r *Resolver
	switch target {
	case "official":
		r = m.active
	case "custom":
		r = m.override[i]
	case "candidate":
		file := m.choices[i].Custom
		if file == nil || layout.Format == "" {
			return Preview{}, ErrInput
		}
		// 映射为空时仅预览原始值，正式应用仍须通过 openCustom 的完整校验。
		rawOnly := layout.Format == "mapped" && len(layout.Mapping) == 0
		if rawOnly {
			layout = Layout{}
		}
		r, err = openSingle(filepath.Join(m.root, file.ID), i, layout)
		if err != nil {
			return Preview{}, err
		}
		defer r.Close()
		if rawOnly {
			r.layout = Layout{Format: "mapped"}
		}
		p.Source = "custom"
	default:
		return Preview{}, ErrInput
	}
	if local(addr) {
		p.Region = "local"
		p.Source = "local"
		return p, nil
	}
	if r == nil || !r.loaded[i] {
		return Preview{}, ErrDatabase
	}
	p.Format = r.layout.Format
	if addr.IsGlobalUnicast() {
		p.Raw, err = r.db.Search(addr.AsSlice())
		if err != nil {
			return Preview{}, err
		}
		// 未选择映射列时只返回原始值，其他预览明确报告与实际记录不兼容的格式。
		if r.layout.Format == "mapped" && len(r.layout.Mapping) == 0 {
			return p, nil
		}
		record, err := r.layout.parseRecord(p.Raw)
		if err != nil {
			return Preview{}, err
		}
		p.Result = record.Result
	}
	return p, nil
}

type Preview struct {
	Result
	IP     string `json:"ip"`
	Family string `json:"family"`
	Source string `json:"source"`
	Format string `json:"format"`
	Raw    string `json:"raw"`
}
