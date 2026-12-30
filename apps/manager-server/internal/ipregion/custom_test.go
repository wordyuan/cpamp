package ipregion

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
)

// 生成单网段覆盖全地址的 XDB，走真实 SDK 的文件、索引和查询池路径。
func fixtureXDB(v *xdb.Version, raw string) []byte {
	start := xdb.XdbBufferMinBytes + len(raw)
	data := make([]byte, start+v.SegmentIndexSize)
	order := binary.LittleEndian
	order.PutUint16(data, xdb.Structure30)
	order.PutUint16(data[2:], 1)
	order.PutUint32(data[8:], uint32(start))
	order.PutUint32(data[12:], uint32(start))
	order.PutUint16(data[16:], uint16(v.Id))
	order.PutUint16(data[18:], 4)
	for i := xdb.HeaderInfoLength; i < xdb.XdbBufferMinBytes; i += 4 {
		order.PutUint32(data[i:], uint32(start))
	}
	copy(data[xdb.XdbBufferMinBytes:], raw)
	row := data[start:]
	for i := v.Bytes; i < 2*v.Bytes; i++ {
		row[i] = 255
	}
	order.PutUint16(row[2*v.Bytes:], uint16(len(raw)))
	order.PutUint32(row[2*v.Bytes+2:], xdb.XdbBufferMinBytes)
	return data
}

func TestCustomDatabaseLifecycle(t *testing.T) {
	dir, data := t.TempDir(), t.TempDir()
	for i, version := range []*xdb.Version{xdb.IPv4, xdb.IPv6} {
		if err := os.WriteFile(filepath.Join(dir, names[i]), fixtureXDB(version, "中国|广东省|深圳市|电信|CN"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	m := NewManager(dir, data)
	defer func() { m.Close() }()
	current := func(i int) DatabaseStatus {
		t.Helper()
		status, err := m.Status()
		if err != nil {
			t.Fatal(err)
		}
		return status[i]
	}
	const ip = "8.8.8.8"
	const v6 = "2001:4860:4860::8888"
	initial := m.Lookup(ip)
	if initial.Region != "中国 · 广东省 · 深圳市" || m.Lookup(v6) != initial {
		t.Fatal("missing bundled baseline")
	}
	first := current(0)
	const raw = "中国|山东省|济南市|历下区|泉城路街道|联通"
	upload := func(content []byte) error {
		return m.Upload(ctx, "ipv4", current(0).Revision, "vendor.xdb", bytes.NewReader(content))
	}
	if err := upload(fixtureXDB(xdb.IPv4, raw)); err != nil {
		t.Fatal(err)
	}
	staged := current(0)
	if staged.Custom.Format != extended || staged.Source != "official" || m.Lookup(ip) != initial || m.Generation() != 0 {
		t.Fatal("upload affected live lookup")
	}
	p, err := m.TestIP(ip, "ipv4", staged.Revision, "candidate", Layout{Format: extended})
	if err != nil || p.Raw != raw || p.Region != "中国 · 山东省 · 济南市" || p.Detail != "中国 · 山东省 · 济南市 · 历下区 · 泉城路街道" || p.ISP != "联通" {
		t.Fatalf("preview = %+v %v", p, err)
	}
	if err := m.Select(ctx, "ipv4", first.Revision, "custom", Layout{Format: extended}); !errors.Is(err, ErrChanged) {
		t.Fatal("accepted stale selection")
	}
	if err := m.Select(ctx, "ipv4", staged.Revision, "custom", Layout{Format: legacy}); !errors.Is(err, ErrFormat) {
		t.Fatal("accepted incompatible format")
	}
	if err := m.Select(ctx, "ipv4", staged.Revision, "custom", Layout{Format: extended}); err != nil {
		t.Fatal(err)
	}
	if m.Lookup("::ffff:8.8.8.8") != p.Result || m.Lookup(v6) != initial || m.Generation() != 1 {
		t.Fatal("cache or family isolation failed")
	}
	if err := m.DeleteCustom(ctx, "ipv4", current(0).Revision); !errors.Is(err, ErrActive) {
		t.Fatal("deleted active database")
	}
	truncated := fixtureXDB(xdb.IPv4, raw)
	for _, bad := range [][]byte{[]byte("bad"), truncated[:len(truncated)-1], fixtureXDB(xdb.IPv6, raw), fixtureXDB(xdb.IPv4, "invalid")} {
		if err := upload(bad); err == nil || m.Lookup(ip) != p.Result {
			t.Fatal("invalid upload affected active database")
		}
	}
	oldPath := filepath.Join(m.root, current(0).Active.ID)
	if err := upload(fixtureXDB(xdb.IPv4, "中国|0|浙江省|杭州市|移动")); err != nil {
		t.Fatal(err)
	}
	m.Close()
	m = NewManager(dir, data)
	if m.Lookup(ip) != p.Result || m.Lookup(v6) != initial {
		t.Fatal("restart promoted a pending upload")
	}
	if err := m.Select(ctx, "ipv4", current(0).Revision, "custom", Layout{Format: legacy}); err != nil {
		t.Fatal(err)
	}
	if got := m.Lookup(ip); got.Region != "中国 · 浙江省 · 杭州市" || got.ISP != "移动" {
		t.Fatalf("legacy %+v", got)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatal("obsolete upload not removed")
	}
	if err := m.Select(ctx, "ipv4", current(0).Revision, "bundled", Layout{Format: standard}); !errors.Is(err, ErrInput) {
		t.Fatal("accepted removed source")
	}
	if err := m.Select(ctx, "ipv4", current(0).Revision, "official", Layout{}); err != nil || m.Lookup(ip) != initial || current(0).Official.Origin != "preset" {
		t.Fatalf("restore official %v", err)
	}
	if err := m.DeleteCustom(ctx, "ipv4", current(0).Revision); err != nil || current(0).Custom != nil {
		t.Fatalf("delete %v", err)
	}
}

func TestCustomSurvivesOfficialInstall(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	m := NewManager("", data)
	defer m.Close()
	v4 := fixtureXDB(xdb.IPv4, "中国|浙江省|杭州市|西湖区|0|移动")
	status, _ := m.Status()
	if err := m.Upload(ctx, "ipv4", status[0].Revision, "data.xdb", bytes.NewReader(v4)); err != nil {
		t.Fatal(err)
	}
	status, _ = m.Status()
	if err := m.Select(ctx, "ipv4", status[0].Revision, "custom", Layout{Format: extended}); err != nil {
		t.Fatal(err)
	}
	files := snapshot{}
	downloads := map[string][]byte{}
	for i, v := range []*xdb.Version{xdb.IPv4, xdb.IPv6} {
		body := fixtureXDB(v, "中国|广东省|深圳市|电信|CN")
		sha, err := blobID(bytes.NewReader(body), int64(len(body)), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		files[i] = remoteFile{Name: names[i], Size: int64(len(body)), SHA: sha}
		downloads[repoURL+"/git/blobs/"+sha] = body
	}
	m.client.Transport = transportFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(downloads[req.URL.String()]))}, nil
	})
	if err := m.install(ctx, files); err != nil {
		t.Fatal(err)
	}
	if m.Lookup("1.1.1.1").ISP != "移动" || m.Lookup("240e::1").ISP != "电信" {
		t.Fatal("official update changed custom source")
	}
	status, _ = m.Status()
	p, err := m.TestIP("1.1.1.1", "ipv4", status[0].Revision, "official", Layout{})
	if err != nil || p.ISP != "电信" || status[0].Official.Origin != "online" {
		t.Fatalf("official preview: %+v %v", p, err)
	}
	m.Close()
	if err := os.WriteFile(filepath.Join(m.root, status[0].Active.ID), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	next := NewManager("", data)
	defer next.Close()
	status, _ = next.Status()
	if !status[0].Fallback || next.Lookup("8.8.8.8").ISP != "电信" || status[1].Fallback {
		t.Fatal("failed to restore official fallback")
	}
}

// 七段样本推荐 ASN 预设，空区县不影响 ISP、ASN 和 AS 组织的列号。
func TestASNDatabase(t *testing.T) {
	ctx := context.Background()
	m := NewManager("", t.TempDir())
	defer m.Close()
	const raw = "中国|广东省|深圳市||电信|AS4134|CHINANET Backbone"
	status, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Upload(ctx, "ipv6", status[1].Revision, "asn.xdb", bytes.NewReader(fixtureXDB(xdb.IPv6, raw))); err != nil {
		t.Fatal(err)
	}
	status, err = m.Status()
	if err != nil || status[1].Custom == nil || status[1].Custom.Format != asn7 || status[1].Active != nil {
		t.Fatalf("unexpected candidate: %+v %v", status[1], err)
	}
	const ip = "2001:4860:4860::8888"
	layout := Layout{Format: asn7}
	want := Result{Region: "中国 · 广东省 · 深圳市", Detail: "中国 · 广东省 · 深圳市", ISP: "电信", ASN: "AS4134", ASOrg: "CHINANET Backbone"}
	p, err := m.TestIP(ip, "ipv6", status[1].Revision, "candidate", layout)
	if err != nil || p.Result != want || p.Raw != raw {
		t.Fatalf("preview: %+v %v", p, err)
	}
	if err := m.Select(ctx, "ipv6", status[1].Revision, "custom", layout); err != nil {
		t.Fatal(err)
	}
	if got := m.Lookup(ip); got != want {
		t.Fatalf("active: %+v", got)
	}
}

// 八段预设保留空区县和两个独立的组织字段，自定义映射可以互换两列。
func TestASN8Database(t *testing.T) {
	ctx := context.Background()
	m := NewManager("", t.TempDir())
	defer m.Close()
	const raw = "中国|广东省|深圳市||电信|AS4134|Network|Company"
	status, err := m.Status()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Upload(ctx, "ipv4", status[0].Revision, "asn8.xdb", bytes.NewReader(fixtureXDB(xdb.IPv4, raw))); err != nil {
		t.Fatal(err)
	}
	status, err = m.Status()
	if err != nil || status[0].Custom == nil || status[0].Custom.Format != asn8 {
		t.Fatalf("unexpected preset: %+v %v", status[0], err)
	}
	if err := m.Select(ctx, "ipv4", status[0].Revision, "custom", Layout{Format: asn8}); err != nil {
		t.Fatal(err)
	}
	r := m.Lookup("8.8.8.8")
	loc, _ := m.Locate("8.8.8.8")
	want := Location{Region: "中国 · 广东省 · 深圳市", ISP: "电信", ASOrg: "Network"}
	if loc != want || r.Company != "Company" || r.ASN != "AS4134" || r.Detail != r.Region {
		t.Fatalf("active: %+v", r)
	}
	layout := Layout{Format: "mapped", Mapping: map[string]int{"company": 7, "as_org": 8}}
	if got, err := layout.parseRecord(raw); err != nil || got.ASOrg != "Company" || got.Company != "Network" {
		t.Fatalf("mapped: %+v", got)
	}
	if (Layout{Format: asn7}).valid(8) || (Layout{Format: asn8}).valid(7) {
		t.Fatal("preset must match column count")
	}
}

// 四个 IPv4 /2 网段共用一个文件，上传探针命中第二段，其他网段在实际查询时才被解析。
func TestASN8MixedRows(t *testing.T) {
	const prefix = "中国|山东省|济南市|历下区|联通|AS4837"
	rows := []string{prefix + "|Org", prefix + "|Org|Company", prefix + "|Org|", prefix}
	v := xdb.IPv4
	data := fixtureXDB(v, strings.Join(rows, ""))
	start := len(data) - v.SegmentIndexSize
	data = append(data, make([]byte, 3*v.SegmentIndexSize)...)
	order := binary.LittleEndian
	order.PutUint32(data[12:], uint32(len(data)-v.SegmentIndexSize))
	offset := xdb.XdbBufferMinBytes
	for i, raw := range rows {
		pos := start + i*v.SegmentIndexSize
		row := data[pos:]
		order.PutUint32(row, uint32(i)<<30)
		order.PutUint32(row[4:], uint32(i+1)<<30-1)
		order.PutUint16(row[8:], uint16(len(raw)))
		order.PutUint32(row[10:], uint32(offset))
		offset += len(raw)
		for j := i << 14; j < (i+1)<<14; j++ {
			vector := data[xdb.HeaderInfoLength+j*xdb.VectorIndexSize:]
			order.PutUint32(vector, uint32(pos))
			order.PutUint32(vector[4:], uint32(pos))
		}
	}

	ctx := context.Background()
	m := NewManager("", t.TempDir())
	defer m.Close()
	if err := m.Upload(ctx, "ipv4", m.revision(0), "mixed.xdb", bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if err := m.Select(ctx, "ipv4", m.revision(0), "custom", Layout{Format: asn8}); err != nil {
		t.Fatal(err)
	}
	for i, ip := range []string{"8.8.8.8", "113.92.157.29", "150.1.1.1"} {
		got := m.Lookup(ip)
		preview, err := m.TestIP(ip, "", "", "", Layout{})
		if err != nil || preview.Raw != rows[i] || preview.Result != got || got.ISP != "联通" ||
			got.ASOrg != "Org" || got.Company != []string{"", "Company", ""}[i] {
			t.Fatalf("row %d: %+v, preview %+v, %v", i, got, preview, err)
		}
	}
	const bad = "200.1.1.1"
	if got := m.Lookup(bad); got != (Result{}) || m.override[0].cache.Len() != 3 {
		t.Fatalf("malformed row returned data or was cached: %+v", got)
	}
	if _, err := m.TestIP(bad, "", "", "", Layout{}); !errors.Is(err, ErrFormat) {
		t.Fatalf("malformed preview: %v", err)
	}
}

// 多段库先看原始值再指定列，替换文件和修改映射都不应影响当前查询。
func TestMappedDatabase(t *testing.T) {
	ctx, data := context.Background(), t.TempDir()
	m := NewManager("", data)
	defer func() { m.Close() }()
	state := func() DatabaseStatus {
		t.Helper()
		status, err := m.Status()
		if err != nil {
			t.Fatal(err)
		}
		return status[0]
	}
	const ip = "8.8.8.8"
	const raw = "中国||山东省|济南市|历下区|泉城路街道|117.1|36.7|联通|CN|AS4837|China Unicom|CNY"
	if err := m.Upload(ctx, "ipv4", state().Revision, "full.xdb", bytes.NewReader(fixtureXDB(xdb.IPv4, raw))); err != nil {
		t.Fatal(err)
	}
	staged := state()
	if staged.Custom.Sample != raw || staged.Custom.Format != "mapped" {
		t.Fatalf("sample: %+v", staged.Custom)
	}
	p, err := m.TestIP(ip, "ipv4", staged.Revision, "candidate", Layout{Format: "mapped"})
	if err != nil || p.Raw != raw || p.Result != (Result{}) {
		t.Fatalf("raw preview: %+v %v", p, err)
	}
	for _, bad := range []map[string]int{nil, {"country": 0}, {"currency": 14}, {"asn": 11, "as_org": 11}, {"country": 1, "city": 1}, {"longitude": 7, "latitude": 7}, {"region": 2}} {
		if err := m.Select(ctx, "ipv4", staged.Revision, "custom", Layout{Format: "mapped", Mapping: bad}); !errors.Is(err, ErrFormat) {
			t.Fatalf("accepted %v: %v", bad, err)
		}
	}
	layout := Layout{Format: "mapped", Mapping: map[string]int{"country": 1, "province": 3, "city": 4, "district": 5, "township": 6, "isp": 9,
		"longitude": 7, "latitude": 8, "alpha2_code": 10, "asn": 11, "as_org": 12, "currency": 13}}
	p, err = m.TestIP(ip, "ipv4", staged.Revision, "candidate", layout)
	if err != nil || p.Region != "中国 · 山东省 · 济南市" || p.Detail != "中国 · 山东省 · 济南市 · 历下区 · 泉城路街道" || p.ISP != "联通" {
		t.Fatalf("mapped preview: %+v %v", p, err)
	}
	if p.Longitude != "117.1" || p.Latitude != "36.7" || p.Alpha2Code != "CN" || p.ASN != "AS4837" || p.ASOrg != "China Unicom" || p.Currency != "CNY" {
		t.Fatalf("missing mapped fields: %+v", p)
	}
	if err := m.Select(ctx, "ipv4", staged.Revision, "custom", layout); err != nil {
		t.Fatal(err)
	}
	m.Close()
	m = NewManager("", data)
	if got := m.Lookup(ip); got != p.Result {
		t.Fatalf("restored mapping: %+v", got)
	}
	if err := m.Upload(ctx, "ipv4", state().Revision, "new.xdb", bytes.NewReader(fixtureXDB(xdb.IPv4, "中国|浙江省|杭州市|移动|CN"))); err != nil {
		t.Fatal(err)
	}
	current, err := m.TestIP(ip, "ipv4", state().Revision, "custom", Layout{})
	if err != nil || current.Result != p.Result {
		t.Fatalf("active: %+v %v", current, err)
	}
	next, err := m.TestIP(ip, "ipv4", state().Revision, "candidate", Layout{Format: standard})
	if err != nil || next.ISP != "移动" {
		t.Fatalf("pending: %+v %v", next, err)
	}
}

func TestRestoreOldBundledChoice(t *testing.T) {
	data := t.TempDir()
	m := NewManager("", data)
	m.Close()
	if err := os.MkdirAll(m.root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.root, "ipv4.json"), []byte(`{"source":"bundled"}`), 0600); err != nil {
		t.Fatal(err)
	}
	m = NewManager("", data)
	defer m.Close()
	status, err := m.Status()
	if err != nil || status[0].Source != "official" || status[0].Fallback {
		t.Fatalf("migration: %+v %v", status[0], err)
	}
}
