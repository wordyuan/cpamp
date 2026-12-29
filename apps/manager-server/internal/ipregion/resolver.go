// Package ipregion 离线解析客户端 IP，同时返回归属地和运营商。
package ipregion

import (
	"errors"
	"log"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/lionsoul2014/ip2region/binding/golang/service"
)

// Result 保留城市级归属地供统计，区县用于单个 IP 的展示，乡镇、AS 信息和货币供测试查询展示。
type Result struct {
	Region     string `json:"region"`
	District   string `json:"district,omitempty"`
	ISP        string `json:"isp"`
	Detail     string `json:"detail,omitempty"`
	Alpha2Code string `json:"alpha2_code,omitempty"`
	Longitude  string `json:"longitude,omitempty"`
	Latitude   string `json:"latitude,omitempty"`
	ASN        string `json:"asn,omitempty"`
	ASOrg      string `json:"as_org,omitempty"`
	Currency   string `json:"currency,omitempty"`
}

// DisplayRegion 仅在有独立区县时追加地名，缺少上级地名时也不产生多余分隔符。
func (r Result) DisplayRegion() string {
	if r.District == "" {
		return r.Region
	}
	if r.Region == "" {
		return r.District
	}
	return r.Region + " · " + r.District
}

// Resolver 在进程内共享查询器和有上限的结果缓存。
type Resolver struct {
	db       *service.Ip2Region
	loaded   [2]bool
	cache    *lru.Cache[netip.Addr, Result]
	warn     sync.Once
	layout   Layout
	sample   string
	loadedAt time.Time
}

// Open 分别加载两份索引。单个库不可用时返回可用的查询器和诊断错误。
func Open(dir string) (*Resolver, error) {
	v4, err4 := service.NewV4Config(service.VIndexCache, filepath.Join(dir, names[0]), 2)
	v6, err6 := service.NewV6Config(service.VIndexCache, filepath.Join(dir, names[1]), 2)
	return newResolver(v4, v6, Layout{Format: standard}, errors.Join(err4, err6))
}

// 单协议自定义库与官方双协议库使用相同的查询池和缓存生命周期。
func newResolver(v4, v6 *service.Config, layout Layout, loadErr error) (*Resolver, error) {
	if v4 == nil && v6 == nil {
		return nil, loadErr
	}
	cache, err := lru.New[netip.Addr, Result](4096)
	if err != nil {
		return nil, err
	}
	db, err := service.NewIp2Region(v4, v6)
	if err != nil {
		return nil, err
	}
	return &Resolver{db: db, cache: cache, loaded: [2]bool{v4 != nil, v6 != nil}, layout: layout, loadedAt: time.Now()}, loadErr
}

// Close 在服务退出时释放查询池持有的文件。
func (r *Resolver) Close() {
	r.db.Close()
}

// Lookup 对局域网返回可翻译的标记，未配置数据库或无法定位时返回空结果。
func (r *Resolver) Lookup(ip string) Result {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return Result{}
	}
	return r.lookup(addr.Unmap())
}

// 业务查询与测试查询对内网和不可路由地址使用同一规则。
func local(addr netip.Addr) bool {
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast()
}

// lookup 按规范化后的地址缓存，避免混用不同字段格式的结果。
func (r *Resolver) lookup(addr netip.Addr) Result {
	if local(addr) {
		return Result{Region: "local"}
	}
	if r == nil || !addr.IsGlobalUnicast() || addr.Zone() != "" || !r.loaded[familyIndex(addr)] {
		return Result{}
	}
	if region, ok := r.cache.Get(addr); ok {
		return region
	}
	raw, err := r.db.Search(addr.AsSlice())
	if err != nil {
		// 避免坏库造成逐 IP 刷屏，不缓存读取错误。
		r.warn.Do(func() { log.Printf("ip2region lookup failed: %v", err) })
		return Result{}
	}
	region := r.layout.parse(raw)
	r.cache.Add(addr, region)
	return region
}

const (
	standard = "standard_5"
	legacy   = "legacy_5"
	extended = "extended_6"
	asn7     = "asn_7"
)

// familyIndex 与 names、快照和独立配置的 IPv4、IPv6 顺序一致。
func familyIndex(addr netip.Addr) int {
	if addr.Is4() {
		return 0
	}
	return 1
}

// Layout 按列号保存字段映射，列号从 1 开始，未指定的列忽略。
type Layout struct {
	Format  string         `json:"format"`
	Mapping map[string]int `json:"mapping,omitempty"`
}

var roles = [...]string{"country", "province", "city", "district", "township", "isp", "alpha2_code", "longitude", "latitude", "asn", "as_org", "currency"}

// 预设与自定义布局使用相同的列名。旧版第二列为区域，不参与归属地展示。
var presetColumns = map[string]map[string]int{
	standard: {"country": 1, "province": 2, "city": 3, "isp": 4, "alpha2_code": 5},
	legacy:   {"country": 1, "province": 3, "city": 4, "isp": 5},
	extended: {"country": 1, "province": 2, "city": 3, "district": 4, "township": 5, "isp": 6},
	asn7:     {"country": 1, "province": 2, "city": 3, "district": 4, "isp": 5, "asn": 6, "as_org": 7},
}

// 预设要求段数完全匹配。自定义映射至少使用一个字段，同一列不能承担多个含义。
func (l Layout) valid(count int) bool {
	if l.Format != "mapped" {
		return len(l.Mapping) == 0 && ((count == 5 && (l.Format == standard || l.Format == legacy)) ||
			(count == 6 && l.Format == extended) || (count == 7 && l.Format == asn7))
	}
	used := make(map[int]bool)
	for _, role := range roles {
		if n, ok := l.Mapping[role]; ok {
			if n < 1 || n > count || used[n] {
				return false
			}
			used[n] = true
		}
	}
	return len(used) > 0 && len(used) == len(l.Mapping)
}

// 保留空列的位置，按国家到乡镇的顺序输出，货币仅从映射列读取，不按国家推断。
func (l Layout) parse(raw string) Result {
	if raw == "" {
		return Result{}
	}
	fields := strings.Split(raw, "|")
	if !l.valid(len(fields)) {
		return Result{}
	}
	columns := l.Mapping
	if l.Format != "mapped" {
		columns = presetColumns[l.Format]
	}
	// 经纬度为 0 时可能位于本初子午线或赤道，保留原始精度和符号。
	value := func(role string) string {
		col := columns[role]
		if col == 0 {
			return ""
		}
		v := strings.TrimSpace(fields[col-1])
		if v == "Reserved" || (v == "0" && role != "longitude" && role != "latitude") {
			return ""
		}
		return v
	}
	result := Result{
		ISP: value("isp"), Alpha2Code: value("alpha2_code"), ASN: value("asn"), ASOrg: value("as_org"),
		Currency: value("currency"), Longitude: value("longitude"), Latitude: value("latitude"),
	}
	var parts []string
	for _, role := range []string{"country", "province", "city", "district", "township"} {
		name := value(role)
		if name != "" && (len(parts) == 0 || parts[len(parts)-1] != name) {
			parts = append(parts, name)
			if role == "district" {
				result.District = name
			}
		}
		if role == "city" {
			result.Region = strings.Join(parts, " · ")
		}
	}
	if columns["district"] != 0 || columns["township"] != 0 {
		result.Detail = strings.Join(parts, " · ")
	}
	return result
}
