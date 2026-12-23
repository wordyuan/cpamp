// Package ipregion 离线解析客户端 IP，同时返回归属地和运营商。
package ipregion

import (
	"errors"
	"log"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/lionsoul2014/ip2region/binding/golang/service"
)

// Result 保存同一次离线查询得到的地名和可选运营商。
type Result struct {
	Region string
	ISP    string
}

// Resolver 在进程内共享查询器和有上限的结果缓存。
type Resolver struct {
	db     *service.Ip2Region
	loaded [2]bool
	cache  *lru.Cache[netip.Addr, Result]
	warn   sync.Once
}

// Open 分别加载两份索引。单个库不可用时返回可用的查询器和诊断错误。
func Open(dir string) (*Resolver, error) {
	v4, err4 := service.NewV4Config(service.VIndexCache, filepath.Join(dir, names[0]), 2)
	v6, err6 := service.NewV6Config(service.VIndexCache, filepath.Join(dir, names[1]), 2)
	if v4 == nil && v6 == nil {
		return nil, errors.Join(err4, err6)
	}
	cache, err := lru.New[netip.Addr, Result](4096)
	if err != nil {
		return nil, err
	}
	db, err := service.NewIp2Region(v4, v6)
	if err != nil {
		return nil, err
	}
	return &Resolver{db: db, cache: cache, loaded: [2]bool{v4 != nil, v6 != nil}}, errors.Join(err4, err6)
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
	addr = addr.Unmap()
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return Result{Region: "local"}
	}
	if r == nil || !addr.IsGlobalUnicast() || addr.Zone() != "" {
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
	region := parseRegion(raw)
	r.cache.Add(addr, region)
	return region
}

// parseRegion 从五列记录中提取前三列地名和第四列运营商，忽略国家代码。
func parseRegion(raw string) Result {
	fields := strings.Split(raw, "|")
	if len(fields) != 5 {
		return Result{}
	}
	for i, field := range fields[:4] {
		value := strings.TrimSpace(field)
		if value == "0" || value == "Reserved" {
			value = ""
		}
		fields[i] = value
	}
	parts := fields[:0]
	for _, name := range fields[:3] {
		if name == "" {
			continue
		}
		if len(parts) == 0 || parts[len(parts)-1] != name {
			parts = append(parts, name)
		}
	}
	return Result{Region: strings.Join(parts, " · "), ISP: fields[3]}
}
