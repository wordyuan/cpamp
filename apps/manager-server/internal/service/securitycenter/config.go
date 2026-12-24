// Package securitycenter 在请求结束后独立采集、分析安全事件。
package securitycenter

import (
	"errors"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata"
)

type Config struct {
	Mode               string
	Days               int
	Allow              []string
	Sources            []Source
	Rules              []Rule
	DisabledOperations []string
	ForwardedLogSource string
	PanelProxy         PanelProxy
}

// PanelProxy 只解析面板审计地址，与 CPA 来源的自动封禁授权相互独立。
type PanelProxy struct {
	Header string
	Peers  []string
}

// 单个地址按主机匹配，网段必须显式写出网络地址，拒绝全网、带区域及映射网段。
func proxyPrefix(value string) (netip.Prefix, bool) {
	if ip, err := netip.ParseAddr(value); err == nil {
		if ip.Zone() != "" {
			return netip.Prefix{}, false
		}
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), !ip.IsUnspecified() && !ip.IsMulticast()
	}
	p, err := netip.ParsePrefix(value)
	return p, err == nil && p.Bits() > 0 && p == p.Masked() && !p.Addr().Is4In6() && !p.Addr().IsMulticast()
}

// 仅允许明确选定的代理头和有限的直连代理名单，旧配置默认不信任请求头。
func (p PanelProxy) validate() error {
	if p.Header == "" && len(p.Peers) == 0 {
		return nil
	}
	switch p.Header {
	case "X-Real-IP", "X-Forwarded-For", "CF-Connecting-IP":
	default:
		return errors.New("invalid panel proxy header")
	}
	if len(p.Peers) == 0 || len(p.Peers) > 16 {
		return errors.New("invalid panel proxy count")
	}
	for _, value := range p.Peers {
		if _, ok := proxyPrefix(value); !ok {
			return errors.New("invalid panel proxy address")
		}
	}
	return nil
}

type Source struct {
	Name, Kind, Zone, Binding string
	ExcludeScans              bool
	Enabled, Trusted, History bool
	Interval                  int
	Paths                     []string
}

type Rule struct {
	Kind           string
	Enabled        bool
	Count, Seconds int
}

// 只允许模型列表的 GET 401 参与阈值判断，其他模型接口可能透传上游状态。
var modelListRule = Rule{"model_list", false, 20, 300}

// 默认关闭。新配置按 CPA 的五次管理认证失败阈值设置，已有配置沿用保存值。
func defaults() Config {
	return Config{
		Mode: "off", Days: 30, Allow: []string{},
		Sources: []Source{
			{Name: "CPA", Kind: "api", Zone: "Asia/Shanghai", Enabled: true, Interval: 30, Paths: []string{}},
			{Name: "CPAMP", Kind: "panel", Enabled: true, Interval: 5, Paths: []string{}},
		},
		Rules: []Rule{{"auth", true, 5, 300}, {"scan", true, 10, 60}, modelListRule},
	}
}

const maxSourceInterval = 3600

var namePattern = regexp.MustCompile(`^[\pL\pN_ .-]{1,48}$`)

// 仅允许 CPA API、CPA 日志文件和面板审计，文件路径相对于挂载的日志根目录。
func (src Source) validate() error {
	if !namePattern.MatchString(src.Name) || strings.TrimSpace(src.Name) == "" || (src.Name == "System" || src.Name == "Storage" || src.Name == "Fail2ban") ||
		src.Interval < 5 || src.Interval > maxSourceInterval {
		return errors.New("invalid source name or interval")
	}
	switch src.Kind {
	case "api", "cpa":
		if _, err := time.LoadLocation(src.Zone); err != nil || src.Zone == "" || src.Zone == "Local" {
			return errors.New("invalid CPA timezone")
		}
	case "panel":
		if src.ExcludeScans || src.Trusted {
			return errors.New("invalid source options")
		}
	default:
		return errors.New("invalid source type")
	}
	files := src.Kind == "cpa"
	if files != (len(src.Paths) > 0) || len(src.Paths) > 16 {
		return errors.New("invalid file count")
	}
	for _, p := range src.Paths {
		_, err := path.Match(p, "")
		if err != nil || !fs.ValidPath(p) || len(p) > 240 || strings.ContainsAny(p, "\\:\r\n") ||
			strings.ContainsAny(path.Dir(p), "*?[") || !strings.HasSuffix(p, ".log") {
			return errors.New("expected a relative .log path")
		}
	}
	return nil
}

// 独立采集只能指定已启用的 CPA 来源，空值保留面板完整采集。
func (c Config) validate() error {
	if err := c.PanelProxy.validate(); err != nil {
		return err
	}
	if (c.Mode != "off" && c.Mode != "observe" && c.Mode != "protect") || c.Days < 1 || c.Days > 365 ||
		len(c.Sources) > 24 || len(c.Allow) > 256 || len(c.Rules) != 3 {
		return errors.New("invalid settings")
	}
	allowed := map[string]bool{"other_read": true, "other_write": true}
	for _, op := range operationRoutes {
		allowed[op] = true
	}
	for _, op := range c.DisabledOperations {
		if !allowed[op] {
			return errors.New("unknown or duplicate audit operation")
		}
		delete(allowed, op)
	}
	names := map[string]bool{}
	paths := map[string]bool{}
	forwarded := c.ForwardedLogSource == ""
	for _, src := range c.Sources {
		if err := src.validate(); err != nil {
			return err
		}
		if names[src.Name] || ((src.Kind == "api" || src.Kind == "panel") && names["/"+src.Kind]) {
			return errors.New("duplicate source")
		}
		names[src.Name], names["/"+src.Kind] = true, true
		if src.Enabled {
			if src.Kind != "panel" && src.Name == c.ForwardedLogSource {
				forwarded = true
			}
			for _, p := range src.Paths {
				if paths[p] {
					return errors.New("duplicate path")
				}
				paths[p] = true
			}
		}
	}
	if !forwarded {
		return errors.New("invalid forwarded log source")
	}
	seen := map[string]bool{}
	for _, r := range c.Rules {
		if (r.Kind != "auth" && r.Kind != "scan" && r.Kind != modelListRule.Kind) || seen[r.Kind] ||
			r.Count < 2 || r.Count > 10000 || r.Seconds < 5 || r.Seconds > 86400 {
			return errors.New("invalid rule")
		}
		seen[r.Kind] = true
	}
	for _, entry := range c.Allow {
		if _, err := netip.ParsePrefix(entry); err != nil {
			if ip, e := netip.ParseAddr(entry); e != nil || ip.Zone() != "" {
				return errors.New("invalid allowlist")
			}
		}
	}
	return nil
}

// Cloudflare 官方回源网段和特殊地址不得作为自动或手动封禁目标。宿主机还有独立保护名单。
var protected = func() []netip.Prefix {
	var result []netip.Prefix
	for _, item := range strings.Fields(`0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4 2001:db8::/32
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32`) {
		result = append(result, netip.MustParsePrefix(item))
	}
	return result
}()

// 使用规范化后的地址检查白名单，IPv4 映射地址不能绕过保护。
func (c Config) eligible(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	for _, p := range protected {
		if p.Contains(ip) {
			return false
		}
	}
	for _, item := range c.Allow {
		if prefix, err := netip.ParsePrefix(item); err == nil {
			if prefix.Contains(ip) || (ip.Is4() && prefix.Contains(netip.AddrFrom16(ip.As16()))) {
				return false
			}
		} else if a, err := netip.ParseAddr(item); err == nil && a.Unmap() == ip {
			return false
		}
	}
	return true
}
