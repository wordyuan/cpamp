package securitycenter

import (
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Event struct {
	ID, At                         int64
	Source, Kind, IP, Method, Path string
	Status                         int
	Risk                           bool
	Region, ISP, Peer              string
	Reason                         string `json:",omitempty"`
	Eligible                       bool
}

var (
	cpaLine   = regexp.MustCompile(`^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\]\s+\[[a-fA-F0-9-]+\]\s+\[\w+\s*\]\s+\[gin_logger\.go:\d+\]\s+(\d{3})\s*\|[^|]*\|\s*([a-fA-F0-9.:]+)\s*\|\s*([A-Z]{3,8})\s+"([^"]+)"\s*$`)
	npmLine   = regexp.MustCompile(`^\[([^]]+)\] \S+ [\d, :\-]+ (\d{3}) - ([A-Z]{3,8}) https? \S+ "([^"]+)" \[Client ([a-fA-F0-9.:]+)\]`)
	sensitive = regexp.MustCompile(`(?i)^/(\.env|\.git|wp-admin|wp-login\.php|phpmyadmin|xmlrpc\.php)(?:[./]|$)`)
)

// 只解析完整的访问记录。路径按固定资源归类，查询串、凭证名、请求头和正文不进入安全库。
func parseLine(line string, npm bool, zone *time.Location) (Event, bool) {
	if len(line) > 32768 {
		return Event{}, false
	}
	var at time.Time
	var err error
	var status, method, raw, ip string
	if npm {
		m := npmLine.FindStringSubmatch(line)
		if m == nil {
			return Event{}, false
		}
		at, err = time.Parse("02/Jan/2006:15:04:05 -0700", m[1])
		status, method, raw, ip = m[2], m[3], m[4], m[5]
	} else {
		m := cpaLine.FindStringSubmatch(line)
		if m == nil {
			return Event{}, false
		}
		at, err = time.ParseInLocation("2006-01-02 15:04:05", m[1], zone)
		status, ip, method, raw = m[2], m[3], m[4], m[5]
	}
	if err != nil {
		return Event{}, false
	}
	code, _ := strconv.Atoi(status)
	return classify(at.Unix(), ip, method, raw, code)
}

// 仅将明确的认证失败、探测行为纳入对应规则，403、429、普通 404 不累计破解次数。
func classify(at int64, rawIP, method, raw string, status int) (Event, bool) {
	ip, err := netip.ParseAddr(rawIP)
	if err != nil || ip.Zone() != "" || len(method) > 8 || method == "OPTIONS" {
		return Event{}, false
	}
	p, _, _ := strings.Cut(raw, "?")
	e := Event{At: at, IP: ip.Unmap().String(), Method: method, Status: status}
	switch {
	case sensitive.MatchString(p) && (status == 404 || status == 403):
		e.Kind = "scan"
		e.Path = "/" + sensitive.FindStringSubmatch(p)[1]
	case strings.HasPrefix(p, "/v1/") && status == 401:
		e.Kind, e.Path = "model", "/v1/*"
		switch p {
		case "/v1/models", "/v1/responses", "/v1/chat/completions":
			e.Path = p
		}
	default:
		prefix := ""
		for _, k := range []string{"/v0/management/", "/v8/management/", "/usage-service/", "/setup"} {
			if strings.HasPrefix(p, k) {
				prefix = k
				break
			}
		}
		if prefix == "" {
			return Event{}, false
		}
		resource, _, _ := strings.Cut(strings.TrimPrefix(p, prefix), "/")
		if prefix == "/usage-service/" && resource == "security-center" && status < 400 {
			return Event{}, false
		}
		if status == 401 {
			e.Kind = "auth"
		} else if status == 403 {
			e.Kind = "denied"
		} else if status >= 200 && status < 300 {
			// 成功的只读 POST 不属于配置变更。失败的认证仍按上面的状态码处理。
			if method == "POST" {
				switch strings.TrimRight(p, "/") {
				case "/v0/management/monitoring/analytics", "/v0/management/monitoring/account-history",
					"/v0/management/monitoring/account-window-usage", "/v0/management/quota-snapshots/query",
					"/v0/management/usage/archives/preview", "/v0/management/cpa-connection/validate", "/usage-service/ipregion/check", "/usage-service/updates/check":
					return Event{}, false
				}
			}
			if method == "GET" || method == "HEAD" {
				switch resource {
				case "config", "api-keys", "auth-files", "config.yaml":
				default:
					return Event{}, false
				}
				e.Kind = "access"
			} else {
				e.Kind = "change"
			}
		} else {
			return Event{}, false
		}
		// 子路径不能归并为登录验证入口，防止普通接口的响应改变认证窗口。
		if resource == "config" && p != prefix+"config" {
			e.Path = prefix + "*"
			return e, true
		}
		switch resource {
		case "api-keys", "auth-files", "config", "config.yaml", "routing", "logs", "request-error-logs", "management-key", "quota-exceeded", "cpa-connection", "security-center", "model-prices", "usage", "auth", "credentials", "api-key-aliases", "providers", "account-processing-policy":
			e.Path = prefix + resource
		default:
			if prefix == "/setup" {
				e.Path = prefix
			} else {
				e.Path = prefix + "*"
			}
		}
	}
	return e, true
}

// 请求结束后仅把限长字段放入有界队列。内部来源只记录对端，不信任外部传入的转发头。
func (s *Service) Observe(r *http.Request, status int) {
	if s == nil {
		return
	}
	c := s.cfg.Load()
	if c == nil || c.Mode == "off" || len(r.URL.Path) > 2048 || (status < 400 && strings.HasPrefix(r.URL.Path, "/usage-service/security-center")) {
		return
	}
	for _, src := range c.Sources {
		if src.Kind != "panel" || !src.Enabled {
			continue
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			return
		}
		ev, ok := classify(time.Now().Unix(), host, r.Method, r.URL.Path, status)
		if !ok {
			return
		}
		ev.Source = src.Name
		select {
		case s.inbox <- pending{c, ev}:
		default:
			s.dropped.Add(1)
		}
		return
	}
}
