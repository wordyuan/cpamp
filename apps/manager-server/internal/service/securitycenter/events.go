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
	Operation                      string `json:",omitempty"`
	Reason                         string `json:",omitempty"`
	Eligible                       bool
}

var (
	cpaLine   = regexp.MustCompile(`^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\]\s+\[[a-fA-F0-9-]+\]\s+\[\w+\s*\]\s+\[gin_logger\.go:\d+\]\s+(\d{3})\s*\|[^|]*\|\s*([a-fA-F0-9.:]+)\s*\|\s*([A-Z]{3,8})\s+"([^"\r\n]+)"(?:[ \t]+\[credits\])?(?:[ \t]+\|[ \t]+[^\r\n]*)?[ \t]*\r?$`)
	sensitive = regexp.MustCompile(`(?i)^/(\.env|\.git|wp-admin|wp-login\.php|phpmyadmin|xmlrpc\.php)(?:[./]|$)`)
)

// 只解析单行 CPA Gin 访问记录。允许已知的计费标记和错误后缀，附加内容不进入事件。
func parseLine(line string, zone *time.Location) (Event, bool) {
	if len(line) > 32768 {
		return Event{}, false
	}
	m := cpaLine.FindStringSubmatch(line)
	if m == nil {
		return Event{}, false
	}
	at, err := time.ParseInLocation("2006-01-02 15:04:05", m[1], zone)
	if err != nil {
		return Event{}, false
	}
	code, _ := strconv.Atoi(m[2])
	return classify(at.Unix(), m[3], m[4], m[5], code)
}

// 固定方法和路径只说明调用了哪个接口。配置读取可能来自轮询，凭证状态与属性不从正文推断。
var operationRoutes = map[string]string{
	"GET cpa/config":              "config_read",
	"GET cpa/config.yaml":         "yaml_read",
	"PUT cpa/config.yaml":         "yaml_write",
	"GET cpa/api-keys":            "keys_read",
	"PUT cpa/api-keys":            "keys_replace",
	"PATCH cpa/api-keys":          "keys_update",
	"DELETE cpa/api-keys":         "keys_delete",
	"GET cpa/auth-files":          "files_list",
	"GET cpa/auth-files/download": "files_download",
	"POST cpa/auth-files":         "files_upload",
	"DELETE cpa/auth-files":       "files_delete",
	"PATCH cpa/auth-files/status": "files_status",
	"PATCH cpa/auth-files/fields": "files_fields",
	"POST cpa/auth-files/refresh": "files_refresh",
	"PUT cpa/routing/strategy":    "routing_write",
	"PATCH cpa/routing/strategy":  "routing_write",
	"DELETE cpa/logs":             "logs_clear",
	"GET /usage-service/config":   "config_read",
	"PUT /usage-service/config":   "manager_write",
}

// 仅白名单中的操作保留固定子路径。未知路径继续归类，查询串、凭证名和正文不进入审计。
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
	// 独立事件类型隔离阈值窗口，避免把其他模型请求的 401 累计到列表查询。
	case method == http.MethodGet && p == "/v1/models" && status == http.StatusUnauthorized:
		e.Kind, e.Path = modelListRule.Kind, p
	case strings.HasPrefix(p, "/v1/") && status == 401:
		e.Kind, e.Path = "model", "/v1/*"
		switch p {
		case "/v1/models", "/v1/responses", "/v1/chat/completions", "/v1/messages":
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
		route := p
		if prefix == "/v0/management/" || prefix == "/v8/management/" {
			route = "cpa/" + strings.TrimPrefix(p, prefix)
		}
		e.Operation = operationRoutes[method+" "+route]
		if status == 401 {
			e.Kind = "auth"
		} else if status == 403 {
			e.Kind = "denied"
		} else if status >= 400 && status < 600 && e.Operation != "" {
			e.Kind = "request_error"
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
		if e.Operation != "" {
			e.Path = p
			return e, true
		}
		switch e.Kind {
		case "access":
			e.Operation = "other_read"
		case "change":
			e.Operation = "other_write"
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
