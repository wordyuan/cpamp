package securitycenter

import (
	"net/http"
	"net/netip"
	"regexp"
	"slices"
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
	ASOrg                          string      `json:",omitempty"`
	Operation                      string      `json:",omitempty"`
	Target                         string      `json:",omitempty"`
	Audit                          AuditDetail `json:",omitzero"`
	Reason                         string      `json:",omitempty"`
	Eligible                       bool
	PossibleForward                *Event      `json:",omitempty"`
}

var (
	cpaLine   = regexp.MustCompile(`^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\]\s+\[[a-fA-F0-9-]+\]\s+\[\w+\s*\]\s+\[gin_logger\.go:\d+\]\s+(\d{3})\s*\|([^|]*)\|\s*([a-fA-F0-9.:]+)\s*\|\s*([A-Z]{3,8})\s+"([^"\r\n]+)"(?:[ \t]+\[credits\])?(?:[ \t]+\|[ \t]+[^\r\n]*)?[ \t]*\r?$`)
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
	e, ok := classify(at.Unix(), m[4], m[5], m[6], code)
	if ok && e.Operation != "" {
		_, query, _ := strings.Cut(m[6], "?")
		e.auditQuery(query)
		if elapsed, err := time.ParseDuration(strings.TrimSpace(m[3])); err == nil && elapsed >= 0 {
			e.Audit.Duration = elapsed.String()
		}
	}
	return e, ok
}

// 固定方法和路径只说明调用了哪个接口。读取凭证也可能来自编辑器或自动查询。
var operationRoutes = map[string]string{
	"GET cpa/config":              "config_read",
	"GET cpa/config.yaml":         "yaml_read",
	"PUT cpa/config.yaml":         "yaml_write",
	"GET cpa/api-keys":            "keys_read",
	"PUT cpa/api-keys":            "keys_replace",
	"PATCH cpa/api-keys":          "keys_update",
	"DELETE cpa/api-keys":         "keys_delete",
	"GET cpa/auth-files/models":   "files_models",
	"POST cpa/api-call":           "api_call",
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

	"PUT v8/config":                "config_write",
	"PATCH v8/config":              "config_write",
	"POST v8/requests/api-call":    "api_call",
	"DELETE v8/observability/logs": "logs_clear",
	"POST v8/credentials/verify":   "files_verify",
}

// 仅白名单中的操作保留固定子路径。未知路径继续归类，操作对象单独按白名单提取。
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
		if prefix == "/v8/management/" {
			// v8 将凭证接口迁至 credentials，操作沿用原开关，审计路径保留原版本。
			e.Operation = operationRoutes[method+" v8/"+strings.TrimPrefix(p, prefix)]
			if resource == "credentials" {
				route = "cpa/auth-files" + strings.TrimPrefix(p, prefix+"credentials")
			}
		}
		if e.Operation == "" {
			e.Operation = operationRoutes[method+" "+route]
		}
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
				case "credentials":
					if e.Operation == "" {
						return Event{}, false
					}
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

// 只接收可信直连代理覆盖写入的单一地址。多值、转发链和非法输入均回退至连接对端。
func (p PanelProxy) resolve(r *http.Request) (client, peer, state string) {
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || addr.Addr().Zone() != "" {
		return "", "", "invalid_peer"
	}
	ip := addr.Addr().Unmap()
	peer = ip.String()
	if p.Header == "" {
		return peer, peer, "direct"
	}
	for _, value := range p.Peers {
		prefix, ok := proxyPrefix(value)
		if !ok || !prefix.Contains(ip) {
			continue
		}
		values := r.Header.Values(p.Header)
		if len(values) == 0 {
			return peer, peer, "missing"
		}
		if len(values) != 1 || len(values[0]) > 64 {
			return peer, peer, "invalid"
		}
		from, err := netip.ParseAddr(strings.TrimSpace(values[0]))
		if err != nil || from.Zone() != "" || !from.Unmap().IsGlobalUnicast() {
			return peer, peer, "invalid"
		}
		return from.Unmap().String(), peer, "forwarded"
	}
	return peer, peer, "untrusted"
}

// Preview 使用当前请求试读未保存的代理策略，不返回原始头字段或改变采集状态。
func (p PanelProxy) Preview(r *http.Request) (map[string]string, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	client, peer, state := p.resolve(r)
	return map[string]string{"IP": client, "Peer": peer, "State": state}, nil
}

// Observe 在响应结束后补充有限的管理审计信息，继续通过非阻塞队列写入。
func (s *Service) Observe(r *http.Request, status int, fromCPA bool, elapsed time.Duration) {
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
		host, peer, state := c.PanelProxy.resolve(r)
		if host == "" {
			return
		}
		ev, ok := classify(time.Now().Unix(), host, r.Method, r.URL.Path, status)
		if !ok {
			return
		}
		ev.Source = src.Name
		if ev.Operation != "" && !slices.Contains(c.DisabledOperations, ev.Operation) {
			ev.auditPanel(r, fromCPA, elapsed)
		}
		if state == "forwarded" {
			ev.Peer = peer
		}
		select {
		case s.inbox <- pending{c, ev}:
		default:
			s.dropped.Add(1)
		}
		return
	}
}
