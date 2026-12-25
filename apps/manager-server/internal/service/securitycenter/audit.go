package securitycenter

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// AuditDetail 仅保存管理请求的有限元数据。指针区分未提供的字段和明确提交的零值。
type AuditDetail struct {
	Duration  string `json:",omitempty"`
	UserAgent string `json:",omitempty"`
	System    string `json:",omitempty"`
	Client    string `json:",omitempty"`
	Device    string `json:",omitempty"`
	Arch      string `json:",omitempty"`
	Bitness   string `json:",omitempty"`
	Language  string `json:",omitempty"`
	Protocol  string `json:",omitempty"`
	Disabled  *bool  `json:",omitempty"`
	Weight    *int   `json:",omitempty"`
	Priority  *int   `json:",omitempty"`
}

var (
	auditFileName = regexp.MustCompile(`(?i)^[\pL\pN._@+(), \[\]-]+\.json$`)
	auditAgent    = regexp.MustCompile(`^[ -~]+$`)
	auditLanguage = regexp.MustCompile(`^[a-zA-Z]{2,8}(-[a-zA-Z0-9]{1,8}){0,3}$`)
	auditSecret   = regexp.MustCompile(`(?i)bearer\s|basic\s|authorization|cookie|token[=: ]|secret[=: ]|password[=: ]|api[-_]?key[=: ]|sk-[a-z0-9_-]{12,}|eyJ[a-z0-9_-]+\.[a-z0-9_-]+\.`)
)

// 只允许单个文件名，拒绝路径、控制符和明显的密钥片段。
func auditName(name string) string {
	name = strings.TrimSpace(name)
	if len(name) > 192 || !auditFileName.MatchString(name) || auditSecret.MatchString(name) {
		return ""
	}
	return strings.Clone(name)
}

// 两端只解析确实使用查询参数的凭证接口。批量请求不把其中一个文件误报为唯一对象。
func (e *Event) auditQuery(raw string) {
	if raw == "" || len(raw) > 2048 || e.Kind == "auth" || e.Kind == "denied" {
		return
	}
	switch e.Operation {
	case "files_download", "files_models", "files_delete", "files_refresh", "files_verify":
	default:
		return
	}
	q, err := url.ParseQuery(raw)
	if err != nil || len(q["all"]) > 1 {
		return
	}
	all := q.Get("all")
	if (e.Operation == "files_delete" && (all == "true" || all == "1" || all == "*")) ||
		(e.Operation == "files_refresh" && all == "true") {
		e.Target = "*"
	} else if len(q["name"]) == 1 {
		e.Target = auditName(q.Get("name"))
	}
}

// 仅面板能看到客户端头。额外的客户端提示只保留规范化结果，原始 UA 单独做长度和敏感信息检查。
func (e *Event) auditPanel(r *http.Request, fromCPA bool, elapsed time.Duration) {
	e.Audit.Duration = elapsed.Round(time.Microsecond).String()
	e.Audit.Protocol = r.Proto
	e.Audit.readClientHints(r.Header)
	if ua := r.UserAgent(); len(ua) <= 256 && !auditSecret.MatchString(ua) && auditAgent.MatchString(ua) {
		e.Audit.UserAgent = strings.Clone(ua)
	}
	if lang := r.Header.Get("Accept-Language"); len(lang) <= 256 {
		first, _, _ := strings.Cut(lang, ",")
		tag, _, _ := strings.Cut(first, ";")
		if auditLanguage.MatchString(strings.TrimSpace(tag)) {
			e.Audit.Language = strings.Clone(strings.TrimSpace(tag))
		}
	}
	if !fromCPA || e.Kind == "auth" || e.Kind == "denied" {
		return
	}
	e.auditQuery(r.URL.RawQuery)
	switch e.Operation {
	case "files_status", "files_fields", "files_refresh", "files_delete":
		e.auditMutation(r)
	}
}

// 只读代理已缓冲的独立副本，不触碰 r.Body。缺少副本、超限或解析失败时仅省略附加信息。
func (e *Event) auditMutation(r *http.Request) {
	const limit = 4096
	if r.GetBody == nil || r.ContentLength <= 0 || r.ContentLength > limit {
		return
	}
	media, _, _ := strings.Cut(r.Header.Get("Content-Type"), "/")
	if strings.EqualFold(media, "multipart") || (e.Operation == "files_delete" && r.URL.RawQuery != "") {
		return
	}
	body, err := r.GetBody()
	if err != nil {
		return
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || len(raw) > limit {
		return
	}
	var patch struct {
		Name     string   `json:"name"`
		Names    []string `json:"names"`
		All      bool     `json:"all"`
		Disabled *bool    `json:"disabled"`
		Weight   *int     `json:"weight"`
		Priority *int     `json:"priority"`
	}
	if json.Unmarshal(raw, &patch) != nil {
		return
	}
	switch e.Operation {
	case "files_status":
		e.Audit.Disabled = patch.Disabled
	case "files_fields":
		e.Audit.Disabled, e.Audit.Weight, e.Audit.Priority = patch.Disabled, patch.Weight, patch.Priority
	case "files_refresh":
		if patch.All || e.Target == "*" {
			e.Target = "*"
			return
		}
	case "files_delete":
		if len(patch.Names) > 1 || (len(patch.Names) == 1 && patch.Name != "") {
			return
		}
		if len(patch.Names) == 1 {
			patch.Name = patch.Names[0]
		}
	}
	if patch.Name != "" {
		e.Target = auditName(patch.Name)
	}
}
