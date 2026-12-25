package securitycenter

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// 直连只依赖 Gin 访问行，不用未知参数或错误后缀补全对象。
func TestCPAAuditMetadata(t *testing.T) {
	for _, tc := range []struct{ method, path, op, target string }{
		{"GET", "credentials/download?name=user%2B1%40site.json&key=private", "files_download", "user+1@site.json"},
		{"GET", "credentials/download?name=a.json&name=b.json", "files_download", ""},
		{"GET", "credentials/download?name=..%2fa.json", "files_download", ""},
		{"GET", "credentials/download?name=a%0a.json", "files_download", ""},
		{"GET", "credentials/download?name="+strings.Repeat("x", 2048)+".json", "files_download", ""},
		{"GET", "credentials/models?name=a.json", "files_models", "a.json"},
		{"POST", "credentials/verify?name=demo.json", "files_verify", "demo.json"},
		{"PATCH", "credentials/status?name=spoof.json", "files_status", ""},
		{"DELETE", "credentials?all=1", "files_delete", "*"},
		{"POST", "requests/api-call?name=private.json", "api_call", ""},
		{"PATCH", "config?token=private", "config_write", ""},
	} {
		line := `[2026-12-25 12:00:00] [--------] [info ] [gin_logger.go:112] 200 | 12ms | 203.0.113.1 | ` + tc.method + ` "/v8/management/` + tc.path + `" | private`
		e, ok := parseLine(line, time.UTC)
		if !ok || e.Target != tc.target || e.Operation != tc.op || e.Audit != (AuditDetail{Duration: "12ms"}) || strings.Contains(e.Path, "?") {
			t.Fatal(e)
		}
		if denied, ok := parseLine(strings.Replace(line, "200 | 12ms", "403 | unknown", 1), time.UTC); !ok || denied.Target != "" || denied.Audit != (AuditDetail{}) {
			t.Fatal(denied)
		}
	}
}

// 零值应保留，非白名单字段不得写入。原始请求流必须可完整读取。
func TestPanelAuditMetadata(t *testing.T) {
	const payload = `{"name":"test.json","priority":0,"weight":4,"disabled":false,"proxy_url":"private","token":"private"}`
	r, err := http.NewRequest("PATCH", "/v0/management/auth-files/fields?name=spoof.json", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer private")
	r.Header.Set("Cookie", "private")
	r.Header.Set("User-Agent", "curl/8.6")
	r.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	e := Event{Operation: "files_fields"}
	e.auditPanel(r, true, time.Millisecond)
	a := e.Audit
	if e.Target != "test.json" || a.Priority == nil || *a.Priority != 0 || a.Weight == nil || *a.Weight != 4 || a.Disabled == nil || *a.Disabled ||
		a.UserAgent != "curl/8.6" || a.Language != "zh-CN" || a.Protocol != "HTTP/1.1" {
		t.Fatal(e)
	}
	if data, err := json.Marshal(e); err != nil || strings.Contains(string(data), "private") {
		t.Fatal(string(data), err)
	}
	if data, err := io.ReadAll(r.Body); err != nil || string(data) != payload {
		t.Fatal("request body changed", err)
	}
	r.GetBody = func() (io.ReadCloser, error) {
		t.Fatal("unexpected body read")
		return nil, nil
	}
	r.Header.Set("User-Agent", "Bearer private")
	for _, op := range []string{"files_upload", "files_download", "files_status"} {
		if op == "files_status" {
			r.ContentLength = 4097
		}
		e = Event{Operation: op}
		e.auditPanel(r, true, time.Second)
		if e.Audit.UserAgent != "" || e.Audit.Disabled != nil || (op != "files_download" && e.Target != "") {
			t.Fatal(e)
		}
	}
}
