package securitycenter

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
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

// 只采集 CPA 或关闭全部管理操作时，面板不应请求额外设备信息。
func TestPanelClientHintsRequireEnabledAudit(t *testing.T) {
	var s Service
	c := defaults()
	c.Mode = "observe"
	c.Sources[1].Enabled = false
	s.cfg.Store(&c)
	if s.PanelClientHints() != "" {
		t.Fatal("panel source disabled")
	}
	c.Sources[1].Enabled = true
	c.DisabledOperations = []string{"other_read", "other_write"}
	for _, op := range operationRoutes {
		if !slices.Contains(c.DisabledOperations, op) {
			c.DisabledOperations = append(c.DisabledOperations, op)
		}
	}
	if s.PanelClientHints() != "" {
		t.Fatal("all audit operations disabled")
	}
	c.DisabledOperations = slices.DeleteFunc(c.DisabledOperations, func(op string) bool { return op == "yaml_read" })
	if s.PanelClientHints() == "" {
		t.Fatal("one enabled operation should request hints")
	}
}

// 系统合约号和 Windows 发行版本不同。提示缺失或有歧义时保留平台名。
func TestPanelClientHints(t *testing.T) {
	h := make(http.Header)
	h.Set("Sec-CH-UA-Platform", `"Windows"`)
	for version, want := range map[string]string{
		"": "Windows", `"0.0.0"`: "Windows", `"1.0.0"`: "Windows 10", `"10.0.0"`: "Windows 10",
		`"12.0.0"`: "Windows", `"13.0.0"`: "Windows 11", `"19.0.0"`: "Windows 11", "15.0.0": "Windows",
	} {
		h.Set("Sec-CH-UA-Platform-Version", version)
		if got := hintedSystem(h); got != want {
			t.Errorf("system for %q = %q, want %q", version, got, want)
		}
	}
	h.Set("Sec-CH-UA-Platform", `"Android"`)
	h.Set("Sec-CH-UA-Platform-Version", `"15.0.0"`)
	h.Set("Sec-CH-UA", `"Not;A=Brand";v="99", "Google Chrome";v="132", "Chromium";v="132"`)
	h.Set("Sec-CH-UA-Mobile", "?1")
	h.Set("Sec-CH-UA-Arch", `"arm"`)
	h.Set("Sec-CH-UA-Bitness", `"64"`)
	var a AuditDetail
	a.readClientHints(h)
	if a != (AuditDetail{System: "Android 15.0.0", Client: "Google Chrome 132", Device: "Mobile", Arch: "arm", Bitness: "64"}) {
		t.Fatal(a)
	}
	h.Set("Sec-CH-UA-Form-Factors", `"Tablet"`)
	h.Set("Sec-CH-UA-Mobile", "?0")
	h.Set("Sec-CH-UA-Full-Version-List", `"Not/A)Brand";v="8.0.0.0", "Google Chrome";v="132.0.4567.89"`)
	var tablet AuditDetail
	tablet.readClientHints(h)
	if tablet.Device != "Tablet" || tablet.Client != "Google Chrome 132.0.4567.89" {
		t.Fatal(tablet)
	}
}

// 异常或带有敏感片段的提示不能直接入库，重复请求头也不能取首个值。
func TestPanelRejectsUnsafeHints(t *testing.T) {
	h := make(http.Header)
	h.Set("Sec-CH-UA-Platform", `"Windows"`)
	h.Add("Sec-CH-UA-Platform", `"Linux"`)
	h.Set("Sec-CH-UA-Platform-Version", `"15.0.0"`)
	h.Set("Sec-CH-UA-Arch", `"token=private"`)
	h.Set("Sec-CH-UA-Bitness", `"128"`)
	h.Set("Sec-CH-UA-Form-Factors", `"Desktop<script>"`)
	h.Set("Sec-CH-UA-Mobile", "?0")
	for _, brands := range []string{
		`"Private";v="1.0.0", "Chromium";v="132"`,
		`"Microsoft Edge";v="159.0.0.token=private"`,
		`"Microsoft Edge";v="159", "Google Chrome";v="132"`,
		strings.Repeat("x", 512) + `, "Google Chrome";v="132"`,
	} {
		h.Set("Sec-CH-UA-Full-Version-List", brands)
		var a AuditDetail
		a.readClientHints(h)
		if a != (AuditDetail{}) {
			t.Fatal(a)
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
