package securitycenter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/app"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/adminauth"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/securitycenter"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/testutil"
)

func TestSecurityCenterAuthorization(t *testing.T) {
	t.Setenv("CPAMP_SECURITY_SOCKET", "")
	t.Setenv("CPAMP_SECURITY_CLEANUP_PASSWORD", "")
	cfg := testutil.NewConfig(t)
	st := testutil.NewStore(t, cfg)
	s, err := securitycenter.Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := New(&app.Context{AdminAuthService: adminauth.New(cfg, st), SecurityCenter: s})
	const path = "/usage-service/security-center"
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodGet, path+"/status", "", ""), 401)
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodGet, path+"/status", "", testutil.AdminKey), 200)
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPut, path, `{"Mode":"protect"}`, testutil.AdminKey), 503)
	for _, p := range []string{path, path + "/stop", path + "/preview", path + "/history/preview", path + "/history/clear", path + "/ban/preview", path + "/ban"} {
		testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, p, "{}", ""), 401)
	}
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, path+"/ban/preview", `{"IPs":["8.8.8.8","::1"]}`, testutil.AdminKey), 200)
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, path+"/ban/preview", `{"IPs":[]}`, testutil.AdminKey), 400)
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodGet, path, "", testutil.AdminKey), 200)
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPut, path, "{}", testutil.AdminKey), 400)

	// 历史清理仅接受管理员确认的日志范围，禁止将封禁历史作为目标。
	const preview, confirm = path + "/history/preview", path + "/history/clear"
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, preview, `{"Scope":"bans"}`, testutil.AdminKey), 400)
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, confirm, `{"Scope":"both"}`, testutil.AdminKey), 400)
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, path+"/stop", "{}", testutil.AdminKey), 405)
	rSettings := testutil.Request(t, h, http.MethodGet, path+"/settings", "", testutil.AdminKey)
	testutil.RequireStatus(t, rSettings, 200)
	var settings securitycenter.SettingsSnapshot
	testutil.DecodeJSON(t, rSettings, &settings)
	config, err := json.Marshal(settings.Config)
	if err != nil {
		t.Fatal(err)
	}
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPut, path, string(config), testutil.AdminKey), 200)
	r := testutil.Request(t, h, http.MethodPost, preview, `{"Scope":"audit"}`, testutil.AdminKey)
	testutil.RequireStatus(t, r, 200)
	var plan securitycenter.HistoryPreview
	testutil.DecodeJSON(t, r, &plan)
	if plan.Count != 1 || plan.Scope != "audit" || strings.Contains(r.Body.String(), "Password") {
		t.Fatal(plan)
	}
	body, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, confirm, string(body), ""), 401)
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, confirm, string(body), testutil.AdminKey), 200)
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, confirm, string(body), testutil.AdminKey), 400)
}

// 管理员仍可查看审计和封禁信息，但未解锁时不能读取或改写设置、试读来源或清理历史。
func TestSettingsSession(t *testing.T) {
	const password = " 设置-test-123 "
	t.Setenv("CPAMP_SECURITY_CLEANUP_PASSWORD", password)
	t.Setenv("CPAMP_SECURITY_SOCKET", "")
	cfg := testutil.NewConfig(t)
	st := testutil.NewStore(t, cfg)
	s, err := securitycenter.Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a := &app.Context{AdminAuthService: adminauth.New(cfg, st), SecurityCenter: s}
	h := New(a)
	const path = "/usage-service/security-center"
	const session = "/settings/session"
	request := func(method, suffix, body, token string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path+suffix, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+testutil.AdminKey)
		req.Header.Set("X-Security-Session", token)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		testutil.RequireStatus(t, rr, want)
		if strings.Contains(rr.Body.String(), password) || rr.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("unsafe settings response")
		}
		return rr
	}
	const credentials = `{"Password":"` + password + `"}`
	testutil.RequireStatus(t, testutil.Request(t, h, "POST", path+session, credentials, ""), 401)
	request("POST", session, "{}", "", 403)
	request("POST", session, `{"Password":"设置-test-123"}`, "", 403)
	board := request("GET", "", "", "", 200)
	var overview struct {
		Config                   map[string]any
		SettingsPasswordRequired bool
	}
	testutil.DecodeJSON(t, board, &overview)
	if !overview.SettingsPasswordRequired || len(overview.Config) != 2 || overview.Config["Mode"] != "off" || overview.Config["HasTrustedSource"] != false {
		t.Fatalf("unexpected public configuration: %v", overview.Config)
	}
	request("POST", "/ban/preview", `{"IPs":["8.8.8.8"]}`, "", 200)
	for _, token := range []string{"", "forged"} {
		request("GET", "/settings", "", token, 403)
		request("GET", "/status", "", token, 403)
		request("PUT", "", `{"Mode":"off"}`, token, 403)
		for _, p := range []string{"/preview", "/proxy/preview", "/stop", "/history/preview", "/history/clear"} {
			request("POST", p, credentials, token, 403)
		}
	}

	var issued struct{ Token string }
	testutil.DecodeJSON(t, request("POST", session, credentials, "", 200), &issued)
	token := issued.Token
	if token == "" {
		t.Fatal("missing session")
	}
	request("POST", "/stop", "{}", token, 405)
	var settings securitycenter.SettingsSnapshot
	testutil.DecodeJSON(t, request("GET", "/settings", "", token, 200), &settings)
	if settings.Config == nil || len(settings.Config.Sources) == 0 {
		t.Fatal("settings not returned")
	}
	for _, mode := range []string{"observe", "off"} {
		settings.Config.Mode = mode
		body, err := json.Marshal(settings.Config)
		if err != nil {
			t.Fatal(err)
		}
		request("PUT", "", string(body), "", 403)
		request("PUT", "", string(body), token, 200)
		if s.Settings().Config.Mode != mode {
			t.Fatal("mode did not change")
		}
	}
	preview := request("POST", "/history/preview", `{"Scope":"both"}`, token, 200)
	if strings.Contains(preview.Body.String(), "Password") {
		t.Fatal("cleanup should not prompt for a password")
	}
	plan := preview.Body.String()
	request("POST", "/history/clear", plan, "", 403)
	request("POST", "/history/clear", plan, token, 200)
	request("POST", "/history/clear", plan, token, 400)
	request("DELETE", session, "", token, 204)
	request("GET", "/settings", "", token, 403)
	testutil.DecodeJSON(t, request("POST", session, credentials, "", 200), &issued)
	h = New(a)
	request("GET", "/settings", "", issued.Token, 403)
}

// 设置令牌不能跨管理凭据复用，过期后必须重新验证。
func TestSettingsSessionExpiry(t *testing.T) {
	s := newSettingsSessions("secret")
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer first")
	token, ok := s.unlock(r, "secret")
	r.Header.Set("X-Security-Session", token)
	if !ok || !s.allowed(r) {
		t.Fatal("expected a live session")
	}
	r.Header.Set("Authorization", "Bearer second")
	if s.allowed(r) {
		t.Fatal("session accepted for another credential")
	}
	r.Header.Set("Authorization", "Bearer first")
	s.tokens.Add(sessionKey(r, token), time.Now().Add(-time.Second))
	if s.allowed(r) {
		t.Fatal("expired session accepted")
	}
}
