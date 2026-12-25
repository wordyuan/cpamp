package securitycenter

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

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
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, path+"/stop", "{}", testutil.AdminKey), 200)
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

// 额外密码不能代替管理员密钥。缺失、错误或伪造预览标志时都不能推进清理边界。
func TestCleanupPassword(t *testing.T) {
	const password = " 清理-test-123 "
	t.Setenv("CPAMP_SECURITY_CLEANUP_PASSWORD", password)
	cfg := testutil.NewConfig(t)
	st := testutil.NewStore(t, cfg)
	s, err := securitycenter.Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := New(&app.Context{AdminAuthService: adminauth.New(cfg, st), SecurityCenter: s})
	const path = "/usage-service/security-center"
	const preview, clear = path + "/history/preview", path + "/history/clear"
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, path+"/stop", "{}", testutil.AdminKey), 200)
	for _, scope := range []string{"events", "audit", "both"} {
		r := testutil.Request(t, h, http.MethodPost, preview, `{"Scope":"`+scope+`"}`, testutil.AdminKey)
		testutil.RequireStatus(t, r, 200)
		var plan struct {
			securitycenter.HistoryPreview
			PasswordRequired bool
		}
		testutil.DecodeJSON(t, r, &plan)
		if !plan.PasswordRequired || strings.Contains(r.Body.String(), password) {
			t.Fatal("unexpected cleanup password preview")
		}
		if scope != "events" && plan.Count != 1 {
			t.Fatal(plan)
		}
		request := func(fields map[string]any, key string, status int) {
			t.Helper()
			fields["Scope"], fields["ThroughID"], fields["Count"] = plan.Scope, plan.ThroughID, plan.Count
			body, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			result := testutil.Request(t, h, http.MethodPost, clear, string(body), key)
			testutil.RequireStatus(t, result, status)
			if strings.Contains(result.Body.String(), "Password") || strings.Contains(result.Body.String(), password) {
				t.Fatal("cleanup response exposed the password")
			}
			if status == 403 && !strings.Contains(result.Body.String(), "invalid_cleanup_password") {
				t.Fatal("missing password error code")
			}
		}
		request(map[string]any{}, testutil.AdminKey, 403)
		request(map[string]any{"Password": strings.TrimSpace(password)}, testutil.AdminKey, 403)
		request(map[string]any{"PasswordRequired": false}, testutil.AdminKey, 400)
		if scope == "both" {
			valid := map[string]any{"Password": password}
			request(valid, "", 401)
			request(valid, testutil.AdminKey, 200)
			request(valid, testutil.AdminKey, 400)
		}
	}
}
