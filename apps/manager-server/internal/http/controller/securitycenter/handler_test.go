package securitycenter

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/app"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/adminauth"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/securitycenter"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/testutil"
)

func TestSecurityCenterAuthorization(t *testing.T) {
	t.Setenv("CPAMP_SECURITY_SOCKET", "")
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
	if plan.Count != 1 || plan.Scope != "audit" {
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
