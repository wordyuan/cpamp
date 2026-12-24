package router

import (
	"net/http"
	"testing"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/app"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/adminauth"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/securitycenter"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/testutil"
)

func TestSecurityCenterRouterDegradesIndependently(t *testing.T) {
	cfg := testutil.NewConfig(t)
	a := &app.Context{Config: cfg, AdminAuthService: adminauth.New(cfg, testutil.NewStore(t, cfg))}
	h := New(a)
	const path = "/usage-service/security-center"
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodGet, "/health", "", ""), 200)
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodGet, path, "", testutil.AdminKey), 503)
	s, err := securitycenter.Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a.SecurityCenter = s
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodGet, path, "", testutil.AdminKey), 200)
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, path+"/ban", "{}", ""), 401)
}
