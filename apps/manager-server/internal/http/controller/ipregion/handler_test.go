package ipregion

import (
	"net/http"
	"testing"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/app"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/ipregion"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/adminauth"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/monitoring"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/testutil"
)

func TestIPRegionAuthorization(t *testing.T) {
	cfg := testutil.NewConfig(t)
	st := testutil.NewStore(t, cfg)
	svc := monitoring.New(st)
	svc.IPRegions = ipregion.NewManager("", cfg.DataDir)
	defer svc.IPRegions.Close()
	h := &Handler{App: &app.Context{AdminAuthService: adminauth.New(cfg, st), MonitoringService: svc}}
	handler := http.HandlerFunc(h.Handle)
	for _, path := range []string{"/usage-service/ipregion/check", "/usage-service/ipregion/update"} {
		testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPost, path, "", ""), http.StatusUnauthorized)
		testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodGet, path, "", testutil.AdminKey), http.StatusMethodNotAllowed)
	}
	testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPost, "/usage-service/ipregion/update", "{}", testutil.AdminKey), http.StatusBadRequest)
}
