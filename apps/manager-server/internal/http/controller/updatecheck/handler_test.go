package updatecheck

import (
	"net/http"
	"testing"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/app"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/adminauth"
	updates "github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/updatecheck"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/testutil"
)

func TestForkChannelRequiresAuthorizationAndPersists(t *testing.T) {
	cfg := testutil.NewConfig(t)
	st := testutil.NewStore(t, cfg)
	// dev 不会请求远端，可以独立验证鉴权、通道白名单和 SQLite 偏好保存。
	h := &Handler{App: &app.Context{
		AdminAuthService:   adminauth.New(cfg, st),
		UpdateCheckService: updates.New(st, "dev", "", false),
	}}
	handler := http.HandlerFunc(h.Handle)
	const path = "/usage-service/updates/channel"
	const body = `{"channel_preference":"fork"}`
	testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPut, path, body, ""), http.StatusUnauthorized)
	invalid := `{"channel_preference":"https://example.invalid"}`
	testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPut, path, invalid, testutil.AdminKey), http.StatusBadRequest)
	res := testutil.Request(t, handler, http.MethodPut, path, body, testutil.AdminKey)
	testutil.RequireStatus(t, res, http.StatusOK)
	h.App.UpdateCheckService = updates.New(st, "v1.14.14", "", false)
	res = testutil.Request(t, handler, http.MethodGet, "/usage-service/updates", "", testutil.AdminKey)
	testutil.RequireStatus(t, res, http.StatusOK)
	var status updates.Status
	testutil.DecodeJSON(t, res, &status)
	if status.ChannelPreference != "fork" || status.Channel != "fork" || status.Target != nil {
		t.Fatalf("unexpected persisted channel: %+v", status)
	}
}
