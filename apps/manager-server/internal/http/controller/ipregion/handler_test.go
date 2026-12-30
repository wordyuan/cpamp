package ipregion

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
	for _, path := range []string{"/usage-service/ipregion/status", "/usage-service/ipregion/test"} {
		testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodGet, path, "", ""), http.StatusUnauthorized)
		testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPost, path, "", testutil.AdminKey), http.StatusMethodNotAllowed)
	}
	for _, path := range []string{"/usage-service/ipregion/lookup", "/usage-service/ipregion/check", "/usage-service/ipregion/update", "/usage-service/ipregion/select", "/usage-service/ipregion/delete", "/usage-service/ipregion/upload"} {
		testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPost, path, "", ""), http.StatusUnauthorized)
		testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodGet, path, "", testutil.AdminKey), http.StatusMethodNotAllowed)
	}
	status := testutil.Request(t, handler, http.MethodGet, "/usage-service/ipregion/status", "", testutil.AdminKey)
	testutil.RequireStatus(t, status, http.StatusOK)
	var databases [2]ipregion.DatabaseStatus
	testutil.DecodeJSON(t, status, &databases)
	prefix := "/usage-service/ipregion/"
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		testutil.RequireStatus(t, testutil.Request(t, handler, method, prefix+"display", "", ""), http.StatusUnauthorized)
	}
	display := testutil.Request(t, handler, http.MethodGet, prefix+"display", "", testutil.AdminKey)
	testutil.RequireStatus(t, display, http.StatusOK)
	body := `{"previous":` + display.Body.String() + `,"next":{"city":true,"style":"single","truncate":true}}`
	testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPost, prefix+"display", body, testutil.AdminKey), http.StatusOK)
	testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPost, prefix+"display", body, testutil.AdminKey), http.StatusConflict)
	locations := testutil.Request(t, handler, http.MethodPost, prefix+"lookup", `["127.0.0.1","127.0.0.1","","::1"]`, testutil.AdminKey)
	testutil.RequireStatus(t, locations, http.StatusOK)
	var byIP map[string]ipregion.Location
	testutil.DecodeJSON(t, locations, &byIP)
	if len(byIP) != 2 || byIP["127.0.0.1"].Region != "local" || byIP["::1"].Region != "local" {
		t.Fatalf("unexpected batch: %+v", byIP)
	}
	for _, body := range []string{"[]", "invalid", `["::1"][]`, `["::1"]` + strings.Repeat(" ", 4096), "[" + strings.Repeat(`"::1",`, 50) + `"::1"]`} {
		testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPost, prefix+"lookup", body, testutil.AdminKey), http.StatusBadRequest)
	}
	params := "?family=ipv4&revision=" + databases[0].Revision
	req := httptest.NewRequest(http.MethodPost, prefix+"upload"+params+"&name=slow.xdb", timedOutBody{})
	req.Header.Set("Authorization", "Bearer "+testutil.AdminKey)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	testutil.RequireStatus(t, rr, http.StatusRequestTimeout)
	for _, path := range []string{"upload" + params + "&name=bad.xdb", "select" + params + "&source=custom", "delete" + params} {
		testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPost, prefix+path, "invalid", testutil.AdminKey), http.StatusBadRequest)
	}
	testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodGet, prefix+"test?ip=invalid", "", testutil.AdminKey), http.StatusBadRequest)
	testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodGet, prefix+"test?ip=127.0.0.1", "", testutil.AdminKey), http.StatusOK)
	testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPost, "/usage-service/ipregion/update", "{}", testutil.AdminKey), http.StatusBadRequest)
}

// 模拟请求体在传输中触发读取期限。
type timedOutBody struct{}

func (timedOutBody) Read([]byte) (int, error) { return 0, os.ErrDeadlineExceeded }

// 复用可选的真实 XDB，验证二进制请求、版本绑定、预览及独立切换的 HTTP 契约。
func TestIPRegionUploadAndApply(t *testing.T) {
	dir := os.Getenv("IP2REGION_TEST_DIR")
	if dir == "" {
		t.Skip("set IP2REGION_TEST_DIR to test official xdb files")
	}
	cfg := testutil.NewConfig(t)
	st := testutil.NewStore(t, cfg)
	svc := monitoring.New(st)
	svc.IPRegions = ipregion.NewManager("", cfg.DataDir)
	defer svc.IPRegions.Close()
	h := &Handler{App: &app.Context{AdminAuthService: adminauth.New(cfg, st), MonitoringService: svc}}
	handler := http.HandlerFunc(h.Handle)
	const prefix = "/usage-service/ipregion/"
	state := func() [2]ipregion.DatabaseStatus {
		t.Helper()
		rr := testutil.Request(t, handler, http.MethodGet, prefix+"status", "", testutil.AdminKey)
		testutil.RequireStatus(t, rr, http.StatusOK)
		var status [2]ipregion.DatabaseStatus
		testutil.DecodeJSON(t, rr, &status)
		return status
	}
	for i, family := range []string{"ipv4", "ipv6"} {
		file := []string{"ip2region_v4.xdb", "ip2region_v6.xdb"}[i]
		ip := []string{"113.92.157.29", "240e:3b7:3272:d8d0:db09:c067:8d59:539e"}[i]
		data, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		before := state()
		params := "?family=" + family + "&revision="
		req := httptest.NewRequest(http.MethodPost, prefix+"upload"+params+before[i].Revision+"&name="+file, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+testutil.AdminKey)
		req.Header.Set("Content-Type", "application/octet-stream")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		testutil.RequireStatus(t, rr, http.StatusOK)
		uploaded := state()
		if uploaded[i].Active != nil || uploaded[i].Custom == nil || uploaded[1-i].Revision != before[1-i].Revision {
			t.Fatal("unexpected activation or cross-family change")
		}
		query := params + uploaded[i].Revision + "&format=mapped&mapping=%7B%22country%22%3A1%2C%22province%22%3A2%2C%22city%22%3A3%2C%22isp%22%3A4%7D"
		testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPost, prefix+"select"+params+uploaded[i].Revision+"&source=custom&format=mapped&mapping=bad", "", testutil.AdminKey), http.StatusBadRequest)
		rr = testutil.Request(t, handler, http.MethodGet, prefix+"test"+query+"&target=candidate&ip="+ip, "", testutil.AdminKey)
		testutil.RequireStatus(t, rr, http.StatusOK)
		var p ipregion.Preview
		testutil.DecodeJSON(t, rr, &p)
		if p.Raw == "" || p.Region == "" || p.Family != family {
			t.Fatalf("invalid preview: %+v", p)
		}
		testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPost, prefix+"select"+query+"&source=custom", "", testutil.AdminKey), http.StatusOK)
		testutil.RequireStatus(t, testutil.Request(t, handler, http.MethodPost, prefix+"delete"+query, "", testutil.AdminKey), http.StatusConflict)
		if svc.IPRegions.Lookup(ip) != p.Result {
			t.Fatal("live lookup differs from preview")
		}
	}
}
