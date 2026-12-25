package router

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/app"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/adminauth"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/managerconfig"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/proxy"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/service/securitycenter"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/testutil"
)

// 按生产启动顺序先注册路由再挂载安全中心。旧版独立采集配置也应保留面板的访客 IP 和请求详情。
func TestSecurityCenterIndependentLogs(t *testing.T) {
	const login = "/v0/management/config"
	const yaml = "/v0/management/config.yaml"
	const files = "/v0/management/auth-files"
	const refresh = `{"name":"demo.json","token":"private"}`
	const denied = "/v0/management/api-keys"
	stamp := time.Now().UTC().Format(time.DateTime)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0/management/logs":
			lines := []string{
				fmt.Sprintf(`[%s] [--------] [warn ] [gin_logger.go:112] 401 | 1ms | 203.0.113.1 | GET     "%s"`, stamp, login),
				fmt.Sprintf(`[%s] [--------] [info ] [gin_logger.go:114] 200 | 1ms | 203.0.113.1 | PUT     "%s.yaml"`, stamp, login),
			}
			if r.URL.Query().Get("cursor") != "" {
				lines = nil
			}
			if err := json.NewEncoder(w).Encode(map[string]any{"lines": lines, "next-cursor": "end"}); err != nil {
				t.Error(err)
			}
		case yaml:
			w.WriteHeader(http.StatusOK)
		case files + "/refresh":
			if body, err := io.ReadAll(r.Body); err != nil || string(body) != refresh {
				t.Errorf("refresh body changed: %s, %v", body, err)
			}
			w.WriteHeader(http.StatusOK)
		case files:
			_, _ = io.WriteString(w, `[{"id":"runtime-1","name":"shared.json","provider":"codex","auth_index":"auth-1"}]`)
		case files + "/fields":
			var patch map[string]any
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil || patch["name"] != "runtime-1" || patch["priority"] != float64(0) {
				t.Errorf("unexpected forwarded patch: %v, %v", patch, err)
			}
			w.WriteHeader(http.StatusOK)
		case denied, "/v1/models":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			t.Errorf("unexpected upstream request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()
	cfg := testutil.NewConfig(t)
	cfg.CPAUpstreamURL, cfg.ManagementKey = upstream.URL, "upstream-key"
	st := testutil.NewStore(t, cfg)
	mc := managerconfig.New(cfg, st, nil)
	a := &app.Context{Config: cfg, Store: st, ManagerConfigService: mc,
		ProxyService: proxy.New(mc, st), AdminAuthService: adminauth.New(cfg, st)}
	h := New(a)
	s, err := securitycenter.Open(t.TempDir(), mc.ResolveSetup, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a.SecurityCenter = s
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	board := func(source string) securitycenter.Dashboard {
		t.Helper()
		d, err := s.Board(ctx, url.Values{"tab": {"audit"}, "source": {source}})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	c := *board("").Config
	c.Mode, c.ForwardedLogSource = "observe", "CPA"
	c.PanelProxy = securitycenter.PanelProxy{Header: "CF-Connecting-IP", Peers: []string{"172.24.0.1"}}
	c.Sources = append([]securitycenter.Source(nil), c.Sources...)
	c.Sources[0].Zone, c.Sources[0].History = "UTC", true
	if err := s.Save(ctx, c, "admin"); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()
	defer func() { cancel(); <-done }()
	for board("CPA").Health["CPA"].At == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	d := board("CPA")
	if d.Total != 2 || d.Events[0].Audit.Duration != "1ms" || d.Events[0].Operation != "yaml_write" || d.Events[1].Kind != "auth" || d.Events[1].IP != "203.0.113.1" {
		t.Fatal(d.Events, d.Health)
	}
	req := httptest.NewRequest(http.MethodGet, yaml, nil)
	req.RemoteAddr = "172.24.0.1:12345"
	req.Header.Set("Authorization", "Bearer "+testutil.AdminKey)
	req.Header.Set("CF-Connecting-IP", "203.0.113.9")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0) Chrome/132.0.0.0")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	testutil.RequireStatus(t, rec, http.StatusOK)
	request := func(path, key string, status int) {
		t.Helper()
		testutil.RequireStatus(t, testutil.Request(t, h, http.MethodGet, path, "", key), status)
	}
	// 代理会把真实文件名改写成运行时标识，审计仍应保留零优先级，不把标识当成文件名。
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPatch, files+"/fields", `{"name":"shared.json","priority":0}`, testutil.AdminKey), 200)
	testutil.RequireStatus(t, testutil.Request(t, h, http.MethodPost, files+"/refresh", refresh, testutil.AdminKey), 200)
	request(files, testutil.AdminKey, 200)
	request(denied, testutil.AdminKey, 401)
	request("/v1/models", "", 401)
	request(denied, "", 401)
	upstream.Close()
	request(files, testutil.AdminKey, 502)
	// 最后写入一个面板本地请求作为队列排空的标志。
	request(login, "", 401)
	for {
		d = board("CPAMP")
		if len(d.Events) > 0 && d.Events[0].Path == login {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if d.Total != 8 || len(d.Events) != 8 {
		t.Fatal(d.Events)
	}
	read := d.Events[7]
	if read.Path != yaml || read.Operation != "yaml_read" || read.IP != "203.0.113.9" || read.Peer != "172.24.0.1" ||
		read.Audit.UserAgent != req.UserAgent() || read.Audit.Protocol != req.Proto || read.Audit.Duration == "" {
		t.Fatal(read)
	}
	if d.Events[6].Target != "" || d.Events[6].Audit.Priority == nil || *d.Events[6].Audit.Priority != 0 ||
		d.Events[5].Target != "demo.json" || d.Events[5].Audit.Duration == "" ||
		d.Events[1].Path != files || d.Events[1].Status != 502 ||
		d.Events[2].Path != denied || d.Events[2].Status != 401 ||
		d.Events[3].Path != denied || d.Events[3].Status != 401 ||
		d.Events[4].Path != files || d.Events[4].Status != 200 {
		t.Fatal(d.Events)
	}
}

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
