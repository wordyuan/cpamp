package securitycenter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/model"
)

const sample = `[2026-12-23 13:48:41] [--------] [warn ] [gin_logger.go:112] 401 | 79ms | 8.8.4.4 | GET "/v0/management/config?secret=hidden"`

func TestSecurityCenterLogs(t *testing.T) {
	zone, _ := time.LoadLocation("Asia/Shanghai")
	e, ok := parseLine(sample, false, zone)
	if !ok || e.Kind != "auth" || e.Path != "/v0/management/config" {
		t.Fatal(e)
	}
	ng := `[23/Dec/2026:05:48:41 +0000] - 401 401 - GET https host "/v0/management/config?key=a" [Client 8.8.4.4] [Length 123]`
	if n, ok := parseLine(ng, true, nil); !ok || n != e {
		t.Fatal(n)
	}
	if d, _ := parseLine(strings.Replace(sample, "401", "403", 1), false, zone); d.Kind != "denied" {
		t.Fatal(d)
	}
	if _, ok := classify(0, "8.8.8.8", "GET", "/v1/responses", 429); ok {
		t.Fatal("quota counted")
	}
	if _, ok := classify(0, "8.8.8.8", "GET", "/ordinary", 404); ok {
		t.Fatal("404 counted")
	}
	c := defaults()
	c.Allow = []string{"8.8.4.0/24", "1.2.3.4"}
	for _, ip := range []string{"::1", "127.0.0.1", "172.22.0.1", "::ffff:8.8.4.4", "1.2.3.4", "104.16.12.2", "2606:4700::1"} {
		if c.eligible(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
	for _, path := range []string{"../data.key", "x/../main.log", "/root/a.log", "*.sqlite", "x\\a.log"} {
		if (Source{Name: "x", Kind: "npm", Interval: 5, Paths: []string{path}}).validate() == nil {
			t.Fatal(path)
		}
	}
}

func TestSecurityCenterCursorAndReplay(t *testing.T) {
	ctx := context.Background()
	line := strings.Replace(sample, "2026-12-23 13:48:41", time.Now().UTC().Format("2006-01-02 15:04:05"), 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" || r.URL.Path != "/v0/management/logs" {
			t.Error("bad request")
		}
		cur := r.URL.Query().Get("cursor")
		json.NewEncoder(w).Encode(map[string]any{"next-cursor": cur + "1", "cursor-reset": cur == "11", "lines": []string{line, line, line, line, line, line}})
	}))
	defer server.Close()
	dir := t.TempDir()
	bound := server.URL
	s, err := Open(dir, func(context.Context) (model.Setup, bool, error) {
		return model.Setup{CPAUpstreamURL: bound, ManagementKey: "fixture"}, true, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.socket = ""
	c := defaults()
	c.Mode = "observe"
	c.Rules[0].Count = 5
	c.Sources[0].Zone = "UTC"
	c.Sources[0].Trusted = true
	c.Sources[0].Binding = apiCheckpointKey(bound)
	if err = s.Save(ctx, c, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	cfg := s.cfg.Load()
	s.epoch = time.Now().Add(-time.Minute).UnixNano()
	for range 3 {
		if _, err = s.pollAPI(ctx, cfg, cfg.Sources[0], false); err != nil {
			t.Fatal(err)
		}
	}
	board, err := s.Board(ctx, url.Values{"tab": {"overview"}})
	if err != nil || board.Failures != 6 || board.Hosts != 1 || board.High != 2 || len(board.Trend) != 1 {
		t.Fatalf("%+v %v", board, err)
	}
	if _, err = s.Control(ctx, Command{Action: "ban", IP: "127.0.0.1", Jail: "manual", Reason: "test"}, "127.0.0.1"); err == nil {
		t.Fatal("banned loopback")
	}
	bound += "/replacement"
	if _, err = s.pollAPI(ctx, cfg, cfg.Sources[0], false); err != errBindingChanged {
		t.Fatal("trust carried over after changing CPA", err)
	}
	c.Mode = "off"
	if err = s.Save(ctx, c, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	s.Observe(httptest.NewRequest("GET", "/v0/management/config", nil), 401)
	if len(s.inbox) > 0 {
		t.Fatal("still enabled")
	}
	if err = s.record(ctx, cfg, []Event{{At: time.Now().Unix(), Kind: "auth"}}, "", "", false); err != nil {
		t.Fatal(err)
	}
	board, err = s.Board(ctx, url.Values{"tab": {"events"}})
	if err != nil || board.Total != 6 {
		t.Fatal(board.Total, err)
	}
}

func TestSecurityCenterFiles(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.root = dir
	ctx := context.Background()
	src := Source{Name: "logs", Kind: "cpa", Zone: "UTC", Enabled: true, Interval: 5, History: true, Paths: []string{"*.log", "a.log"}, Trusted: true}
	c := defaults()
	c.Sources = []Source{src}
	s.socket = filepath.Join(dir, "unavailable.sock")
	c.Mode = "protect"
	if err = s.Save(ctx, c, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	line := strings.Replace(sample, "2026-12-23 13:48:41", time.Now().UTC().Format("2006-01-02 15:04:05"), 1)
	for _, name := range []string{"a.log", "b.log"} {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat(line+"\n", 6)+line), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if preview, err := s.Preview(ctx, src); err != nil || preview["Matched"] != 12 {
		t.Fatal(preview, err)
	}
	s.epoch = time.Now().Add(-time.Minute).UnixNano()
	poll := func() { s.pollFiles(ctx, s.cfg.Load(), src, map[string]time.Time{}, map[string]bool{}) }
	poll()
	poll()
	v, err := s.Board(ctx, url.Values{"tab": {"events"}})
	if err != nil || v.Total != 12 {
		t.Fatal(v.Total, err)
	}
	b, err := s.Board(ctx, url.Values{"tab": {"bans"}})
	if err != nil || b.Total != 0 {
		t.Fatal("history triggered ban")
	}
	f, err := os.OpenFile(filepath.Join(dir, "a.log"), os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(f)
	f.Close()
	poll()
	v, err = s.Board(ctx, url.Values{"tab": {"events"}})
	if err != nil || v.Total != 13 {
		t.Fatal(v.Total, err)
	}
}

// 不同分页到达的验证请求应合并，成功不能撤销其他来源或扫描规则的任务。
func TestSecurityCenterLoginWindow(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := defaults()
	if c.Rules[0].Count != 10 {
		t.Fatal("unsafe initial threshold")
	}
	c.Mode = "protect"
	c.Sources = []Source{{Kind: "npm", Name: "panel-web", Enabled: true, Trusted: true, Interval: 10, Paths: []string{"panel.log"}},
		{Kind: "npm", Name: "other", Enabled: true, Trusted: true, Interval: 10, Paths: []string{"other.log"}}}
	s.socket = "unused"
	c.Rules[0].Count = 3
	c.Rules[1].Count = 2
	if err = s.Save(ctx, c, "peer"); err != nil {
		t.Fatal(err)
	}
	s.epoch = time.Now().Add(-time.Hour).UnixNano()
	at := time.Now().Unix() - 20
	const ip = "8.8.8.8"
	event := func(path string, status int, offset int64) Event {
		e, ok := classify(at+offset, ip, "GET", path, status)
		if !ok {
			t.Fatal(path)
		}
		e.Source = "panel-web"
		e.Eligible = true
		return e
	}
	record := func(events ...Event) {
		t.Helper()
		if err := s.record(ctx, s.cfg.Load(), events, "", "", false); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(kind string) {
		t.Helper()
		var got string
		if err := s.db.QueryRow("SELECT coalesce(max(kind),'') FROM pending_auto").Scan(&got); err != nil || got != kind {
			t.Fatalf("pending %q want %q: %v", got, kind, err)
		}
	}
	bad := event("/v0/management/config", 401, 0)
	fallback := event("/usage-service/config", 401, 1)
	poll := event("/v0/management/monitoring/analytics", 401, 1)
	nested := event("/v0/management/config/nested", 401, 1)
	success := event("/usage-service/config", 200, 3)
	record(bad)
	record(fallback, poll, poll, poll, nested, nested, nested)
	record(fallback)
	expect("")
	var alertsOnly int
	if err = s.db.QueryRow("SELECT count(*) FROM events WHERE kind='auth' AND risk=1 AND path='/v0/management/*'").Scan(&alertsOnly); err != nil || alertsOnly == 0 {
		t.Fatal("missing non-login alert", alertsOnly, err)
	}
	record(event("/v0/management/config", 401, 2))
	expect("auth")
	other := success
	other.Source = "other"
	record(other, event("/v0/management/api-keys", 200, 2))
	expect("auth")
	record(success)
	expect("")
	var alerts, failures int
	if err = s.db.QueryRow("SELECT sum(kind='auth'),sum(kind='access' AND path='/usage-service/config' AND risk=1) FROM events").Scan(&failures, &alerts); err != nil || alerts != 1 || failures != 10 {
		t.Fatal(failures, alerts, err)
	}
	// 已取消的任务即使已出队也不能继续写入操作意图或调用桥接。
	if _, err = s.control(ctx, Command{Action: "ban", Jail: "auto", IP: ip}, "panel-web", "auth", ""); err != nil {
		t.Fatal(err)
	}
	record(bad, bad, bad)
	expect("")
	later := event("/v0/management/config", 401, 5)
	record(later, later)
	expect("")
	record(later, event("/v0/management/config", 200, 6))
	expect("")
	scan := event("/.env", 404, 7)
	again := event("/v0/management/config", 401, 7)
	record(again, again, again)
	expect("auth")
	record(scan, scan)
	record(event("/usage-service/config", 200, 8))
	expect("scan")
}

// 容量不足时保留游标与历史，并允许修改保留天数及停用。
func TestSecurityCenterStorageAndLateEvents(t *testing.T) {
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	s.socket = "unused"
	c := defaults()
	c.Mode = "protect"
	c.Sources = []Source{{Kind: "npm", Name: "web", Enabled: true, Trusted: true, Interval: 10, Paths: []string{"web.log"}}}
	if err = s.Save(ctx, c, "peer"); err != nil {
		t.Fatal(err)
	}
	s.epoch = time.Now().Add(-time.Hour).UnixNano()
	e := Event{Source: "web", IP: "8.8.8.8", Kind: "auth", At: time.Now().Unix() - 200, Method: "GET", Path: "/usage-service/config", Status: 401, Eligible: true}
	if err = s.record(ctx, s.cfg.Load(), []Event{e}, "key", "one", false); err != nil {
		t.Fatal(err)
	}
	if s.late.Load() != 1 {
		t.Fatal("lost stale event metric")
	}
	s.storagePercent.Store(95)
	if err = s.record(ctx, s.cfg.Load(), []Event{e}, "key", "two", false); !errors.Is(err, errStoragePressure) {
		t.Fatal(err)
	}
	if cur, _ := s.checkpoint(ctx, "key"); cur != "one" {
		t.Fatal(cur)
	}
	c.Days = 7
	if err = s.Save(ctx, c, "peer"); err != nil {
		t.Fatal(err)
	}
	d, err := s.Board(ctx, url.Values{"tab": {"events"}})
	if err != nil || !d.CollectionPaused || d.Total != 1 || d.Late != 1 {
		t.Fatal(err, d)
	}
	if err = s.measureStorage(ctx); err != nil {
		t.Fatal(err)
	}
	if err = s.record(ctx, s.cfg.Load(), []Event{e}, "key", "two", false); err != nil {
		t.Fatal(err)
	}
	if err = s.Stop(ctx, "peer"); err != nil {
		t.Fatal(err)
	}
}

// 单条超限时只提交响应内确认的游标，截断或无进展响应不能丢失后续日志。
func TestSecurityCenterOversizedCursorRecovery(t *testing.T) {
	ctx := context.Background()
	huge := strings.Repeat("x", 2<<20)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("cursor") {
		case "before":
			json.NewEncoder(w).Encode(map[string]any{"lines": []string{huge}, "next-cursor": "after"})
		case "after":
			line := strings.Replace(sample, "2026-12-23 13:48:41", time.Now().UTC().Format("2006-01-02 15:04:05"), 1)
			json.NewEncoder(w).Encode(map[string]any{"lines": []string{line}, "next-cursor": "done"})
		default:
			json.NewEncoder(w).Encode(map[string]any{"lines": []string{huge}, "next-cursor": "done"})
		}
	}))
	defer server.Close()
	s, err := Open(t.TempDir(), func(context.Context) (model.Setup, bool, error) {
		return model.Setup{CPAUpstreamURL: server.URL, ManagementKey: "fixture"}, true, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := defaults()
	c.Mode = "observe"
	c.Sources[0].Zone = "UTC"
	if err = s.Save(ctx, c, "peer"); err != nil {
		t.Fatal(err)
	}
	src := c.Sources[0]
	key := apiCheckpointKey(server.URL)
	if _, err = s.db.Exec("INSERT INTO state VALUES(?,?)", key, "before"); err != nil {
		t.Fatal(err)
	}
	page, err := s.pollAPI(ctx, s.cfg.Load(), src, false)
	if err != nil || page.Skipped != 1 || !page.More || page.Matched != 0 {
		t.Fatal(page, err)
	}
	if cur, _ := s.checkpoint(ctx, key); cur != "after" {
		t.Fatal(cur)
	}
	page, err = s.pollAPI(ctx, s.cfg.Load(), src, false)
	if err != nil || page.Matched != 1 {
		t.Fatal(page, err)
	}
	if _, err = s.pollAPI(ctx, s.cfg.Load(), src, false); !errors.Is(err, errOversized) {
		t.Fatal(err)
	}
	if cur, _ := s.checkpoint(ctx, key); cur != "done" {
		t.Fatal(cur)
	}
}
