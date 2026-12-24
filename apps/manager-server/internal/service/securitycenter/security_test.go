package securitycenter

import (
	"context"
	"encoding/json"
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
