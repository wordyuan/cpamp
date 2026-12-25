package securitycenter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/model"
)

// 使用临时 Unix socket 验证桥接失败、重启重试和停用，不连接真实 Fail2ban。
func TestSecurityCenterQueueRecovery(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	socketDir, err := os.MkdirTemp("", "queue-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(socketDir)
	socket := filepath.Join(socketDir, "b")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	commands := make(chan Command, 32)
	go func() {
		first := true
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var cmd Command
			if json.NewDecoder(conn).Decode(&cmd) == nil {
				commands <- cmd
				json.NewEncoder(conn).Encode(Result{OK: !first})
				first = false
			}
			conn.Close()
		}
	}()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	open := func() *Service {
		s, err := Open(dir, nil, nil)
		check(err)
		s.socket = socket
		return s
	}
	s := open()
	defer func() { s.Close() }()
	c := defaults()
	c.Mode = "protect"
	c.Sources = []Source{{Kind: "cpa", Zone: "UTC", Name: "CPA", Paths: []string{"main.log"}, Enabled: true, Trusted: true, Interval: 300}}
	check(s.Save(ctx, c, "local"))
	enqueue := func(start, count int, age int64, replay bool) {
		s.epoch = time.Now().Add(-time.Hour).UnixNano()
		var events []Event
		for i := start; i < start+count; i++ {
			for range c.Rules[0].Count {
				events = append(events, Event{IP: fmt.Sprintf("8.8.8.%d", i), Source: "CPA", Kind: "auth", Status: 401, Method: "GET", Path: "/v0/management/config", Eligible: true, At: time.Now().Unix() - age})
			}
		}
		check(s.record(ctx, s.cfg.Load(), events, "cursor-test", "done", replay))
	}
	pendingCount := func(n int) {
		t.Helper()
		var actual int
		check(s.db.QueryRow("SELECT count(*) FROM pending_auto").Scan(&actual))
		if actual != n {
			t.Fatalf("pending: got %d want %d", actual, n)
		}
	}
	enqueue(20, 1, 180, true)
	enqueue(21, 1, 400, false)
	pendingCount(0)
	enqueue(1, 12, 180, false)
	pendingCount(12)
	if len(commands) != 0 {
		t.Fatal("blocking bridge call")
	}
	ok, err := s.nextBan(ctx, s.cfg.Load())
	if !ok || err == nil {
		t.Fatal("first failure lost")
	}
	first := <-commands
	for range 11 {
		ok, err = s.nextBan(ctx, s.cfg.Load())
		check(err)
		if !ok || (<-commands).IP == first.IP {
			t.Fatal("failure blocked other tasks")
		}
	}
	pendingCount(1)
	check(s.Close())
	s = open()
	pendingCount(1)
	_, err = s.db.Exec("UPDATE pending_auto SET due=0")
	check(err)
	ok, err = s.nextBan(ctx, s.cfg.Load())
	check(err)
	if !ok || (<-commands).IP != first.IP {
		t.Fatal("retry after restart")
	}
	pendingCount(0)
	enqueue(30, 1, 0, false)
	pendingCount(1)
	_, err = s.Control(ctx, Command{Action: "unban", IP: "8.8.8.30"}, "peer")
	check(err)
	if (<-commands).Action != "unban" {
		t.Fatal("unban")
	}
	pendingCount(0)
	enqueue(30, 1, 0, false)
	pendingCount(0)
	// 冷却结束后才到达的旧日志也不应补封。
	_, err = s.db.Exec("UPDATE events SET at=at-120 WHERE kind='unban'")
	check(err)
	enqueue(30, 1, 180, false)
	pendingCount(0)
	enqueue(31, 1, 0, false)
	pendingCount(1)
	c.Days = 15
	check(s.Save(ctx, c, "peer"))
	pendingCount(1)
	c.Allow = []string{"8.8.8.31"}
	check(s.Save(ctx, c, "peer"))
	pendingCount(0)
	enqueue(31, 1, 0, false)
	pendingCount(0)
	enqueue(32, 1, 0, false)
	pendingCount(1)
	_, err = s.db.Exec("PRAGMA query_only=ON")
	check(err)
	off := *s.Settings().Config
	off.Mode = "off"
	if s.Save(ctx, off, "peer") == nil || s.cfg.Load().Mode != "off" {
		t.Fatal("read-only stop")
	}
	result, err := s.Control(ctx, Command{Action: "unban", IP: "8.8.8.32"}, "peer")
	check(err)
	if !result.AuditWarning || !result.OK || (<-commands).Action != "unban" {
		t.Fatal("emergency release")
	}
	check(s.Close())
	s = open()
	if s.cfg.Load().Mode != "off" || !s.stopWarning.Load() {
		t.Fatal("resumed after storage failure")
	}
	check(s.Save(ctx, c, "peer"))
	pendingCount(0)
	check(s.measureStorage(ctx))
	if s.stopWarning.Load() {
		t.Fatal("stop warning after recovery")
	}
}

func TestSecurityCenterPreviewAndPageLimits(t *testing.T) {
	ctx := context.Background()
	var oversized atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cursor") != "previous" {
			t.Error("unexpected cursor")
		}
		if oversized.Load() || r.URL.Query().Get("limit") == "500" {
			fmt.Fprint(w, strings.Repeat("a", (2<<20)+1))
			return
		}
		fmt.Fprint(w, `{"next-cursor":"new","lines":[]}`)
	}))
	defer server.Close()
	base := server.URL
	s, err := Open(t.TempDir(), func(context.Context) (model.Setup, bool, error) {
		return model.Setup{CPAUpstreamURL: base, ManagementKey: "test"}, true, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	key := apiCheckpointKey(base)
	if _, err = s.db.Exec("INSERT INTO state VALUES(?,?)", key, "previous"); err != nil {
		t.Fatal(err)
	}
	c := defaults()
	c.Mode = "observe"
	src := &c.Sources[0]
	src.Trusted = true
	if !errors.Is(s.Save(ctx, c, "peer"), errBindingChanged) {
		t.Fatal("missing binding accepted")
	}
	src.Binding = key
	if err = s.Save(ctx, c, "peer"); err != nil {
		t.Fatal(err)
	}
	oversized.Store(true)
	if _, err = s.pollAPI(ctx, s.cfg.Load(), *src, false); !errors.Is(err, errOversized) {
		t.Fatal(err)
	}
	if cur, _ := s.checkpoint(ctx, key); cur != "previous" {
		t.Fatal(cur)
	}
	oversized.Store(false)
	if _, err = s.pollAPI(ctx, s.cfg.Load(), *src, false); err != nil {
		t.Fatal(err)
	}
	if cur, _ := s.checkpoint(ctx, key); cur != "new" {
		t.Fatal(cur)
	}
	off := *s.Settings().Config
	off.Mode = "off"
	if err = s.Save(ctx, off, "peer"); err != nil {
		t.Fatal(err)
	}
	if s.cfg.Load().Sources[0].Trusted {
		t.Fatal("trust retained")
	}
	base += "/changed"
	if !errors.Is(s.Save(ctx, c, "peer"), errBindingChanged) {
		t.Fatal("stale trust accepted")
	}
}

func TestSecurityCenterReadOnlyRoutesAndCache(t *testing.T) {
	for _, path := range []string{"/v0/management/monitoring/analytics", "/v0/management/cpa-connection/validate", "/v0/management/quota-snapshots/query", "/usage-service/updates/check", "/usage-service/ipregion/check"} {
		if _, ok := classify(1, "8.8.8.8", "POST", path, 200); ok {
			t.Fatal(path)
		}
		if e, ok := classify(1, "8.8.8.8", "POST", path, 401); !ok || e.Kind != "auth" {
			t.Fatal(path)
		}
	}
	src := Source{Kind: "cpa", Zone: "UTC", ExcludeScans: true}
	scan := strings.NewReplacer("401", "404", "/v0/management/config", "/.env").Replace(sample)
	if len(src.parse([]string{scan, sample, sample})) != 2 {
		t.Fatal("scan ownership or same-second events")
	}
	ctx := context.Background()
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := defaults()
	c.Mode = "observe"
	if err = s.Save(ctx, c, "peer"); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"tab": {"overview"}}
	if _, err = s.Board(ctx, q); err != nil {
		t.Fatal(err)
	}
	s.dropped.Add(5)
	if err = s.record(ctx, s.cfg.Load(), []Event{{At: time.Now().Unix(), Kind: "auth", Source: "CPA", IP: "8.8.8.8"}}, "", "", false); err != nil {
		t.Fatal(err)
	}
	d, err := s.Board(ctx, q)
	if err != nil || d.Failures != 0 || d.Dropped != 5 {
		t.Fatal(d, err)
	}
	q.Set("ip", "8.8.8.8")
	d, err = s.Board(ctx, q)
	if err != nil || d.Failures != 1 {
		t.Fatal(d, err)
	}
	q.Del("ip")
	s.overviews[1].until = time.Time{}
	d, err = s.Board(ctx, q)
	if err != nil || d.Failures != 1 {
		t.Fatal(d, err)
	}
}
