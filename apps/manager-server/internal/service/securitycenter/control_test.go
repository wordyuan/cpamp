package securitycenter

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSecurityCenterBridgeRules(t *testing.T) {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "sc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	socket := filepath.Join(dir, "s")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	commands := make(chan Command, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var cmd Command
			if json.NewDecoder(conn).Decode(&cmd) == nil {
				commands <- cmd
				out := Result{OK: true}
				if cmd.Action == "status" {
					out.State = "ready"
				}
				if cmd.Action == "lookup" {
					out.Unique = 20
					out.Matches = []string{"8.8.8.8"}
				}
				if cmd.Action == "list" {
					out.Page = cmd.Page
					out.Total = 12
					out.Bans = []Ban{{IP: "8.8.8.8", Jail: "manual"}, {IP: "8.8.8.8", Jail: "permanent"}}
				}
				json.NewEncoder(conn).Encode(out)
			}
			conn.Close()
		}
	}()
	dataDir := t.TempDir()
	s, err := Open(dataDir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			s.Close()
		}
	}()
	s.socket = socket
	c := defaults()
	c.Mode = "protect"
	c.Sources = []Source{{Kind: "cpa", Zone: "UTC", Name: "CPA", Paths: []string{"main.log"}, Interval: 10, Enabled: true, Trusted: true}}
	if err = s.Save(ctx, c, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	s.epoch = time.Now().Add(-time.Minute).UnixNano()
	ip := "8.8.8.8"
	e := Event{Source: "CPA", Kind: "auth", Method: "GET", Path: "/v0/management/config", Status: 401, IP: ip, At: time.Now().Unix(), Eligible: true}
	batch := make([]Event, c.Rules[0].Count)
	for i := range batch {
		batch[i] = e
	}
	if err = s.record(ctx, s.cfg.Load(), batch, "", "", true); err != nil || len(commands) != 0 {
		t.Fatal("replay", err)
	}
	if err = s.record(ctx, s.cfg.Load(), batch, "", "", false); err != nil || len(commands) != 0 {
		t.Fatal("synchronous call", err)
	}
	if _, err = s.nextBan(ctx, s.cfg.Load()); err != nil || len(commands) != 1 {
		t.Fatal("auto", err)
	}
	if cmd := <-commands; cmd.IP != ip || cmd.Jail != "auto" || cmd.Action != "ban" {
		t.Fatal(cmd)
	}
	e.Kind, e.Status = "access", 200
	if err = s.record(ctx, s.cfg.Load(), []Event{e}, "", "", false); err != nil {
		t.Fatal(err)
	}
	d, err := s.Board(ctx, url.Values{"tab": {"audit"}, "kind": {"access"}})
	if err != nil || len(d.Events) != 1 || !d.Events[0].Risk {
		t.Fatal("no alert", err)
	}
	const note = "多次管理认证失败"
	for _, reason := range []string{"  ", "a\nb", strings.Repeat("文", 121)} {
		if _, err = s.Control(ctx, Command{Action: "ban", Jail: "manual", IP: ip, Reason: reason}, "peer"); err == nil {
			t.Fatal("invalid reason accepted")
		}
	}
	if len(commands) != 0 {
		t.Fatal("unexpected bridge call")
	}
	if _, err = s.Control(ctx, Command{Action: "ban", Jail: "manual", IP: ip, Reason: " " + note + " "}, "peer"); err != nil {
		t.Fatal(err)
	}
	if cmd := <-commands; cmd.Reason != "" || cmd.Jail != "manual" {
		t.Fatal("bridge leaked note", cmd)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dataDir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.socket = socket
	if s.Fail2banStatus(ctx) != "ready" || (<-commands).Action != "status" {
		t.Fatal("missing status probe")
	}
	items, err := s.PreviewBans(ctx, []string{"8.8.8.8", "::ffff:8.8.8.8", "127.0.0.1"}, "manual")
	if err != nil || items[0].Status != "active" || items[1].Status != "duplicate" || items[2].Status != "protected" {
		t.Fatal(items, err)
	}
	if cmd := <-commands; cmd.Jail != "manual" || len(cmd.IPs) != 1 || cmd.IPs[0] != ip {
		t.Fatal(cmd)
	}
	summary, err := s.Control(ctx, Command{Action: "lookup", IPs: []string{"::ffff:8.8.8.8"}}, "peer")
	if err != nil || summary.Unique != 20 || (<-commands).IPs[0] != ip {
		t.Fatal(summary, err)
	}
	out, err := s.Control(ctx, Command{Action: "list", Page: 2, PageSize: 999}, "peer")
	if err != nil || out.ReasonsUnavailable || len(out.Bans) != 2 || out.Bans[0].Reason != note || out.Bans[1].Reason != "" {
		t.Fatal("reason after restart", out, err)
	}
	if cmd := <-commands; cmd.PageSize != 10 || cmd.Page != 2 || out.Total != 12 {
		t.Fatal(cmd, out)
	}
	for _, tab := range []string{"bans", "audit"} {
		d, err = s.Board(ctx, url.Values{"tab": {tab}, "path": {note}})
		if err != nil || len(d.Events) != 1 || d.Events[0].Reason != note || d.Events[0].Path != "manual/manual" {
			t.Fatal(tab, d, err)
		}
	}
	c.Mode = "off"
	if err = s.Save(ctx, c, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Control(ctx, Command{Action: "ban", IP: ip, Jail: "manual", Reason: note}, "127.0.0.1"); err == nil {
		t.Fatal("off")
	}
	if _, err = s.Control(ctx, Command{Action: "unban", IP: ip}, "127.0.0.1"); err != nil || len(commands) != 1 {
		t.Fatal(err)
	}
	d, err = s.Board(ctx, url.Values{"tab": {"bans"}, "kind": {"unban"}})
	if err != nil || len(d.Events) != 1 || d.Events[0].IP != ip || d.Events[0].Peer != "127.0.0.1" {
		t.Fatal("operator and target must remain distinct", d, err)
	}
	if err = s.loadBanReasons(ctx, out.Bans); err != nil || out.Bans[0].Reason != "" {
		t.Fatal("reason retained after unban", err)
	}
	var active int
	if err = s.db.QueryRow("SELECT count(*) FROM events WHERE live<>0").Scan(&active); err != nil || active != 0 {
		t.Fatal(active, err)
	}
}

func TestSecurityCenterRotationAndScanFilter(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	s.root = dir
	src := Source{Name: "CPA", Kind: "cpa", Zone: "UTC", Enabled: true, Interval: 5, Paths: []string{"main.log"}}
	c := defaults()
	c.Mode = "observe"
	c.Sources = []Source{src}
	if err = s.Save(ctx, c, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "main.log")
	auth := strings.Replace(sample, "2026-12-23 13:48:41", time.Now().UTC().Format("2006-01-02 15:04:05"), 1) + "\n"
	line := strings.NewReplacer("401 |", "404 |", "/v0/management/config", "/.env").Replace(auth)
	other := strings.Replace(line, "/.env", "/ordinary", 1)
	poll := func(body string) {
		if err = os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		s.pollFiles(ctx, s.cfg.Load(), src, map[string]time.Time{}, map[string]bool{})
	}
	poll(other + line + line)
	if err = os.Rename(file, file+".old"); err != nil {
		t.Fatal(err)
	}
	poll(line + other)
	poll(line + other)
	d, err := s.Board(ctx, url.Values{"tab": {"events"}})
	if err != nil || d.Total != 1 || d.Events[0].Kind != "scan" {
		t.Fatal(d, err)
	}
}

func TestSecurityCenterPreviewBans(t *testing.T) {
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := defaults()
	c.Mode = "observe"
	c.Allow = []string{"8.8.4.0/24"}
	if err = s.Save(context.Background(), c, "peer"); err != nil {
		t.Fatal(err)
	}
	ips := []string{"8.8.8.8", "::ffff:8.8.8.8", "8.8.4.4", "172.22.0.1", "104.16.12.2", "host", "8.8.8.0/24", "2001:4860:4860::8888", "2001:4860:4860:0:0:0:0:8888"}
	want := []string{"ready", "duplicate", "protected", "protected", "protected", "invalid", "invalid", "ready", "duplicate"}
	items, err := s.PreviewBans(context.Background(), ips, "")
	if err != nil || len(items) != len(want) {
		t.Fatal(items, err)
	}
	for i, v := range items {
		if v.Status != want[i] {
			t.Fatal(i, v)
		}
	}
	if _, err = s.PreviewBans(context.Background(), make([]string, 51), ""); err == nil {
		t.Fatal("oversize batch")
	}
	if _, err = s.Control(context.Background(), Command{Action: "ban", IP: "8.8.4.4", Jail: "manual", Reason: "test"}, "peer"); err == nil {
		t.Fatal("allowlisted IP")
	}
	var count int
	if err = s.db.QueryRow("SELECT count(*) FROM events WHERE kind<>'settings'").Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
}

func TestSecurityCenterOldBanRecords(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "security.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	legacy := strings.NewReplacer(
		", reason TEXT NOT NULL DEFAULT ''", "",
		", operation TEXT NOT NULL DEFAULT ''", "",
		", target TEXT NOT NULL DEFAULT ''", "",
		", detail TEXT NOT NULL DEFAULT ''", "",
	).Replace(schema)
	if _, err = db.Exec(legacy); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(insertEvent, time.Now().Unix(), "System", "ban", "8.8.8.8", "ban", "manual/manual", 0, false, 0, "peer"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d, err := s.Board(context.Background(), url.Values{"tab": {"audit"}})
	if err != nil || len(d.Events) != 1 || d.Events[0].Reason != "" || d.Events[0].Operation != "" || d.Events[0].Target != "" || d.Events[0].Audit != (AuditDetail{}) {
		t.Fatal(d, err)
	}
}

// 概览复用排名缓存时仍按最新保护名单判断，不能改写前一个请求持有的行。
func TestOverviewBanEligibility(t *testing.T) {
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	cfg := defaults()
	cfg.Mode = "observe"
	if err := s.Save(ctx, cfg, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(insertEvent, time.Now().Unix(), "CPA", "auth", "8.8.8.8", "GET", "/test", 401, false, 0, ""); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"tab": {"overview"}}
	first, err := s.Board(ctx, q)
	if err != nil || len(first.IPs) != 1 || !first.IPs[0].Eligible {
		t.Fatal(first.IPs, err)
	}
	cfg.Allow = []string{"8.8.8.0/24"}
	if err := s.Save(ctx, cfg, "admin"); err != nil {
		t.Fatal(err)
	}
	next, err := s.Board(ctx, q)
	if err != nil || len(next.IPs) != 1 || next.IPs[0].Eligible || !first.IPs[0].Eligible {
		t.Fatal(first.IPs, next.IPs, err)
	}
}

func TestSecurityCenterDashboardPaging(t *testing.T) {
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	s.socket = ""
	if s.Fail2banStatus(ctx) != "unconfigured" {
		t.Fatal("missing socket")
	}
	s.socket = filepath.Join(t.TempDir(), "absent")
	if s.Fail2banStatus(ctx) != "bridge_unavailable" {
		t.Fatal("missing bridge")
	}
	now := time.Now().Unix()
	for i := 100; i < 163; i++ {
		if _, err = s.db.Exec(insertEvent, now, "CPA", "auth", "192.0.2."+strconv.Itoa(i), "GET", "/test", 401, false, 0, ""); err != nil {
			t.Fatal(err)
		}
	}
	board := func(tab, page, size string) Dashboard {
		t.Helper()
		d, err := s.Board(ctx, url.Values{"tab": {tab}, "page": {page}, "pageSize": {size}})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	for _, tab := range []string{"events", "audit"} {
		first := board(tab, "1", "")
		last := board(tab, "999", "20")
		if len(first.Events) != 10 || first.Events[0].ID != 63 || last.Page != 4 || len(last.Events) != 3 || last.Events[0].ID != 3 {
			t.Fatal(tab, first, last)
		}
	}
	// 先查深页再查首页，避免共享概览被限定在首次返回的 IP 页。
	for _, p := range []string{"3", "1", "2", "4"} {
		d := board("overview", p, "20")
		n, _ := strconv.Atoi(p)
		if d.Hosts != 63 || len(d.Regions) != 1 || d.Regions[0].N != 50 || len(d.IPs) != min(20, 63-(n-1)*20) {
			t.Fatal(p, d)
		}
		for i, item := range d.IPs {
			if item.Label != "192.0.2."+strconv.Itoa(100+(n-1)*20+i) {
				t.Fatal(p, item)
			}
		}
	}
}
