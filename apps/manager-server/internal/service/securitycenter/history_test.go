package securitycenter

import (
	"context"
	"net/url"
	"reflect"
	"testing"
	"time"
)

// 普通管理请求只进入审计。清理审计可回收普通记录，但高风险操作和管理拒绝仍须留在安全事件。
func TestManagementHistoryScopes(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := time.Now().Unix() - 2*86400
	for _, row := range []struct {
		kind   string
		status int
		risk   bool
	}{
		{"access", 200, false}, {"change", 200, false}, {"request_error", 502, false},
		{"auth", 401, false}, {"denied", 403, false}, {"access", 200, true}, {"change", 200, true},
	} {
		if _, err := s.db.Exec(insertEvent, at, "CPA", row.kind, "203.0.113.9", "GET", "/test", row.status, row.risk, 0, ""); err != nil {
			t.Fatal(err)
		}
	}
	for scope, want := range map[string]int64{"events": 4, "audit": 7, "both": 7} {
		if p, err := s.PreviewHistory(ctx, scope); err != nil || p.Count != want {
			t.Fatal(scope, p, err)
		}
	}
	p, err := s.PreviewHistory(ctx, "audit")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ClearHistory(ctx, p, "peer"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.pruneCleared(ctx); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	q := url.Values{"tab": {"overview"}, "days": {"7"}}
	if d, err := s.Board(ctx, q); err != nil || d.Total != 4 || d.High != 2 || d.Failures != 1 || d.Denied != 1 {
		t.Fatal(d, err)
	}
	q.Set("tab", "events")
	for _, kind := range []string{"access", "change"} {
		q.Set("kind", kind)
		if d, err := s.Board(ctx, q); err != nil || d.Total != 1 || !d.Events[0].Risk {
			t.Fatal(kind, d, err)
		}
	}
}

// 单独清理不影响另一张列表。两张都清理后仍保留预览后的写入、封禁历史和采集进度。
func TestHistoryCleanup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	c := defaults()
	c.Mode = "observe"
	if err = s.Save(ctx, c, "admin"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for _, kind := range []string{"ban", "unban", "failure", "pending"} {
		if _, err = s.db.Exec(`INSERT INTO events(at,source,kind,ip,method,path,status,risk,live,peer,reason)
			VALUES(?,'System',?,?,'ban','manual/permanent',0,0,0,'peer','reason')`, now, kind, "8.8.8.8"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.db.Exec("UPDATE events SET ip='1.1.1.1' WHERE kind='unban'"); err != nil {
		t.Fatal(err)
	}
	read := Event{At: now, Source: "CPA", IP: "8.8.4.4", Kind: "access", Method: "GET", Path: "/v0/management/auth-files", Status: 200, Risk: true}
	scan := Event{At: now - 2*86400, Source: "CPA", IP: "8.8.4.4", Kind: "scan", Path: "/.env", Status: 404}
	if err = s.record(ctx, s.cfg.Load(), []Event{read, scan}, "cursor", "offset", false); err != nil {
		t.Fatal(err)
	}
	board := func(tab string, count int64) Dashboard {
		t.Helper()
		d, err := s.Board(ctx, url.Values{"tab": {tab}, "days": {"7"}})
		if err != nil || d.Total != count {
			t.Fatalf("%s: got %d want %d: %v", tab, d.Total, count, err)
		}
		return d
	}
	preview := func(scope string, count int64) HistoryPreview {
		t.Helper()
		p, err := s.PreviewHistory(ctx, scope)
		if err != nil || p.Count != count {
			t.Fatalf("%s: %+v %v", scope, p, err)
		}
		return p
	}
	bans := board("bans", 4).Events
	board("overview", 2)
	preview("both", 3)
	p := preview("events", 2)
	for _, bad := range []HistoryPreview{{"bans", p.ThroughID, 2}, {"events", p.ThroughID + 1, 2}, {"events", p.ThroughID, 1}} {
		if err = s.ClearHistory(ctx, bad, "peer"); err != ErrInvalidCleanup {
			t.Fatal(bad, err)
		}
	}
	if err = s.ClearHistory(ctx, p, "peer"); err != nil {
		t.Fatal(err)
	}
	board("overview", 0)
	board("events", 0)
	board("audit", 7)
	if n, err := s.pruneCleared(ctx); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	p = preview("audit", 2)
	read.At -= 60
	if err = s.record(ctx, s.cfg.Load(), []Event{read}, "", "", false); err != nil {
		t.Fatal(err)
	}
	if err = s.ClearHistory(ctx, p, "peer"); err != nil {
		t.Fatal(err)
	}
	board("events", 1)
	board("audit", 7)
	if n, err := s.pruneCleared(ctx); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	if err = s.ClearHistory(ctx, preview("audit", 1), "peer"); err != nil {
		t.Fatal(err)
	}
	board("events", 1)
	if err = s.ClearHistory(ctx, preview("both", 1), "peer"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.pruneCleared(ctx); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s = reopened
	preview("both", 0)
	board("audit", 8)
	board("events", 0)
	if !reflect.DeepEqual(board("bans", 4).Events, bans) {
		t.Fatal("ban history changed")
	}
	list := []Ban{{IP: "8.8.8.8", Jail: "permanent"}}
	if err := s.loadBanReasons(ctx, list); err != nil || list[0].Reason != "reason" {
		t.Fatal(list, err)
	}
	if cur, err := s.checkpoint(ctx, "cursor"); cur != "offset" || err != nil {
		t.Fatal(cur, err)
	}
}

// 大批记录分次回收。即使封禁历史已超过普通保留期，手动回收也不能删除它或触发常规过期。
func TestHistoryCleanupBatches(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.db.Exec(`WITH RECURSIVE rows(n) AS (VALUES(0) UNION ALL SELECT n+1 FROM rows WHERE n<2001)
		INSERT INTO events(at,source,kind,ip,method,path,status,risk,live,peer)
		SELECT 1,'CPA',CASE WHEN n=0 THEN 'ban' ELSE 'change' END,'8.8.8.8','POST','',200,0,0,'' FROM rows`)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.PreviewHistory(ctx, "both")
	if err != nil || p.Count != 2001 {
		t.Fatal(p, err)
	}
	if err := s.ClearHistory(ctx, p, "peer"); err != nil {
		t.Fatal(err)
	}
	if !s.reclaimHistory.Load() || len(s.wake) != 0 {
		t.Fatal("manual cleanup must schedule only history reclamation")
	}
	for _, want := range []int64{2000, 1, 0} {
		if n, err := s.pruneCleared(ctx); err != nil || n != want {
			t.Fatal(n, err)
		}
	}
	var bans int
	if err := s.db.QueryRow("SELECT count(*) FROM events WHERE kind='ban'").Scan(&bans); err != nil || bans != 1 {
		t.Fatal(bans, err)
	}
}

// 清理期间保留认证窗口和待封禁证据，清理审计写入失败不能推进任一边界。
func TestHistoryPreservesEnforcement(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.socket = "unused"
	c := defaults()
	c.Mode = "protect"
	c.Sources = []Source{{Name: "CPA", Kind: "cpa", Zone: "UTC", Interval: 5, Paths: []string{"main.log"}, Enabled: true, Trusted: true}}
	c.Rules[0].Count = 2
	if err := s.Save(ctx, c, "admin"); err != nil {
		t.Fatal(err)
	}
	s.epoch = time.Now().Add(-time.Minute).UnixNano()
	bad := Event{At: time.Now().Unix() - 10, IP: "8.8.8.8", Source: "CPA", Kind: "auth", Status: 401, Method: "GET", Path: loginPath, Eligible: true}
	add := func() {
		t.Helper()
		if err := s.record(ctx, s.cfg.Load(), []Event{bad}, "", "", false); err != nil {
			t.Fatal(err)
		}
	}
	add()
	p, err := s.PreviewHistory(ctx, "both")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(`CREATE TRIGGER fail_cleanup BEFORE INSERT ON events WHEN NEW.kind='cleanup'
		BEGIN SELECT raise(ABORT,'test'); END`); err != nil {
		t.Fatal(err)
	}
	if err = s.ClearHistory(ctx, p, "peer"); err == nil {
		t.Fatal("missing cleanup audit")
	}
	if _, err = s.db.Exec("DROP TRIGGER fail_cleanup"); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if err := s.ClearHistory(ctx, p, "peer"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.pruneCleared(ctx); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			bad.At++
			add()
			p, err = s.PreviewHistory(ctx, "both")
			if err != nil || p.Count != 1 {
				t.Fatal(p, err)
			}
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = recheckAuth(ctx, tx, &c, bad.IP); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err = tx.QueryRow("SELECT count(*) FROM pending_auto WHERE ip=? AND kind='auth'", bad.IP).Scan(&pending); err != nil || pending != 1 {
		t.Fatal(pending, err)
	}
}
