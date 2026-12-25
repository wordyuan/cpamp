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

// 代理试读与真实采集共用解析策略，拒绝伪造、重复和多跳头，不改变面板的封禁资格。
func TestPanelProxyAudit(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := defaults()
	c.Mode = "observe"
	c.DisabledOperations = []string{"config_read"}
	c.PanelProxy = PanelProxy{Header: "X-Real-IP", Peers: []string{"172.24.0.1", "2001:db8::/64"}}
	r := httptest.NewRequest("GET", loginPath, nil)
	r.RemoteAddr = "172.24.0.1:1234"
	r.Header.Set("X-Real-IP", "203.0.113.9")
	if ip, _, state := (PanelProxy{}).resolve(r); ip != "172.24.0.1" || state != "direct" {
		t.Fatal(ip, state)
	}
	for _, invalid := range []PanelProxy{
		{Header: "Client-IP", Peers: []string{"172.24.0.1"}},
		{Header: "X-Real-IP"}, {Peers: []string{"172.24.0.1"}},
		{Header: "X-Forwarded-For", Peers: []string{"0.0.0.0/0"}},
		{Header: "X-Real-IP", Peers: []string{"::/0"}},
		{Header: "X-Real-IP", Peers: []string{"172.24.0.1/16"}},
		{Header: "X-Real-IP", Peers: []string{"bad"}},
	} {
		if _, err := invalid.Preview(r); err == nil {
			t.Fatal(invalid)
		}
	}
	if err = s.Save(ctx, c, "admin"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		remote    string
		values    []string
		ip, state string
	}{
		{"172.24.0.2:8080", []string{"203.0.113.9"}, "172.24.0.2", "untrusted"},
		{"172.24.0.1:8080", nil, "172.24.0.1", "missing"},
		{"172.24.0.1:8080", []string{"1.1.1.1, 2.2.2.2"}, "172.24.0.1", "invalid"},
		{"172.24.0.1:8080", []string{"1.1.1.1", "2.2.2.2"}, "172.24.0.1", "invalid"},
		{"172.24.0.1:8080", []string{"::1"}, "172.24.0.1", "invalid"},
		{"172.24.0.1:8080", []string{"::ffff:203.0.113.9%zone"}, "172.24.0.1", "invalid"},
		{"[2001:db8::a]:80", []string{"2001:db8:1::9"}, "2001:db8:1::9", "forwarded"},
		{"[::ffff:172.24.0.1]:80", []string{"::ffff:203.0.113.9"}, "203.0.113.9", "forwarded"},
	} {
		r.RemoteAddr = tc.remote
		r.Header["X-Real-Ip"] = tc.values
		result, err := c.PanelProxy.Preview(r)
		if err != nil || result["State"] != tc.state || result["IP"] != tc.ip {
			t.Fatalf("%+v: %v %v", tc, result, err)
		}
	}
	s.Observe(r, 401, false, time.Millisecond)
	select {
	case item := <-s.inbox:
		if item.event.Eligible {
			t.Fatal("panel event eligible for automatic ban")
		}
		if err := s.record(ctx, item.cfg, []Event{item.event}, "", "", false); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("missing panel event")
	}
	board, err := s.Board(ctx, url.Values{"tab": {"events"}, "ip": {"203.0.113.9"}})
	if err != nil || len(board.Events) != 1 || board.Events[0].Peer != "172.24.0.1" ||
		board.Events[0].Kind != "auth" || board.Events[0].Operation != "" {
		t.Fatal(board.Events, err)
	}
}

// 旧配置升级和旧面板再次保存都不能跳过转发记录，来源开关与历史记录保持不变。
func TestRetireIndependentPanelLogging(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := defaults()
	c.Mode, c.ForwardedLogSource = "observe", "CPA"
	c.PanelProxy = PanelProxy{Header: "X-Real-IP", Peers: []string{"172.24.0.1"}}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO state VALUES('config',?)", string(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(insertEvent, time.Now().Unix(), "CPA", "access", "172.22.0.1", "GET", loginPath, 200, false, 0, ""); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(s.db)
	if err != nil || cfg.ForwardedLogSource != "" || cfg.PanelProxy.Header != "X-Real-IP" || !cfg.Sources[1].Enabled {
		t.Fatal(cfg, err)
	}
	stored, err := s.checkpoint(ctx, "config")
	if err != nil || stored == "" || strings.Contains(stored, "ForwardedLogSource") {
		t.Fatal(stored, err)
	}
	if err = s.Save(ctx, c, "peer"); err != nil {
		t.Fatal(err)
	}
	s.report(s.cfg.Load(), "CPA", Health{}, nil)
	r := httptest.NewRequest("GET", loginPath, nil)
	r.RemoteAddr = "172.24.0.1:1234"
	r.Header.Set("X-Real-IP", "203.0.113.9")
	s.Observe(r, 200, true, time.Millisecond)
	if s.cfg.Load().ForwardedLogSource != "" || len(s.inbox) != 1 {
		t.Fatal("forwarded panel event missing")
	}
	if item := <-s.inbox; item.event.IP != "203.0.113.9" {
		t.Fatal(item.event)
	}
	d, err := s.Board(ctx, url.Values{"tab": {"audit"}, "source": {"CPA"}})
	if err != nil || d.Total != 1 || d.Events[0].IP != "172.22.0.1" {
		t.Fatal(d.Events, err)
	}
	c.Sources[1].Enabled = false
	if err = s.Save(ctx, c, "peer"); err != nil {
		t.Fatal(err)
	}
	s.Observe(r, 200, true, time.Millisecond)
	if len(s.inbox) != 0 {
		t.Fatal("disabled panel logged an event")
	}
}

// 同一次凭证下载分别经过面板审计和 CPA 日志解析。折叠保留面板地址，按 IP 筛选返回任一侧原始记录。
func TestForwardedDownloadAudit(t *testing.T) {
	for _, header := range []string{"X-Real-IP", "X-Forwarded-For", "CF-Connecting-IP"} {
		t.Run(header, func(t *testing.T) {
			ctx := context.Background()
			s, err := Open(t.TempDir(), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			c := defaults()
			c.Mode = "observe"
			c.Sources[0].Zone = "UTC"
			c.PanelProxy = PanelProxy{Header: header, Peers: []string{"172.24.0.1"}}
			if err = s.Save(ctx, c, "admin"); err != nil {
				t.Fatal(err)
			}
			const path = "/v0/management/auth-files/download"
			r := httptest.NewRequest("GET", path+"?name=test.json", nil)
			r.RemoteAddr = "172.24.0.1:1234"
			r.Header.Set(header, "203.0.113.9")
			s.Observe(r, 200, true, time.Millisecond)
			if len(s.inbox) != 1 {
				t.Fatal("missing panel request")
			}
			item := <-s.inbox
			stamp := time.Unix(item.event.At, 0).UTC().Format(time.DateTime)
			line := fmt.Sprintf(`[%s] [--------] [info ] [gin_logger.go:112] 200 | 8ms | 172.22.0.1 | GET "%s?name=test.json"`, stamp, path)
			upstream := c.Sources[0].parse([]string{line})
			if err = s.record(ctx, item.cfg, append([]Event{item.event}, upstream...), "", "", false); err != nil {
				t.Fatal(err)
			}
			if d, err := s.Board(ctx, url.Values{"tab": {"events"}}); err != nil || d.Total != 0 {
				t.Fatal(d.Events, err)
			}
			q := url.Values{"tab": {"audit"}, "fold": {"true"}, "operation": {"files_download"}, "path": {"test.json"}}
			d, err := s.Board(ctx, q)
			if err != nil || d.Total != 1 || len(d.Events) != 1 {
				t.Fatal(d.Events, err)
			}
			panel := d.Events[0]
			cpa := panel.PossibleForward
			if cpa == nil || cpa.Target != "test.json" || panel.Target != cpa.Target ||
				cpa.Audit.Duration != "8ms" || panel.Audit.Duration != "1ms" || cpa.Source != "CPA" || cpa.IP != "172.22.0.1" ||
				panel.Source != "CPAMP" || panel.IP != "203.0.113.9" || panel.Peer != "172.24.0.1" {
				t.Fatal(cpa, panel)
			}
			for _, e := range []Event{*cpa, panel} {
				q.Set("ip", e.IP)
				filtered, err := s.Board(ctx, q)
				if err != nil || filtered.Total != 1 || len(filtered.Events) != 1 ||
					filtered.Events[0].ID != e.ID || filtered.Events[0].PossibleForward != nil {
					t.Fatal(e.IP, filtered.Events, err)
				}
			}
		})
	}
}

// 同秒同接口仅折叠一对成功请求。跨秒、风险、失败、模糊操作和不同公网 IP 均保留原始行。
func TestPossiblePanelForwards(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := defaults()
	c.Mode = "observe"
	if err = s.Save(ctx, c, "admin"); err != nil {
		t.Fatal(err)
	}
	panel := Event{At: time.Now().Unix() - 120, Source: "CPAMP", IP: "203.0.113.9", Method: "GET",
		Path: "/v0/management/auth-files/download", Operation: "files_download", Target: "one.json", Kind: "access", Status: 200}
	upstream := panel
	upstream.Source, upstream.IP = "CPA", "172.22.0.1"
	var events []Event
	for _, change := range []func(*Event){
		func(e *Event) { e.Target = "two.json" },
		func(e *Event) { e.At++ }, func(e *Event) { e.Risk = true },
		func(e *Event) { e.Status = 401 }, func(e *Event) { e.Source = "CPAMP" },
		func(e *Event) { e.Operation = "" }, func(e *Event) { e.IP = "203.0.113.10" },
	} {
		panel.At += 2
		other := upstream
		other.At = panel.At
		change(&other)
		events = append(events, panel, other)
	}
	for _, op := range []string{"other_read", "other_write"} {
		panel.At += 2
		upstream.At = panel.At
		panel.Operation, upstream.Operation = op, op
		events = append(events, panel, upstream)
	}
	if err = s.record(ctx, s.cfg.Load(), events, "", "", false); err != nil {
		t.Fatal(err)
	}
	d, err := s.Board(ctx, url.Values{"tab": {"audit"}, "fold": {"true"}, "kind": {"access"}, "pageSize": {"20"}})
	if err != nil || d.Total != int64(len(events)) || len(d.Events) != len(events) {
		t.Fatal(d.Events, err)
	}
}

// 同秒有多个候选时保留所有行。唯一配对只算一行，翻页和来源筛选不得遗漏其他记录。
func TestForwardPageBoundaries(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := defaults()
	c.Mode = "observe"
	if err := s.Save(ctx, c, "admin"); err != nil {
		t.Fatal(err)
	}
	var events []Event
	now := time.Now().Unix() - 30
	for i := range 13 {
		at := now
		if i == 0 || i >= 6 {
			at += int64(i) - 1
		} else if i >= 4 {
			at++
		}
		e, _ := classify(at, "172.22.0.1", "GET", loginPath, 200)
		e.Source = "CPA"
		if i == 2 || i == 5 {
			e.Source, e.IP = "CPAMP", "203.0.113.9"
		}
		events = append(events, e)
	}
	if err := s.record(ctx, s.cfg.Load(), events, "", "", false); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"tab": {"audit"}, "kind": {"access"}, "fold": {"true"}}
	first, err := s.Board(ctx, q)
	if err != nil || first.Total != 12 || len(first.Events) != 10 || first.Events[7].PossibleForward == nil {
		t.Fatal(first.Events, err)
	}
	q.Set("page", "2")
	second, err := s.Board(ctx, q)
	if err != nil || len(second.Events) != 2 || second.Events[0].ID != first.Events[9].ID-1 {
		t.Fatal(second.Events, err)
	}
	for _, e := range second.Events {
		if e.PossibleForward != nil {
			t.Fatal(e)
		}
	}
	q.Set("source", "CPA")
	filtered, err := s.Board(ctx, q)
	if err != nil || filtered.Total != 11 || len(filtered.Events) != 1 || filtered.Events[0].PossibleForward != nil {
		t.Fatal(filtered.Events, err)
	}
}

// 一对请求可跨原始分页边界。折叠按可见行分页，原始查询和清理仍计算两侧记录。
func TestForwardVisiblePages(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := defaults()
	c.Mode = "observe"
	if err = s.Save(ctx, c, "admin"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix() - 1
	var events []Event
	for i := range 53 {
		panel, _ := classify(now-int64(i), "203.0.113.9", "GET", loginPath, 200)
		panel.Source = "CPAMP"
		upstream := panel
		upstream.Source, upstream.IP = "CPA", "172.22.0.1"
		switch {
		case i == 0:
			events = append(events, upstream)
		case i%2 == 0:
			events = append(events, panel, upstream)
		default:
			events = append(events, upstream, panel)
		}
	}
	if err = s.record(ctx, s.cfg.Load(), events, "", "", false); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"tab": {"audit"}, "kind": {"access"}, "fold": {"true"}}
	for _, size := range []int{10, 20, 50} {
		q.Set("pageSize", fmt.Sprint(size))
		for start := 0; start < 53; start += size {
			page := start/size + 1
			q.Set("page", fmt.Sprint(page))
			d, err := s.Board(ctx, q)
			if err != nil || d.Total != 53 || d.Page != page || len(d.Events) != min(size, 53-start) {
				t.Fatal(size, page, d.Total, d.Events, err)
			}
			for i, e := range d.Events {
				if e.At != now-int64(start+i) || (start+i == 0) != (e.PossibleForward == nil) {
					t.Fatal(start, i, e)
				}
				if other := e.PossibleForward; other != nil && (e.Source != "CPAMP" || other.Source != "CPA" || other.At != e.At) {
					t.Fatal(e, other)
				}
			}
		}
	}
	q.Set("page", "99")
	d, err := s.Board(ctx, q)
	if err != nil || d.Page != 2 || len(d.Events) != 3 {
		t.Fatal(d, err)
	}
	q.Set("fold", "false")
	d, err = s.Board(ctx, q)
	if err != nil || d.Total != 105 || d.Page != 3 || len(d.Events) != 5 || d.Events[0].PossibleForward != nil {
		t.Fatal(d, err)
	}
	// 预览包含 105 条原始记录和一次保存设置。清理后迟到的另一侧不能匹配已清理的记录。
	preview, err := s.PreviewHistory(ctx, "audit")
	if err != nil || preview.Count != 106 {
		t.Fatal(preview, err)
	}
	if err = s.ClearHistory(ctx, preview, "admin"); err != nil {
		t.Fatal(err)
	}
	late := events[0]
	late.Source, late.IP = "CPAMP", "203.0.113.9"
	if err = s.record(ctx, s.cfg.Load(), []Event{late}, "", "", false); err != nil {
		t.Fatal(err)
	}
	q.Set("fold", "true")
	d, err = s.Board(ctx, q)
	if err != nil || d.Total != 1 || d.Page != 1 || len(d.Events) != 1 || d.Events[0].PossibleForward != nil {
		t.Fatal(d, err)
	}
}

func TestSecurityCenterLogs(t *testing.T) {
	zone, _ := time.LoadLocation("Asia/Shanghai")
	e, ok := parseLine(sample, zone)
	if !ok || e.Kind != "auth" || e.Path != "/v0/management/config" {
		t.Fatal(e)
	}
	// CPA 可能追加计费标记或错误描述，均不改变事件或泄露附加内容。
	for _, suffix := range []string{" [credits]", " | private error", " [credits] | credential=hidden"} {
		if got, ok := parseLine(sample+suffix, zone); !ok || got != e {
			t.Fatal("unexpected event for CPA suffix", got)
		}
	}
	for _, suffix := range []string{" extra", " [unknown]", " | error\n" + sample} {
		if _, ok := parseLine(sample+suffix, zone); ok {
			t.Fatal("accepted unrelated suffix")
		}
	}
	ng := `[23/Dec/2026:05:48:41 +0000] - 401 401 - GET https host "/v0/management/config?key=a" [Client 8.8.4.4] [Length 123]`
	if n, ok := parseLine(ng, zone); ok {
		t.Fatal(n)
	}
	if d, _ := parseLine(strings.Replace(sample, "401", "403", 1), zone); d.Kind != "denied" {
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
		if (Source{Name: "x", Kind: "cpa", Zone: "UTC", Interval: 5, Paths: []string{path}}).validate() == nil {
			t.Fatal(path)
		}
	}
}

// 只有模型列表的 GET 401 可以累计，其他方法、相似路径和生成接口保留事件但不参与封禁。
func TestSecurityCenterModelListWindow(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := defaults()
	if c.Rules[2] != (Rule{"model_list", false, 20, 300}) {
		t.Fatal(c.Rules)
	}
	c.Mode = "protect"
	c.Sources = []Source{{Kind: "cpa", Zone: "UTC", Name: "CPA", Enabled: true, Trusted: true, Interval: 10, Paths: []string{"main.log"}}}
	s.socket = "unused"
	c.Rules[2].Count = 2
	at := time.Now().Unix() - 2
	event := func(method, path string) Event {
		e, ok := classify(at, "8.8.8.8", method, path, 401)
		if !ok {
			t.Fatal(method, path)
		}
		e.Source, e.Eligible = "CPA", true
		return e
	}
	record := func(want string, batch ...Event) {
		t.Helper()
		if err := s.record(ctx, s.cfg.Load(), batch, "", "", false); err != nil {
			t.Fatal(err)
		}
		var kind string
		if err := s.db.QueryRow("SELECT coalesce(max(kind),'') FROM pending_auto").Scan(&kind); err != nil || kind != want {
			t.Fatal(kind, want, err)
		}
	}
	list := event("GET", "/v1/models?secret=hidden")
	if list.Kind != "model_list" || list.Path != "/v1/models" {
		t.Fatal(list)
	}
	for _, enabled := range []bool{false, true} {
		c.Rules[2].Enabled = enabled
		if err := s.Save(ctx, c, "peer"); err != nil {
			t.Fatal(err)
		}
		s.epoch = (at - 1) * 1e9
		if !enabled {
			record("", list, list)
			at++
			list.At = at
		}
	}
	record("", event("POST", "/v1/models"), event("GET", "/v1/models/"), event("GET", "/v1/models/a"),
		event("POST", "/v1/responses"), event("POST", "/v1/chat/completions"), event("POST", "/v1/messages"))
	record("", list)
	board, err := s.Board(ctx, url.Values{"tab": {"events"}, "kind": {"model"}})
	if err != nil || board.Total != 6 {
		t.Fatal(board.Total, err)
	}
	for _, e := range board.Events {
		if e.Risk {
			t.Fatal(e)
		}
	}
	record("model_list", list)
	board, err = s.Board(ctx, url.Values{"tab": {"overview"}})
	if err != nil || board.High != 1 || board.Hosts != 1 || len(board.Types) != 2 {
		t.Fatal(board, err)
	}
}

// 旧版规则不能沿用授权或执行路径不明的待封禁任务，升级不清空已记录的历史。
func TestSecurityCenterRetireModelRule(t *testing.T) {
	s, err := Open(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := defaults()
	c.Rules[0].Count = 10
	c.Rules[2] = Rule{"model", true, 45, 90}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO state VALUES('config',?)", string(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO pending_auto VALUES ('8.8.8.8','CPA','model',100,1,0), ('8.8.4.4','CPA','auth',100,1,0)"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(insertEvent, time.Now().Unix(), "CPA", "model", "8.8.8.8", "POST", "/v1/responses", 401, false, 0, ""); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		cfg, err := loadConfig(s.db)
		if err != nil || cfg.Rules[0].Count != 10 || cfg.Rules[2] != (Rule{"model_list", false, 45, 90}) {
			t.Fatal(cfg, err)
		}
	}
	var pending string
	if err = s.db.QueryRow("SELECT group_concat(kind) FROM pending_auto").Scan(&pending); err != nil || pending != "auth" {
		t.Fatal(pending, err)
	}
	if _, err = s.db.Exec(insertEvent, time.Now().Unix(), "CPA", "ban", "8.8.8.8", "ban", "model/auto", 0, false, 0, ""); err != nil {
		t.Fatal(err)
	}
	for tab, total := range map[string]int64{"active": 0, "bans": 1, "events": 1} {
		board, err := s.Board(context.Background(), url.Values{"tab": {tab}})
		if err != nil || board.Total != total || int64(len(board.Events)) != total || board.Config == nil {
			t.Fatal(tab, board, err)
		}
	}
	if c.validate() == nil {
		t.Fatal("retired model rule accepted")
	}
}

// 旧代理来源升级后不能继续采集或排队封禁，也不能影响已配置的 CPA 和历史审计。
func TestSecurityCenterRetireProxySources(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := defaults()
	c.Mode = "protect"
	c.Sources[0].ExcludeScans = true
	old := Source{Name: "Edge", Kind: "npm", Paths: []string{"access.log"}, Enabled: true, Trusted: true, Interval: 5}
	c.Sources = append([]Source{old}, c.Sources...)
	c.Sources = append(c.Sources, Source{Name: "Extra", Kind: "npm", Interval: 5, Paths: []string{"extra.log"}})
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO state VALUES('config',?)", string(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO pending_auto VALUES ('8.8.8.8','Edge','auth',100,1,0), ('8.8.4.4','CPA','scan',100,1,0)"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(insertEvent, time.Now().Unix(), "Edge", "scan", "8.8.8.8", "GET", "/.env", 404, false, 0, ""); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := s.cfg.Load()
	if len(cfg.Sources) != 2 || cfg.Sources[0].Kind != "api" || !cfg.Sources[0].ExcludeScans || cfg.Sources[1].Kind != "panel" || cfg.Mode != "protect" {
		t.Fatal(cfg)
	}
	ctx := context.Background()
	stored, err := s.checkpoint(ctx, "config")
	if err != nil || strings.Contains(stored, "npm") || stored == "" {
		t.Fatal(stored, err)
	}
	var pending string
	if err = s.db.QueryRow("SELECT group_concat(source) FROM pending_auto").Scan(&pending); err != nil || pending != "CPA" {
		t.Fatal(pending, err)
	}
	board, err := s.Board(ctx, url.Values{"tab": {"events"}, "source": {"Edge"}})
	if err != nil || board.Total != 1 || board.Events[0].Source != "Edge" {
		t.Fatal(board, err)
	}
	c.Mode = "observe"
	if err = s.Save(ctx, c, "peer"); err == nil {
		t.Fatal("retired source accepted")
	}
	if _, err = s.Preview(ctx, old); err == nil {
		t.Fatal("retired source preview accepted")
	}
}

// 只识别明确的方法与固定路径。未知子路径、查询参数和凭证文件名不能落入审计。
func TestSecurityCenterOperationRoutes(t *testing.T) {
	for _, tc := range []struct {
		method, path, operation string
	}{
		{"GET", "/v0/management/config", "config_read"},
		{"PUT", "/usage-service/config", "manager_write"},
		{"GET", "/v8/management/auth-files/download", "files_download"},
		{"GET", "/v0/management/auth-files", "files_list"},
		{"POST", "/v0/management/auth-files", "files_upload"},
		{"DELETE", "/v0/management/auth-files", "files_delete"},
		{"PATCH", "/v0/management/auth-files/fields", "files_fields"},
		{"PATCH", "/v0/management/auth-files/status", "files_status"},
		{"POST", "/v0/management/auth-files/refresh", "files_refresh"},
		{"PUT", "/v0/management/config.yaml", "yaml_write"},
		{"GET", "/v0/management/config.yaml", "yaml_read"},
		{"DELETE", "/v0/management/logs", "logs_clear"},
		{"GET", "/v0/management/api-keys", "keys_read"},
		{"PUT", "/v0/management/api-keys", "keys_replace"},
		{"PATCH", "/v0/management/api-keys", "keys_update"},
		{"DELETE", "/v0/management/api-keys", "keys_delete"},
		{"PUT", "/v0/management/routing/strategy", "routing_write"},
	} {
		e, ok := classify(1, "8.8.8.8", tc.method, tc.path+"?name=secret", 200)
		if !ok || e.Path != tc.path || e.Operation != tc.operation {
			t.Fatalf("%+v: %+v", tc, e)
		}
	}
	for _, method := range []string{"GET", "DELETE"} {
		e, ok := classify(1, "8.8.8.8", method, "/v0/management/auth-files/download/secret", 200)
		if !ok || e.Path != "/v0/management/auth-files" || !strings.HasPrefix(e.Operation, "other_") {
			t.Fatal(e)
		}
	}
}

// 操作开关只控制新记录，历史、分页总数和认证窗口不依赖当前显示设置。
func TestSecurityCenterOperationAudit(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			s.Close()
		}
	}()
	c := defaults()
	c.Mode = "observe"
	for _, invalid := range [][]string{{"bogus"}, {"files_download", "files_download"}} {
		c.DisabledOperations = invalid
		if s.Save(ctx, c, "peer") == nil {
			t.Fatal("invalid audit settings accepted")
		}
	}
	c.DisabledOperations = nil
	if err = s.Save(ctx, c, "peer"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	event := func(path string, status int) Event {
		e, ok := classify(now, "8.8.8.8", "GET", "/v0/management/"+path+"?name=secret", status)
		if !ok {
			t.Fatal(path)
		}
		e.Source = "CPA"
		return e
	}
	record := func(events ...Event) {
		t.Helper()
		if err := s.record(ctx, s.cfg.Load(), events, "", "", false); err != nil {
			t.Fatal(err)
		}
	}
	batch := []Event{event("auth-files", 200), event("auth-files/download", 500)}
	for range 10 {
		batch = append(batch, event("auth-files/download", 200))
	}
	record(batch...)
	c.DisabledOperations = []string{"files_download", "config_read"}
	if err = s.Save(ctx, c, "peer"); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.epoch = time.Now().Add(-time.Minute).UnixNano()
	bad := event("config", 401)
	bad.At -= 2
	record(bad, event("config", 200), bad)
	record(bad, event("auth-files/download", 200), event("auth-files/download", 500), event("auth-files/download", 403))
	q := url.Values{"tab": {"audit"}, "operation": {"files_download"}, "page": {"2"}}
	d, err := s.Board(ctx, q)
	if err != nil || d.Total != 11 || len(d.Events) != 1 || d.Events[0].Kind != "request_error" ||
		d.Events[0].Operation != "files_download" || d.Events[0].Path != "/v0/management/auth-files/download" {
		t.Fatal(d, err)
	}
	var successes, live, failures, denied, downloads int
	err = s.db.QueryRow("SELECT sum(kind='access'),sum(kind='auth' AND live<>0),sum(kind='auth'),sum(kind='denied'),sum(operation='files_download') FROM events").
		Scan(&successes, &live, &failures, &denied, &downloads)
	if err != nil || successes != 11 || live != 0 || failures != 3 || denied != 1 || downloads != 11 {
		t.Fatal(err, successes, live, failures, denied, downloads)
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
	s.Observe(httptest.NewRequest("GET", "/v0/management/config", nil), 401, false, time.Millisecond)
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
	if c.Rules[0] != (Rule{"auth", true, 5, 300}) {
		t.Fatal("unsafe initial threshold")
	}
	c.Mode = "protect"
	c.Sources = []Source{{Kind: "cpa", Zone: "UTC", Name: "panel-web", Enabled: true, Trusted: true, Interval: 10, Paths: []string{"panel.log"}},
		{Kind: "cpa", Zone: "UTC", Name: "other", Enabled: true, Trusted: true, Interval: 10, Paths: []string{"other.log"}}}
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

// 成功可能晚于触发封禁的记录到达。保留风险审计，实际派发必须基于剩余失败次数。
func TestSecurityCenterAuthDecisions(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	s.socket = "unused"
	c := defaults()
	c.Mode = "protect"
	c.Sources = []Source{
		{Kind: "cpa", Zone: "UTC", Name: "A", Enabled: true, Trusted: true, Interval: 10, Paths: []string{"a.log"}},
		{Kind: "cpa", Zone: "UTC", Name: "B", Enabled: true, Trusted: true, Interval: 10, Paths: []string{"b.log"}},
	}
	save := func() {
		t.Helper()
		if err := s.Save(ctx, c, "peer"); err != nil {
			t.Fatal(err)
		}
	}
	save()
	s.epoch = time.Now().Add(-time.Minute).UnixNano()
	at := time.Now().Unix() - 30
	ip := "8.8.4.1"
	event := func(second int64, status int) Event {
		e, ok := classify(at+second, ip, "GET", loginPath, status)
		if !ok {
			t.Fatal(status)
		}
		e.Source, e.Eligible = "A", true
		return e
	}
	record := func(batch ...Event) {
		t.Helper()
		if err := s.record(ctx, s.cfg.Load(), batch, "", "", false); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(source string, origins int) {
		t.Helper()
		var got string
		var n int
		err := s.db.QueryRow(`SELECT coalesce((SELECT source FROM pending_auto WHERE ip=?),''),
			(SELECT count(*) FROM pending_auth WHERE ip=?)`, ip, ip).Scan(&got, &n)
		if err != nil || got != source || n != origins {
			t.Fatalf("ip %s: got %q (%d), want %q (%d): %v", ip, got, n, source, origins, err)
		}
	}
	burst := func() []Event {
		return []Event{event(0, 401), event(1, 401), event(2, 401), event(3, 401), event(5, 401)}
	}
	record(burst()...)
	record(event(6, 403))
	expect("A", 1)
	record(event(4, 200))
	expect("", 0)
	if handled, err := s.nextBan(ctx, s.cfg.Load()); handled || err != nil {
		t.Fatal("late success left a dispatchable task", err)
	}

	ip = "8.8.4.2"
	record(append(burst(), event(4, 200))...)
	expect("", 0)
	record(event(6, 401), event(7, 401), event(8, 401), event(9, 401))
	expect("A", 1)
	record(event(4, 200))
	expect("A", 1)
	record(event(9, 200))
	expect("", 0)

	ip = "8.8.4.3"
	record(event(5, 200))
	record(burst()...)
	expect("", 0)
	ip = "8.8.4.4"
	c.DisabledOperations = []string{"config_read"}
	save()
	record(event(5, 200))
	c.DisabledOperations = nil
	save()
	record(burst()...)
	expect("", 0)

	ip = "8.8.4.5"
	record(burst()[:4]...)
	c.Days = 15
	save()
	record(event(5, 401))
	expect("A", 1)
	other := burst()
	for i := range other {
		other[i].Source = "B"
	}
	record(other...)
	expect("A", 2)
	record(event(6, 200))
	expect("B", 1)
	reset := event(7, 200)
	reset.Source = "B"
	record(reset)
	expect("", 0)

	// 即使任务已经入队，依据失效也不能向桥接发送命令。
	ip = "8.8.4.6"
	record(burst()...)
	expect("A", 1)
	if _, err = s.db.Exec("UPDATE events SET live=0 WHERE ip=? AND at=?", ip, at); err != nil {
		t.Fatal(err)
	}
	if handled, err := s.nextBan(ctx, s.cfg.Load()); !handled || err != nil {
		t.Fatal("stale evidence reached bridge", err)
	}
	expect("", 0)
	// 重启后追读旧游标时，成功时间可能早于进程启动，仍需撤销先前的任务。
	ip = "8.8.4.7"
	record(burst()...)
	expect("A", 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s = reopened
	s.socket = "unused"
	expect("A", 1)
	record(event(4, 200))
	expect("", 0)

	// 旧版待办没有独立计数依据，即使来源仍可信也不能在升级后直接封禁。
	ip = "8.8.4.8"
	if _, err = s.db.Exec("INSERT INTO pending_auto(ip,source,kind,due,expires) VALUES(?,'A','auth',0,?)", ip, at+300); err != nil {
		t.Fatal(err)
	}
	if handled, err := s.nextBan(ctx, s.cfg.Load()); !handled || err != nil {
		t.Fatal("legacy task reached bridge", err)
	}
	expect("", 0)

	s.epoch = time.Now().Add(-time.Minute).UnixNano()
	ip = "8.8.4.9"
	record(burst()...)
	expect("A", 1)
	c.Rules[0].Count = 6
	save()
	expect("", 0)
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
	c.Sources = []Source{{Kind: "cpa", Zone: "UTC", Name: "web", Enabled: true, Trusted: true, Interval: 10, Paths: []string{"web.log"}}}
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
	off := *s.Settings().Config
	off.Mode = "off"
	if err = s.Save(ctx, off, "peer"); err != nil {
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
