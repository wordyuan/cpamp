package usageevent

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sqliterepo "github.com/seakee/cpa-manager-plus/apps/manager-server/internal/repository/sqlite"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/usage"
)

func TestClientIPIndexQueryPlanAndPagination(t *testing.T) {
	ctx := context.Background()
	db, err := sqliterepo.Open(filepath.Join(t.TempDir(), "usage.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := sqliterepo.RunDerivedStartupMaintenance(ctx, db); err != nil {
		t.Fatal(err)
	}
	// 保留项目原有索引，构造同毫秒的请求对，验证单地址查询不需要额外排序。
	if _, err := db.Exec(`with recursive seq(n) as (
		values(0) union all select n+1 from seq where n<9999
	)
	insert into usage_events(event_hash, timestamp_ms, timestamp, model, created_at_ms, client_ip, x_forwarded_for)
	select printf('%064x', n), 1000+n/2, 't', 'm', 1000+n/2, '172.22.0.1',
		'192.0.2.1, 203.0.113.' || (1+n/2%200) from seq`); err != nil {
		t.Fatal(err)
	}
	repo := New(db)
	filter := AnalyticsFilter{
		FromMS: 1000, ToMS: 6000, IncludeFailed: true,
		ClientIPs: []string{"203.0.113.1", " 203.0.113.1 "}, TrustedProxyIP: netip.MustParseAddr("172.22.0.1"),
	}
	for _, indexed := range []bool{false, true} {
		if indexed {
			if err := repo.EnsureClientIPIndex(ctx, filter.TrustedProxyIP); err != nil {
				t.Fatal(err)
			}
		}
		const rounds = 20
		start := time.Now()
		for range rounds {
			count, err := repo.EventsCountWithFilter(ctx, filter)
			if err != nil || count != 50 {
				t.Fatalf("indexed=%v count=%d err=%v", indexed, count, err)
			}
		}
		t.Logf("10000 rows, indexed=%v, mean single IP count over %d queries: %s", indexed, rounds, time.Since(start)/rounds)

		all := filter
		all.ClientIPs = nil
		stats, err := repo.ClientIPModelStatsWithFilter(ctx, all)
		if err != nil || len(stats) != 200 {
			t.Fatalf("indexed=%v groups=%d err=%v", indexed, len(stats), err)
		}
		for _, row := range stats {
			if row.Calls != 50 || !strings.HasPrefix(row.ClientIP, "203.0.113.") {
				t.Fatalf("indexed=%v unexpected IP group: %+v", indexed, row)
			}
		}
	}

	where, args := analyticsWhere(filter)
	for _, query := range []string{
		"select count(*) from usage_events " + where,
		"select id, model from usage_events " + where + " order by timestamp_ms desc, id desc limit 11",
	} {
		plans, err := explainUsagePlan(ctx, db, "explain query plan "+query, args...)
		if err != nil {
			t.Fatal(err)
		}
		plan := strings.Join(plans, "\n")
		t.Log(plan)
		if !strings.Contains(plan, "SEARCH usage_events") || !strings.Contains(plan, clientIPIndexName) || strings.Contains(plan, "TEMP B-TREE") {
			t.Fatalf("expected indexed search without sorting: %s", plan)
		}
	}

	first, err := repo.EventsPageWithFilter(ctx, filter, 0, 0, 1)
	if err != nil || !first.HasMore || len(first.Items) != 1 || first.Items[0].ClientIP != "203.0.113.1" {
		t.Fatalf("first page = %+v, err = %v", first, err)
	}
	second, err := repo.EventsPageWithFilter(ctx, filter, first.NextBeforeMS, first.NextBeforeID, 1)
	if err != nil || len(second.Items) != 1 || second.Items[0].TimestampMS != first.NextBeforeMS || second.Items[0].ID != first.NextBeforeID-1 {
		t.Fatalf("second page = %+v, err = %v", second, err)
	}
}

func TestClientIPIndexProxyChangesAndRollback(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "usage.sqlite")
	db, err := sqliterepo.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := New(db)
	a := netip.MustParseAddr("172.22.0.1")
	b := netip.MustParseAddr("2001:db8::1")
	if err := repo.EnsureClientIPIndex(ctx, a); err != nil {
		t.Fatal(err)
	}
	var events []usage.Event
	for i, row := range []struct{ peer, chain string }{
		{a.String(), "192.0.2.99, ::ffff:203.0.113.1"},
		{a.String(), "invalid"},
		{b.String(), "2001:db8::2"},
		{"", ""},
	} {
		event := clientIPTestEvent(row.peer+"-"+row.chain, row.peer, int64(i), false, 1, 0, 0, 1, 1)
		event.XForwardedFor = row.chain
		events = append(events, event)
	}
	if _, err := repo.InsertBatch(ctx, events); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := sqliterepo.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	repo = New(reopened)
	version := func() int {
		t.Helper()
		var v int
		if err := reopened.QueryRow("pragma schema_version").Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	checkCount := func(proxy netip.Addr, want int64, ips ...string) {
		t.Helper()
		filter := AnalyticsFilter{
			FromMS: events[0].TimestampMS, ToMS: events[len(events)-1].TimestampMS + 1,
			ClientIPs: ips, TrustedProxyIP: proxy, IncludeFailed: true,
		}
		if count, err := repo.EventsCountWithFilter(ctx, filter); err != nil || count != want {
			t.Fatalf("proxy=%v ips=%q count=%d, want %d, err=%v", proxy, ips, count, want, err)
		}
	}

	initial := version()
	if err := repo.EnsureClientIPIndex(ctx, a); err != nil || version() != initial {
		t.Fatalf("unchanged configuration rebuilt the index: %v", err)
	}
	checkCount(a, 1, "203.0.113.1")
	checkCount(a, 1, a.String())
	checkCount(a, 1, "")
	checkCount(a, 2, "", "203.0.113.1")
	checkCount(a, 3, "", "203.0.113.1", b.String())

	// 在 DROP 之后注入建索引失败，验证旧索引仍在，新配置能按原始记录正确查询。
	if err := replaceClientIPIndex(ctx, reopened, "CREATE INDEX "+clientIPIndexName+" ON usage_events(missing_column)"); err == nil || version() != initial {
		t.Fatalf("expected failed replacement and rollback: %v", err)
	}
	checkCount(b, 1, "2001:db8::2")
	checkCount(b, 2, a.String())
	if err := repo.EnsureClientIPIndex(ctx, b); err != nil || version() == initial {
		t.Fatalf("proxy switch failed: %v", err)
	}
	checkCount(b, 1, "2001:db8::2")
	checkCount(b, 0, "203.0.113.1")
	changed := version()
	if err := repo.EnsureClientIPIndex(ctx, netip.Addr{}); err != nil || version() == changed {
		t.Fatalf("disabling proxy failed: %v", err)
	}
	checkCount(netip.Addr{}, 1, b.String())
	checkCount(netip.Addr{}, 2, a.String())
}
