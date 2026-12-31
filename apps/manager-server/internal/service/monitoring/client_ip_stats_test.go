package monitoring

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/store"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/usage"
)

func TestClientIPProxyDrilldown(t *testing.T) {
	db := newMonitoringTestStore(t)
	ctx := context.Background()
	from := int64(1_778_000_000_000)
	var events []usage.Event
	for i, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		event := monitoringEvent(ip, from+int64(i), "gpt-a", "auth-1", "source-a", false, 5, 5, 0, 0, 10, nil)
		event.ClientIP = "172.22.0.1"
		event.XForwardedFor = ip
		events = append(events, event)
	}
	if _, err := db.InsertEvents(ctx, events); err != nil {
		t.Fatal(err)
	}
	svc := New(db, true)
	svc.TrustedProxyIP = netip.MustParseAddr("172.22.0.1")
	resp, err := svc.Analytics(ctx, Request{
		FromMS:  from,
		ToMS:    from + 3600000,
		NowMS:   from + 3600000,
		Filters: Filters{ClientIPs: []string{"203.0.113.2"}},
		Include: Include{Summary: true, ClientIPStats: true, EventsPage: &EventsPage{Limit: 10}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Summary == nil || resp.Summary.TotalCalls != 1 || len(resp.ClientIPStats) != 1 || resp.ClientIPStats[0].ClientIP != "203.0.113.2" {
		t.Fatalf("summary = %+v, stats = %+v", resp.Summary, resp.ClientIPStats)
	}
	if resp.Events == nil || resp.Events.TotalCount != 1 || len(resp.Events.Items) != 1 || resp.Events.Items[0].ClientIP != "203.0.113.2" {
		t.Fatalf("incorrect IP drilldown: %+v", resp.Events)
	}
}

func TestClientIPArchivedPageCountsOnlyMatchingRawEvents(t *testing.T) {
	db := newMonitoringTestStore(t)
	ctx := context.Background()
	from := time.Date(2026, time.August, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	hour := time.Hour.Milliseconds()
	events := []usage.Event{
		monitoringEvent("archived-match", from+1000, "gpt-a", "auth-1", "src-1", false, 10, 2, 0, 0, 12, nil),
		monitoringEvent("retained-match", from+hour+1000, "gpt-a", "auth-1", "src-1", false, 10, 2, 0, 0, 12, nil),
		monitoringEvent("retained-other", from+hour+2000, "gpt-a", "auth-1", "src-1", false, 10, 2, 0, 0, 12, nil),
	}
	for i := range events {
		events[i].AccountSnapshot = "user@example.com"
		events[i].AuthFileSnapshot = "user.json"
		events[i].ClientIP = "172.22.0.1"
		events[i].XForwardedFor = "203.0.113.1"
	}
	events[2].XForwardedFor = "203.0.113.2"
	if _, err := db.InsertEvents(ctx, events); err != nil {
		t.Fatal(err)
	}
	catchUpMonitoringArchiveDeleteReadiness(t, ctx, db)
	archiveMonitoringEventsThrough(t, ctx, db, from+hour)

	svc := New(db, true)
	svc.TrustedProxyIP = netip.MustParseAddr("172.22.0.1")
	resp, err := svc.Analytics(ctx, Request{
		FromMS:  from,
		ToMS:    from + 2*hour,
		Filters: Filters{ClientIPs: []string{"203.0.113.1"}},
		Include: Include{Summary: true, SummaryProfile: "compact", EventsPage: &EventsPage{Limit: 10}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Coverage == nil || resp.Coverage.RawDeletedEventCount != 1 || resp.Coverage.RawEventCount != 2 {
		t.Fatalf("unexpected coverage: %+v", resp.Coverage)
	}
	if resp.Events == nil || len(resp.Events.Items) != 1 || resp.Events.Items[0].EventHash != testCanonicalHash("retained-match") {
		t.Fatalf("unexpected retained page: %+v", resp.Events)
	}
	if resp.Events.TotalCount != 1 {
		t.Fatalf("filtered total count = %d, want 1", resp.Events.TotalCount)
	}
}

func TestClientIPFilterSelectorsSkipAddresses(t *testing.T) {
	db := newMonitoringTestStore(t)
	ctx := context.Background()
	from := int64(1_778_000_000_000)
	var events []usage.Event
	for i, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.1", "203.0.113.3"} {
		event := monitoringEvent("selector-"+strconv.Itoa(i), from+int64(i), "gpt-a", "auth-1", "source-a", false, 5, 5, 0, 0, 10, nil)
		event.ClientIP = "172.22.0.1"
		event.XForwardedFor = ip
		events = append(events, event)
	}
	if _, err := db.InsertEvents(ctx, events); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CatchUpUsageMonitoringProjection(ctx, 1000, from+3600000); err != nil {
		t.Fatal(err)
	}
	filter := store.AnalyticsFilter{
		FromMS:         from,
		ToMS:           from + 3,
		ClientIPs:      []string{"203.0.113.1"},
		TrustedProxyIP: netip.MustParseAddr("172.22.0.1"),
	}
	for _, enabled := range []bool{false, true} {
		svc := New(db)
		if !enabled {
			svc.monitoringReader = nil
		}
		options, derived, err := svc.filterSelectorsWithSource(ctx, filter)
		if err != nil {
			t.Fatal(err)
		}
		if derived != enabled || len(options.ClientIPs) != 0 {
			t.Fatalf("enabled=%v derived=%v client IPs=%v", enabled, derived, options.ClientIPs)
		}
	}
	svc := New(db)
	svc.TrustedProxyIP = filter.TrustedProxyIP
	resp, err := svc.Analytics(ctx, Request{
		FromMS:  from,
		ToMS:    from + 3,
		Filters: Filters{ClientIPs: filter.ClientIPs},
		Include: Include{FilterSelectors: true, ClientIPPage: &ClientIPPage{}},
	})
	if err != nil || resp.ClientIPPage == nil || !slices.Equal(resp.ClientIPPage.Items, []string{"203.0.113.1", "203.0.113.2"}) {
		t.Fatalf("proxy IP options = %+v, err = %v", resp.ClientIPPage, err)
	}
	if resp.FilterOptions == nil || len(resp.FilterOptions.ClientIPs) != 0 {
		t.Fatalf("unexpected selector response: %+v", resp.FilterOptions)
	}
}

func TestClientIPPageTiesAndSearch(t *testing.T) {
	db := newMonitoringTestStore(t)
	ctx := context.Background()
	const from = int64(1_778_000_000_000)
	var events []usage.Event
	for i := 0; i < 56; i++ {
		event := monitoringEvent("ip-"+strconv.Itoa(i), from+1, "gpt-a", "auth-1", "source-a", false, 5, 5, 0, 0, 10, nil)
		event.ClientIP = "192.0.2." + strconv.Itoa(i+1)
		if i == 55 {
			event.ClientIP = "192.0.2.1"
			event.TimestampMS = from + 2
		}
		events = append(events, event)
	}
	if _, err := db.InsertEvents(ctx, events); err != nil {
		t.Fatal(err)
	}
	svc := New(db)
	req := Request{FromMS: from, ToMS: from + 10, Include: Include{ClientIPPage: &ClientIPPage{}}}
	first, err := svc.Analytics(ctx, req)
	page := first.ClientIPPage
	if err != nil || page == nil || len(page.Items) != 50 || page.Items[0] != "192.0.2.1" || page.NextBeforeMS != from+1 || page.NextBeforeIP != page.Items[49] {
		t.Fatalf("first page = %+v, err = %v", page, err)
	}
	req.Include.ClientIPPage = &ClientIPPage{BeforeMS: page.NextBeforeMS, BeforeIP: page.NextBeforeIP}
	second, err := svc.Analytics(ctx, req)
	last := second.ClientIPPage
	if err != nil || last == nil || len(last.Items) != 5 || last.NextBeforeIP != "" || last.NextBeforeMS != 0 {
		t.Fatalf("last page = %+v, err = %v", last, err)
	}
	ips := append(slices.Clone(page.Items), last.Items...)
	slices.Sort(ips)
	if len(slices.Compact(ips)) != 55 {
		t.Fatalf("duplicate addresses across pages: %v", ips)
	}
	req.Include.ClientIPPage = &ClientIPPage{Keyword: last.Items[0]}
	search, err := svc.Analytics(ctx, req)
	if err != nil || search.ClientIPPage == nil || !slices.Contains(search.ClientIPPage.Items, last.Items[0]) {
		t.Fatalf("search outside first page = %+v, err = %v", search.ClientIPPage, err)
	}
}

func TestClientIPRegionAfterGrouping(t *testing.T) {
	stats := []store.ClientIPModelStat{
		{ClientIP: "172.22.0.1", Model: "a", Calls: 1},
		{ClientIP: "172.22.0.1", Model: "b", Calls: 2},
		{ClientIP: "", Model: "b", Calls: 1},
	}
	rows, deferred := new(Service).buildClientIPStats(stats, nil, 0)
	if deferred || len(rows) != 2 || rows[0].Region != "local" || rows[0].Calls != 3 || rows[1].Region != "" {
		t.Fatalf("unexpected region or totals: %+v", rows)
	}
	rows, deferred = new(Service).buildClientIPStats(stats, nil, 2)
	if deferred || len(rows) != 2 || rows[0].Region != "local" {
		t.Fatalf("limit must apply after grouping: %+v", rows)
	}
	rows, deferred = new(Service).buildClientIPStats(stats[:1], nil, -1)
	if !deferred || len(rows) != 1 || rows[0].Location != nil || rows[0].Calls != 1 {
		t.Fatalf("expected page lookup even for a single IP: %+v", rows)
	}
	rows, deferred = new(Service).buildClientIPStats(stats, nil, 1)
	if !deferred || len(rows) != 2 || rows[0].Location != nil || rows[1].Location != nil || rows[0].Calls != 3 {
		t.Fatalf("expected complete stats without lookups: %+v", rows)
	}
}

func TestAnalyticsClientIPStats(t *testing.T) {
	db := newMonitoringTestStore(t)
	ctx := context.Background()
	fromMS := int64(1_778_000_000_000)
	toMS := fromMS + 2*60*60*1000
	latencyA := int64(200)
	latencyB := int64(100)

	if err := db.SaveModelPrices(ctx, map[string]store.ModelPrice{
		"gpt-a": {Prompt: 1, Completion: 2, Cache: 0.5},
	}); err != nil {
		t.Fatalf("save model prices: %v", err)
	}
	first := monitoringEvent("client-ip-a-1", fromMS+1_000, "gpt-a", "auth-1", "source-a", false, 100, 50, 10, 0, 160, &latencyA)
	first.ClientIP = "203.0.113.1"
	second := monitoringEvent("client-ip-a-2", fromMS+2_000, "gpt-a", "auth-1", "source-a", true, 10, 0, 0, 0, 10, &latencyB)
	second.ClientIP = "203.0.113.1"
	third := monitoringEvent("client-ip-unknown-1", fromMS+3_000, "gpt-a", "auth-2", "source-b", false, 5, 5, 0, 0, 10, nil)
	// third intentionally keeps an empty ClientIP: the unknown bucket.
	if _, err := db.InsertEvents(ctx, []usage.Event{first, second, third}); err != nil {
		t.Fatalf("insert events: %v", err)
	}

	includeFailed := true
	resp, err := New(db).Analytics(ctx, Request{
		FromMS: fromMS,
		ToMS:   toMS,
		NowMS:  toMS,
		Filters: Filters{
			IncludeFailed: &includeFailed,
		},
		Include: Include{
			ClientIPStats: true,
			Granularity:   "hour",
		},
	})
	if err != nil {
		t.Fatalf("analytics: %v", err)
	}
	if len(resp.ClientIPStats) != 2 {
		t.Fatalf("client IP stats = %#v, want 2 rows", resp.ClientIPStats)
	}
	byIP := make(map[string]ClientIPStatRow, len(resp.ClientIPStats))
	for _, row := range resp.ClientIPStats {
		byIP[row.ClientIP] = row
	}
	known := byIP["203.0.113.1"]
	if known.Calls != 2 || known.SuccessCalls != 1 || known.FailureCalls != 1 {
		t.Fatalf("203.0.113.1 calls = %d/%d/%d, want 2/1/1", known.Calls, known.SuccessCalls, known.FailureCalls)
	}
	if known.InputTokens != 110 || known.OutputTokens != 50 || known.ReasoningTokens != 10 || known.TotalTokens != 170 {
		t.Fatalf("203.0.113.1 tokens = %d/%d/%d/%d, want 110/50/10/170", known.InputTokens, known.OutputTokens, known.ReasoningTokens, known.TotalTokens)
	}
	if known.Cost <= 0 {
		t.Fatalf("203.0.113.1 cost = %v, want > 0", known.Cost)
	}
	if known.AvgLatencyMS == nil || *known.AvgLatencyMS != 150 {
		t.Fatalf("203.0.113.1 avg latency = %v, want 150", known.AvgLatencyMS)
	}
	if len(known.Models) != 1 || known.Models[0].Model != "gpt-a" {
		t.Fatalf("203.0.113.1 models = %#v, want one gpt-a row", known.Models)
	}
	unknown := byIP[""]
	if unknown.Calls != 1 || unknown.TotalTokens != 10 {
		t.Fatalf("unknown IP row = %#v, want 1 call / 10 tokens", unknown)
	}

	// The ClientIPs filter narrows the stats to a single IP.
	filtered, err := New(db).Analytics(ctx, Request{
		FromMS: fromMS,
		ToMS:   toMS,
		NowMS:  toMS,
		Filters: Filters{
			IncludeFailed: &includeFailed,
			ClientIPs:     []string{"203.0.113.1"},
		},
		Include: Include{
			ClientIPStats: true,
			Granularity:   "hour",
		},
	})
	if err != nil {
		t.Fatalf("filtered analytics: %v", err)
	}
	if len(filtered.ClientIPStats) != 1 || filtered.ClientIPStats[0].ClientIP != "203.0.113.1" {
		t.Fatalf("filtered client IP stats = %#v, want only 203.0.113.1", filtered.ClientIPStats)
	}

	// An empty ClientIPs value selects only the unknown bucket.
	unknownResp, err := New(db).Analytics(ctx, Request{
		FromMS: fromMS,
		ToMS:   toMS,
		NowMS:  toMS,
		Filters: Filters{
			IncludeFailed: &includeFailed,
			ClientIPs:     []string{""},
		},
		Include: Include{
			ClientIPStats: true,
			Granularity:   "hour",
		},
	})
	if err != nil {
		t.Fatalf("unknown-filtered analytics: %v", err)
	}
	if len(unknownResp.ClientIPStats) != 1 || unknownResp.ClientIPStats[0].ClientIP != "" {
		t.Fatalf("unknown-filtered client IP stats = %#v, want only the empty-IP bucket", unknownResp.ClientIPStats)
	}
}
