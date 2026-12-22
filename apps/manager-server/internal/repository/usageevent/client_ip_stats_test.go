package usageevent

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	sqliterepo "github.com/seakee/cpa-manager-plus/apps/manager-server/internal/repository/sqlite"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/usage"
)

func clientIPTestEvent(hash, clientIP string, offsetSeconds int64, failed bool, inputTokens, outputTokens, reasoningTokens, totalTokens, latencyMS int64) usage.Event {
	timestampMS := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC).UnixMilli() + offsetSeconds*1000
	latency := latencyMS
	return usage.Event{
		EventHash:       canonicalTestHash(hash),
		TimestampMS:     timestampMS,
		Timestamp:       time.UnixMilli(timestampMS).UTC().Format(time.RFC3339Nano),
		Provider:        "codex",
		Model:           "gpt-test",
		ClientIP:        clientIP,
		InputTokens:     inputTokens,
		OutputTokens:    outputTokens,
		ReasoningTokens: reasoningTokens,
		TotalTokens:     totalTokens,
		LatencyMS:       &latency,
		Failed:          failed,
		CreatedAtMS:     timestampMS,
	}
}

func TestClientIPProxyHistory(t *testing.T) {
	db, err := sqliterepo.Open(filepath.Join(t.TempDir(), "usage.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	repo := New(db)
	ctx := context.Background()
	const proxy = "172.22.0.1"
	var events []usage.Event
	for i, row := range []struct{ peer, chain string }{
		{proxy, "203.0.113.1"},
		{proxy, "192.0.2.99, 203.0.113.1"},
		{proxy, "2001:db8::2"},
		{proxy, "192.0.2.99, invalid"},
		{proxy, ""},
		{"192.0.2.2", "203.0.113.1"},
	} {
		event := clientIPTestEvent(row.peer+row.chain, row.peer, int64(i), false, 1, 0, 0, 1, 1)
		event.XForwardedFor = row.chain
		events = append(events, event)
	}
	if _, err := repo.InsertBatch(ctx, events); err != nil {
		t.Fatal(err)
	}
	filter := AnalyticsFilter{FromMS: events[0].TimestampMS, ToMS: events[len(events)-1].TimestampMS + 1}
	filter.TrustedProxyIP = netip.MustParseAddr(proxy)
	stats, err := repo.ClientIPModelStatsWithFilter(ctx, filter)
	if err != nil {
		t.Fatal(err)
	}
	calls := make(map[string]int64)
	for _, row := range stats {
		calls[row.ClientIP] += row.Calls
	}
	if len(calls) != 4 || calls["203.0.113.1"] != 2 || calls["2001:db8::2"] != 1 || calls[proxy] != 2 || calls["192.0.2.2"] != 1 {
		t.Fatalf("unexpected calls by IP: %v", calls)
	}
	options, err := repo.ClientIPOptions(ctx, filter, "", 0, "", 51)
	if err != nil || len(options) != 4 {
		t.Fatalf("selector IPs = %v, err = %v", options, err)
	}
	options, err = repo.ClientIPOptions(ctx, filter, " DB8:: ", 0, "", 51)
	if err != nil || len(options) != 1 || options[0].IP != "2001:db8::2" {
		t.Fatalf("forwarded IPv6 search = %v, err = %v", options, err)
	}
	// 取消信任后，原始记录仍按直连地址统计。
	filter.TrustedProxyIP = netip.Addr{}
	filter.ClientIPs = []string{proxy}
	page, err := repo.EventsPageWithFilter(ctx, filter, 0, 0, 10)
	if err != nil || len(page.Items) != 5 {
		t.Fatalf("original peer count = %d, err = %v", len(page.Items), err)
	}
}

func TestClientIPModelStatsWithFilter(t *testing.T) {
	db, err := sqliterepo.Open(filepath.Join(t.TempDir(), "usage.sqlite"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	repo := New(db)
	ctx := context.Background()
	fromMS := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC).Add(-time.Hour).UnixMilli()
	toMS := time.Date(2026, time.January, 1, 2, 0, 0, 0, time.UTC).UnixMilli()
	if _, err := repo.InsertBatch(ctx, []usage.Event{
		clientIPTestEvent("client-ip-a-1", "203.0.113.1", 0, false, 100, 50, 10, 160, 200),
		clientIPTestEvent("client-ip-a-2", "203.0.113.1", 60, true, 10, 0, 0, 10, 100),
		clientIPTestEvent("client-ip-b-1", "198.51.100.7", 120, false, 1000, 500, 0, 1500, 300),
		clientIPTestEvent("client-ip-unknown-1", "", 180, false, 5, 5, 0, 10, 50),
	}); err != nil {
		t.Fatalf("insert events: %v", err)
	}
	filter := AnalyticsFilter{FromMS: fromMS, ToMS: toMS, IncludeFailed: true}

	stats, err := repo.ClientIPModelStatsWithFilter(ctx, filter)
	if err != nil {
		t.Fatalf("client IP stats: %v", err)
	}
	if len(stats) != 3 {
		t.Fatalf("client IP stats groups = %d, want 3", len(stats))
	}
	byIP := make(map[string]ClientIPModelStat, len(stats))
	for _, stat := range stats {
		byIP[stat.ClientIP] = stat
	}
	first := byIP["203.0.113.1"]
	if first.Calls != 2 || first.SuccessCalls != 1 || first.FailureCalls != 1 {
		t.Fatalf("203.0.113.1 calls = %d/%d/%d, want 2/1/1", first.Calls, first.SuccessCalls, first.FailureCalls)
	}
	if first.InputTokens != 110 || first.OutputTokens != 50 || first.ReasoningTokens != 10 || first.TotalTokens != 170 {
		t.Fatalf("203.0.113.1 tokens = %d/%d/%d/%d, want 110/50/10/170", first.InputTokens, first.OutputTokens, first.ReasoningTokens, first.TotalTokens)
	}
	if !first.AvgLatencyMS.Valid || first.AvgLatencyMS.Float64 != 150 || first.LatencySamples != 2 {
		t.Fatalf("203.0.113.1 avg latency = %+v samples = %d, want 150/2", first.AvgLatencyMS, first.LatencySamples)
	}
	second := byIP["198.51.100.7"]
	if second.Calls != 1 || second.InputTokens != 1000 || second.OutputTokens != 500 || second.TotalTokens != 1500 {
		t.Fatalf("198.51.100.7 stats = %+v, want 1 call / 1000 / 500 / 1500 tokens", second)
	}
	unknown := byIP[""]
	if unknown.Calls != 1 || unknown.InputTokens != 5 || unknown.TotalTokens != 10 {
		t.Fatalf("unknown IP stats = %+v, want 1 call / 5 / 10 tokens", unknown)
	}
	if unknown.LastSeenMS <= 0 {
		t.Fatalf("unknown IP last_seen_ms = %d, want > 0", unknown.LastSeenMS)
	}

	// Exact-match filter on a single IP.
	filtered, err := repo.ClientIPModelStatsWithFilter(ctx, AnalyticsFilter{FromMS: fromMS, ToMS: toMS, IncludeFailed: true, ClientIPs: []string{"203.0.113.1"}})
	if err != nil {
		t.Fatalf("filtered client IP stats: %v", err)
	}
	if len(filtered) != 1 || filtered[0].ClientIP != "203.0.113.1" || filtered[0].Calls != 2 {
		t.Fatalf("filtered client IP stats = %+v, want only 203.0.113.1 with 2 calls", filtered)
	}

	// An empty filter value selects only the unknown-IP bucket.
	unknownOnly, err := repo.ClientIPModelStatsWithFilter(ctx, AnalyticsFilter{FromMS: fromMS, ToMS: toMS, IncludeFailed: true, ClientIPs: []string{""}})
	if err != nil {
		t.Fatalf("unknown-only client IP stats: %v", err)
	}
	if len(unknownOnly) != 1 || unknownOnly[0].ClientIP != "" || unknownOnly[0].Calls != 1 {
		t.Fatalf("unknown-only client IP stats = %+v, want only the empty-IP bucket with 1 call", unknownOnly)
	}

	// A mixed filter keeps both the named IP and the unknown bucket.
	mixed, err := repo.ClientIPModelStatsWithFilter(ctx, AnalyticsFilter{FromMS: fromMS, ToMS: toMS, IncludeFailed: true, ClientIPs: []string{"198.51.100.7", ""}})
	if err != nil {
		t.Fatalf("mixed client IP stats: %v", err)
	}
	if len(mixed) != 2 {
		t.Fatalf("mixed client IP stats groups = %d, want 2", len(mixed))
	}

	// Distinct IP values are exposed to the filter selectors (unknown bucket
	// excluded: distinct values only carry non-empty IPs).
	options, err := repo.FilterOptionValuesWithFilter(ctx, filter)
	if err != nil {
		t.Fatalf("filter option values: %v", err)
	}
	if len(options.ClientIPs) != 2 || options.ClientIPs[0] != "198.51.100.7" || options.ClientIPs[1] != "203.0.113.1" {
		t.Fatalf("filter option client IPs = %v, want [198.51.100.7 203.0.113.1]", options.ClientIPs)
	}
	page, err := repo.ClientIPOptions(ctx, filter, "", 0, "", 51)
	if err != nil || len(page) != 2 || page[0].IP != "198.51.100.7" {
		t.Fatalf("client IP page = %v, err = %v", page, err)
	}
	page, err = repo.ClientIPOptions(ctx, filter, "113.", 0, "", 51)
	if err != nil || len(page) != 1 || page[0].IP != "203.0.113.1" {
		t.Fatalf("IP search = %v, err = %v", page, err)
	}
	page, err = repo.ClientIPOptions(ctx, filter, "%", 0, "", 51)
	if err != nil || len(page) != 0 {
		t.Fatalf("literal search = %v, err = %v", page, err)
	}
}
