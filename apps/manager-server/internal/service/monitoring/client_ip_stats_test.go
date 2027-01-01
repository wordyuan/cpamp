package monitoring

import (
	"context"
	"math"
	"net/netip"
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

func TestAnalyticsClientIPStats(t *testing.T) {
	db := newMonitoringTestStore(t)
	ctx := context.Background()
	fromMS := int64(1_778_000_000_000)
	toMS := fromMS + 2*60*60*1000
	latencyA := int64(200)
	latencyB := int64(100)

	if err := db.SaveModelPrices(ctx, map[string]store.ModelPrice{
		"gemini-2.5-pro": {Prompt: 1, Completion: 2, Cache: 0.5},
	}); err != nil {
		t.Fatalf("save model prices: %v", err)
	}
	first := monitoringEvent("client-ip-a-1", fromMS+1_000, "gemini-2.5-pro", "auth-1", "source-a", false, 100, 50, 10, 0, 160, &latencyA)
	first.ClientIP = "203.0.113.1"
	second := monitoringEvent("client-ip-a-2", fromMS+2_000, "gemini-2.5-pro", "auth-1", "source-a", true, 10, 0, 0, 0, 10, &latencyB)
	second.ClientIP = "203.0.113.1"
	third := monitoringEvent("client-ip-unknown-1", fromMS+3_000, "gemini-2.5-pro", "auth-2", "source-b", false, 5, 5, 0, 0, 10, nil)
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
	const wantCost = (110 + (50+10)*2) / 1e6
	if math.Abs(known.Cost-wantCost) > 1e-12 {
		t.Fatalf("203.0.113.1 cost = %v, want %v", known.Cost, wantCost)
	}
	if known.AvgLatencyMS == nil || *known.AvgLatencyMS != 150 {
		t.Fatalf("203.0.113.1 avg latency = %v, want 150", known.AvgLatencyMS)
	}
	if len(known.Models) != 1 || known.Models[0].Model != "gemini-2.5-pro" {
		t.Fatalf("203.0.113.1 models = %#v, want one gemini-2.5-pro row", known.Models)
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
