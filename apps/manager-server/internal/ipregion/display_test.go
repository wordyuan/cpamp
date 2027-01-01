package ipregion

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/lionsoul2014/ip2region/binding/golang/xdb"
)

// 切换字段只影响业务展示，预览、城市汇总键和已缓存地址都保持不变。
func TestDisplaySettings(t *testing.T) {
	data := t.TempDir()
	const raw = "中国|北京市|北京市|海淀区|中关村街道|联通"
	m := NewManager("", data)
	defer m.Close()
	ctx := context.Background()
	if err := m.Upload(ctx, "ipv4", m.revision(0), "display.xdb", bytes.NewReader(fixtureXDB(xdb.IPv4, raw))); err != nil {
		t.Fatal(err)
	}
	if err := m.Select(ctx, "ipv4", m.revision(0), "custom", Layout{Format: extended}); err != nil {
		t.Fatal(err)
	}
	generation := m.Generation()
	const addr = "8.8.8.8"
	before := m.Lookup(addr)
	loc, city := m.Locate(addr)
	if city != "中国 · 北京市" || loc.Region != "中国 · 北京市 · 海淀区" || loc.ISP != "联通" {
		t.Fatalf("default: %+v %q", loc, city)
	}
	next := DisplaySettings{City: true, Township: true, Separator: " / ", Style: "single", Deduplicate: true}
	if err := m.SaveDisplay(ctx, m.Display(), next); err != nil {
		t.Fatal(err)
	}
	if m.Generation() != generation+1 || m.override[0].cache.Len() != 1 {
		t.Fatal("display change must invalidate the overview only")
	}
	if invalid, _ := m.Locate("invalid"); invalid.Style != "single" || !invalid.Wrap {
		t.Fatalf("invalid IP ignored display settings: %+v", invalid)
	} else if missing, _ := m.Locate("2001:db8::1"); invalid != missing {
		t.Fatalf("inconsistent empty locations: %+v vs %+v", invalid, missing)
	}
	got, group := m.Locate(addr)
	if group != city || got.Region != "北京市 / 中关村街道" || got.ISP != "" || !got.Wrap || got.Style != "single" || m.Lookup(addr) != before {
		t.Fatalf("custom: %+v %q", got, group)
	}
	if err := m.SaveDisplay(ctx, defaultDisplay, defaultDisplay); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale writer: %v", err)
	}
	if err := m.SaveDisplay(ctx, next, DisplaySettings{Style: "full"}); !errors.Is(err, ErrInput) {
		t.Fatalf("empty fields: %v", err)
	}
	restarted := NewManager("", data)
	defer restarted.Close()
	if loc, _ := restarted.Locate(addr); loc != got || restarted.Display() != next {
		t.Fatalf("restore: %+v", loc)
	}
}

// 无区县的库只保留城市前缀，带分隔符的列和缺失列仍须保持原始层级。
func TestPlaceBoundaries(t *testing.T) {
	for _, tc := range []struct {
		format string
		raw    string
		want   [5]string
	}{
		{standard, "A · B||C|ISP|CN", [5]string{"A · B", "", "C"}},
		{extended, "|直辖市|直辖市||镇|ISP", [5]string{"", "直辖市", "直辖市", "", "镇"}},
		{extended, "|||区|区|ISP", [5]string{"", "", "", "区", "区"}},
	} {
		record, err := (Layout{Format: tc.format}).parseRecord(tc.raw)
		if got := record.placeNames(); err != nil || got != tc.want {
			t.Fatalf("fields %q: got %q, want %q", tc.raw, got, tc.want)
		}
	}
}

// 省市同名、三列网络信息重复时可选择保留原值，缺省的公司和 ASN 不出现在业务页面。
func TestDisplayDuplicates(t *testing.T) {
	r, err := (Layout{Format: asn8}).parseRecord("中国|北京市|北京市||Network|AS123|NETWORK|Network")
	if err != nil {
		t.Fatal(err)
	}
	d := defaultDisplay
	if got := d.location(r); got.ISP != "Network" || got.ASOrg != "" || got.Company != "" || got.ASN != "" {
		t.Fatalf("default: %+v", got)
	}
	d.Company, d.ASN, d.Deduplicate = true, true, false
	if got := d.location(r); got.Region != "中国 · 北京市 · 北京市" || got.ASOrg != "NETWORK" || got.Company != "Network" || got.ASN != "AS123" {
		t.Fatalf("all fields: %+v", got)
	}
	d.ISP, d.Deduplicate = false, true
	if got := d.location(r); got.ASOrg != "NETWORK" || got.Company != "" {
		t.Fatalf("first enabled field: %+v", got)
	}
}
