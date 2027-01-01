package ipregion

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIPRegionParse(t *testing.T) {
	for raw, want := range map[string]Result{
		"中国|广东省|深圳市| 中国电信 |CN":           {Region: "中国 · 广东省 · 深圳市", ISP: "中国电信", Alpha2Code: "CN"},
		"中国|北京市|北京市|0|CN":                {Region: "中国 · 北京市", Alpha2Code: "CN"},
		"Japan|Tokyo|0| |JP":             {Region: "Japan · Tokyo", Alpha2Code: "JP"},
		"Japan|Tokyo|0|Reserved|JP":      {Region: "Japan · Tokyo", Alpha2Code: "JP"},
		"Japan|Tokyo|0|WIDE Project|JP":  {Region: "Japan · Tokyo", ISP: "WIDE Project", Alpha2Code: "JP"},
		"Reserved|Reserved|Reserved|0|0": {},
		"0|0|0|Provider|US":              {ISP: "Provider", Alpha2Code: "US"},
		"invalid":                        {},
	} {
		got, err := (Layout{Format: standard}).parseRecord(raw)
		if (err != nil) != (raw == "invalid") || got.Result != want || got.DisplayRegion() != want.Region {
			t.Errorf("parseRegion(%q) = %+v, want %+v", raw, got, want)
		}
	}
}

// 经度和纬度是独立可选列，零值、负值和小数精度均按原串保留。
func TestMappedNetworkFields(t *testing.T) {
	layout := Layout{Format: "mapped", Mapping: map[string]int{
		"country": 1, "province": 3, "city": 4, "district": 5, "township": 6, "longitude": 7, "latitude": 8, "isp": 9,
	}}
	got, err := layout.parseRecord("中国|华东|山东省|济南市|历下区|泉城路街道|117.1|36.7|中国联通")
	if err != nil || got.Longitude != "117.1" || got.Latitude != "36.7" || got.ISP != "中国联通" || got.Region != "中国 · 山东省 · 济南市" || got.DisplayRegion() != "中国 · 山东省 · 济南市 · 历下区" || got.Alpha2Code != "" || got.ASN != "" {
		t.Fatalf("nine fields: %+v", got)
	}
	layout = Layout{Format: "mapped", Mapping: map[string]int{"longitude": 1, "latitude": 2, "alpha2_code": 3, "asn": 4}}
	if got, err := layout.parseRecord("0|-22.5000|0|Reserved"); err != nil || got.Result != (Result{Longitude: "0", Latitude: "-22.5000"}) {
		t.Fatalf("coordinates: %+v", got)
	}
}

// 单个 IP 最多显示到区县，城市汇总不分区县。乡镇不能代替缺失的区县。
func TestDisplayRegion(t *testing.T) {
	const city = "中国 · 山东省 · 济南市"
	for _, tc := range []struct{ raw, group, display string }{
		{"中国|山东省|济南市| 历下区 |泉城路街道|联通", city, city + " · 历下区"},
		{"中国|山东省|济南市||泉城路街道|联通", city, city},
		{"中国|山东省|济南市|  |0|联通", city, city},
		{"中国|山东省|济南市|0|0|联通", city, city},
		{"中国|山东省|济南市|Reserved|0|联通", city, city},
		{"中国|山东省|济南市|济南市|0|联通", city, city},
		{"中国|北京市|北京市|海淀区|0|联通", "中国 · 北京市", "中国 · 北京市 · 海淀区"},
		{"0|0|0|历下区|0|联通", "", "历下区"},
		{"0|0|0|0|泉城路街道|联通", "", ""},
	} {
		got, err := (Layout{Format: extended}).parseRecord(tc.raw)
		if err != nil || got.Region != tc.group || got.DisplayRegion() != tc.display || got.ISP != "联通" {
			t.Errorf("%q: group %q, display %q, ISP %q", tc.raw, got.Region, got.DisplayRegion(), got.ISP)
		}
	}
}

func TestIPRegionUnavailable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ip2region_v4.xdb"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Open(dir)
	if err == nil || r != nil {
		t.Fatalf("expected unavailable databases, got %v, %v", r, err)
	}
	for _, ip := range []string{"10.0.0.1", "172.22.0.1", "::ffff:192.168.0.1", "::1", "fe80::1", "fd00::1"} {
		if got := r.Lookup(ip); got != (Result{Region: "local"}) {
			t.Errorf("Lookup(%q) = %q, want local", ip, got)
		}
	}
	for _, ip := range []string{"", "invalid", "0.0.0.0", "::", "8.8.8.8"} {
		if got := r.Lookup(ip); got != (Result{}) {
			t.Errorf("Lookup(%q) = %q, want unknown", ip, got)
		}
	}
}

// 使用显式提供的真实数据库，日常单测不依赖网络或仓库外的文件。
func TestIPRegionOfflineDatabases(t *testing.T) {
	dir := os.Getenv("IP2REGION_TEST_DIR")
	if dir == "" {
		t.Skip("set IP2REGION_TEST_DIR to test official xdb files")
	}
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for i, name := range names {
		single, err := openSingle(filepath.Join(dir, name), i, Layout{Format: standard})
		if err != nil {
			t.Fatalf("open bundled %s: %v", name, err)
		}
		single.Close()
	}
	for _, ip := range []string{"113.92.157.29", "240e:3b7:3272:d8d0:db09:c067:8d59:539e"} {
		got := r.Lookup(ip)
		if got.Region == "" || got.Region == "local" || r.Lookup(ip) != got {
			t.Fatalf("unexpected region for %s: %q", ip, got)
		}
		t.Logf("%s -> %+v", ip, got)
	}
	if r.Lookup("::ffff:113.92.157.29") != r.Lookup("113.92.157.29") || r.cache.Len() != 2 {
		t.Fatal("expected one cached result per normalized IP")
	}
	partial := t.TempDir()
	data, err := os.ReadFile(filepath.Join(dir, "ip2region_v4.xdb"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(partial, "ip2region_v4.xdb"), data, 0600); err != nil {
		t.Fatal(err)
	}
	v4, err := Open(partial)
	if err == nil || v4 == nil {
		t.Fatal("expected usable IPv4 and a missing IPv6 warning")
	}
	defer v4.Close()
	if v4.Lookup("113.92.157.29") != r.Lookup("113.92.157.29") || v4.Lookup("240e:3b7::1") != (Result{}) {
		t.Fatal("partial databases should resolve only the available family")
	}
}
