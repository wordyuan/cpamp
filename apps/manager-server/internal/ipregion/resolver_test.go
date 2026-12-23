package ipregion

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIPRegionParse(t *testing.T) {
	for raw, want := range map[string]Result{
		"中国|广东省|深圳市| 中国电信 |CN":           {Region: "中国 · 广东省 · 深圳市", ISP: "中国电信"},
		"中国|北京市|北京市|0|CN":                {Region: "中国 · 北京市"},
		"Japan|Tokyo|0| |JP":             {Region: "Japan · Tokyo"},
		"Japan|Tokyo|0|Reserved|JP":      {Region: "Japan · Tokyo"},
		"Japan|Tokyo|0|WIDE Project|JP":  {Region: "Japan · Tokyo", ISP: "WIDE Project"},
		"Reserved|Reserved|Reserved|0|0": {},
		"0|0|0|Provider|US":              {ISP: "Provider"},
		"invalid":                        {},
	} {
		if got := parseRegion(raw); got != want {
			t.Errorf("parseRegion(%q) = %+v, want %+v", raw, got, want)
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
