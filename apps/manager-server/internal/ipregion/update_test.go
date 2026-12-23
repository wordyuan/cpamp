package ipregion

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestIPRegionCheckRejectsInvalidMetadata(t *testing.T) {
	m := NewManager("", t.TempDir())
	defer m.Close()
	for _, body := range []string{"[]", "not json", `[{"name":"ip2region_v4.xdb","type":"file","sha":"invalid","size":2345678}]`} {
		m.client.Transport = transportFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != repoURL+"/contents/data?ref=master" || req.Header.Get("Authorization") != "" {
				t.Fatalf("unexpected metadata request: %s", req.URL)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		if _, err := m.Check(context.Background()); err == nil {
			t.Fatalf("accepted bad metadata: %s", body)
		}
	}
}

// 在本地模拟 GitHub 返回真实文件，验证切换、单协议更新、缓存失效及失败恢复。
func TestIPRegionHotUpdate(t *testing.T) {
	bundled := os.Getenv("IP2REGION_TEST_DIR")
	if bundled == "" {
		t.Skip("set IP2REGION_TEST_DIR to test with the official files")
	}
	ctx := context.Background()
	data := t.TempDir()
	m := NewManager(bundled, data)
	defer m.Close()
	const ip = "113.92.157.29"
	original := m.Lookup(ip)
	if original.Region == "" {
		t.Fatal("missing baseline lookup")
	}
	var files snapshot
	for i, name := range names {
		info, err := os.Stat(filepath.Join(bundled, name))
		if err != nil {
			t.Fatal(err)
		}
		files[i] = remoteFile{Name: name, Type: "file", SHA: m.ids[i], Size: info.Size()}
	}
	var download []byte
	var requests int
	m.client.Transport = transportFunc(func(req *http.Request) (*http.Response, error) {
		body, err := json.Marshal(files)
		if err != nil {
			return nil, err
		}
		switch req.URL.String() {
		case repoURL + "/contents/data?ref=master":
		case repoURL + "/git/blobs/" + files[0].SHA:
			if req.Header.Get("Accept") != "application/vnd.github.raw+json" {
				t.Fatal("expected raw xdb data")
			}
			requests++
			body = download
		default:
			t.Fatalf("unexpected download: %s", req.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})
	current, err := m.Check(ctx)
	if err != nil || current.Bytes != 0 || current.IPv4 || current.IPv6 || requests != 0 {
		t.Fatalf("expected no downloads: %+v, %v", current, err)
	}
	download, err = os.ReadFile(filepath.Join(bundled, names[0]))
	if err != nil {
		t.Fatal(err)
	}
	// 修改构建时间，保持数据格式有效，模拟只有 IPv4 库发生变化。
	download[4] ^= 1
	files[0].SHA, err = blobID(bytes.NewReader(download), files[0].Size, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := m.Check(ctx)
	if err != nil || !plan.IPv4 || plan.IPv6 || plan.Bytes != files[0].Size || requests != 0 {
		t.Fatalf("expected only IPv4: %+v, %v", plan, err)
	}
	if err := m.Apply(ctx, current.Version); !errors.Is(err, ErrChanged) || requests != 0 {
		t.Fatal("accepted stale plan")
	}
	before := m.active
	download[5] ^= 1
	if err := m.Apply(ctx, plan.Version); err == nil || m.active != before || m.Lookup(ip) != original {
		t.Fatal("corrupt download replaced current database")
	}
	download[5] ^= 1
	m.op.Lock()
	_, err = m.Check(ctx)
	m.op.Unlock()
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("overlapping check: %v", err)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if m.Lookup(ip) != original {
					t.Error("lookup unavailable during update")
					return
				}
			}
		}
	}()
	err = m.Apply(ctx, plan.Version)
	close(stop)
	wg.Wait()
	if err != nil || requests != 2 || m.active == before || m.active.cache == before.cache {
		t.Fatalf("expected one new download and a fresh resolver: %v, downloads=%d", err, requests)
	}
	if err := m.Apply(ctx, plan.Version); err != nil || requests != 2 {
		t.Fatalf("repeated update downloaded again: %v", err)
	}
	// 连续安装时需要替换已有标记并清理旧快照，不能误删预置目录。
	previous := m.dir
	download[4] ^= 2
	files[0].SHA, err = blobID(bytes.NewReader(download), files[0].Size, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	plan, err = m.Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(ctx, plan.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(previous); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("obsolete snapshot was not removed: %v", err)
	}
	restarted := NewManager("", data)
	if restarted.ids != m.ids || restarted.Lookup(ip) != original {
		t.Error("failed to restore installed snapshot")
	}
	restarted.Close()
	if err := os.WriteFile(filepath.Join(m.root, "current"), []byte("../invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	fallback := NewManager(bundled, data)
	defer fallback.Close()
	if fallback.installed || fallback.dir != bundled || fallback.Lookup(ip) != original {
		t.Fatal("invalid marker did not fall back to the bundled database")
	}
}
