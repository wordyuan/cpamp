package updatecheck

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type registryTransport func(*http.Request) (*http.Response, error)

func (f registryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestForkVersionOrder(t *testing.T) {
	for _, tc := range []struct {
		target, current string
		want            int
	}{
		{"v1.14.14+wy.10", "v1.14.14+wy.9", 1},
		{"v1.14.14+wy.10", "v1.14.14-wy.10", 0},
		{"v1.14.14+wy.10.r2", "v1.14.14+wy.10", 1},
		{"v1.14.14+wy.10.r10", "v1.14.14+wy.10.r2", 1},
		{"v1.14.14+wy.10", "v1.14.14+wy.11", -1},
		{"v1.14.14+wy.10", "v1.14.15+wy.1", -1},
		{"v1.14.15+wy.1", "v1.14.14+wy.100", 1},
		{"v1.14.14+wy.1", "v1.14.14", 1},
	} {
		cur, err := runningVersion(tc.current)
		if err != nil || compareFork(tc.target, tc.current, cur) != tc.want {
			t.Errorf("target %s vs current %s, want %d, err %v", tc.target, tc.current, tc.want, err)
		}
	}
}

// 保存失败后必须恢复上次选择，并允许后续检查重新取得主锁。
func TestSetChannelRestoresForkAndUnlocksOnSaveFailure(t *testing.T) {
	ctx := context.Background()
	s := New(&memoryStore{fail: true}, "v1.14.15+wy.1", "", false)
	if err := s.load(ctx); err != nil {
		t.Fatal(err)
	}
	s.state.Fork.Selected = true
	if _, err := s.SetChannel(ctx, "stable"); err == nil {
		t.Fatal("expected channel persistence error")
	}
	if !s.mu.TryLock() {
		t.Fatal("channel persistence failure left the service locked")
	}
	defer s.mu.Unlock()
	if s.state.Preference != "auto" || !s.state.Fork.Selected {
		t.Fatalf("lost channel preference after rollback: %s, fork=%v", s.state.Preference, s.state.Fork.Selected)
	}
}

func TestForkDiscoveryAndChannelIsolation(t *testing.T) {
	ctx := context.Background()
	store := &memoryStore{}
	s, _, indices := testService(t, "v1.14.14", "v1.14.14", store)
	if st, err := s.Check(ctx); err != nil || st.Channel != "stable" || st.State != "up_to_date" {
		t.Fatalf("upstream: %+v %v", st, err)
	}
	// 已有上游检查记录的数据库随镜像升级，auto 应立即检查个性化版。
	s.current = "v1.14.14+wy.9"
	if st, err := s.Status(ctx); err != nil || st.Channel != "fork" || st.State != "never_checked" ||
		st.Target != nil || !st.LastSuccess.IsZero() {
		t.Fatalf("unexpected inherited history: %+v %v", st, err)
	}
	original := s.client.Transport
	manifest := "sha256:" + strings.Repeat("a", 64)
	config := "sha256:" + strings.Repeat("b", 64)
	commit := strings.Repeat("c", 40)
	blobURL := "https://pkg-containers.githubusercontent.com/test"
	redirect := blobURL
	source := forkRepository
	calls := 0
	s.client.Transport = registryTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		raw := r.URL.String()
		token := r.Header.Get("Authorization")
		if raw == registryToken || raw == blobURL {
			if token != "" {
				t.Fatal("unexpected authorization header")
			}
		} else if token != "Bearer test-token" {
			t.Fatal("missing pull token")
		}
		res := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Request: r}
		var body string
		switch raw {
		case registryToken:
			body = `{"token":"test-token"}`
		case registryBase + "manifests/latest":
			body = `{"manifests":[{},{"digest":"` + manifest + `","platform":{"os":"linux","architecture":"amd64"}}]}`
		case registryBase + "manifests/" + manifest:
			body = `{"config":{"digest":"` + config + `"}}`
		case registryBase + "blobs/" + config:
			res.StatusCode = http.StatusTemporaryRedirect
			res.Header.Set("Location", redirect)
		case blobURL:
			body = `{"config":{"Labels":{"org.opencontainers.image.source":"` + source +
				`","org.opencontainers.image.version":"v1.14.14+wy.10","org.opencontainers.image.revision":"` + commit + `"}}}`
		default:
			t.Fatalf("unexpected request to %s", raw)
		}
		res.Body = io.NopCloser(strings.NewReader(body))
		return res, nil
	})
	st, err := s.Check(ctx)
	if err != nil || calls != 5 || st.ChannelPreference != "auto" || st.State != "update_available" ||
		st.Stale || st.LastError != "" || st.Target == nil || st.UpgradeAction != "direct" {
		t.Fatalf("auto fork: %+v %v", st, err)
	}
	info := st.Target
	if info.Release.Stage != "fork" || info.Release.SourceCommit != commit || info.Release.Version != "v1.14.14+wy.10" ||
		info.Distribution.Docker.Image != forkImageName || info.Distribution.Docker.VersionTag != "v1.14.14-wy.10" ||
		len(info.Distribution.Native.Assets) != 0 || strings.Contains(string(store.data), "test-token") {
		t.Fatalf("incorrect image: %+v", info)
	}
	if claimed, err := s.Claim(ctx); err != nil || claimed == nil || claimed.Release.Version != info.Release.Version {
		t.Fatalf("claim: %+v %v", claimed, err)
	}
	if st, err = s.SetChannel(ctx, "fork"); err != nil || st.ChannelPreference != "fork" || st.LastError != "" {
		t.Fatalf("explicit fork: %+v %v", st, err)
	}
	restarted := New(store, "v1.14.14", "", true)
	if st, err = restarted.Status(ctx); err != nil || st.Channel != "fork" || st.ChannelPreference != "fork" ||
		st.State != "update_available" || st.Target == nil || st.Stale {
		t.Fatalf("persisted fork: %+v %v", st, err)
	}
	if claimed, err := restarted.Claim(ctx); err != nil || claimed != nil {
		t.Fatalf("duplicate notification: %+v %v", claimed, err)
	}

	// 不可信的重定向、标签或清单不能覆盖上一次成功检查的镜像。
	s.now = func() time.Time { return time.Now().Add(8 * time.Hour) }
	for _, invalid := range []string{"redirect", "source", "digest"} {
		switch invalid {
		case "redirect":
			redirect = "https://example.invalid/config"
		case "source":
			redirect, source = blobURL, Repository
		case "digest":
			source, manifest = forkRepository, "../invalid"
		}
		st, err = s.SetChannel(ctx, "fork")
		if err != nil || st.LastError == "" || !st.Stale || st.Target == nil ||
			st.Target.Release.Version != info.Release.Version {
			t.Fatalf("invalid %s: %+v %v", invalid, st, err)
		}
	}
	s.client.Transport = original
	st, err = s.SetChannel(ctx, "stable")
	if err != nil || st.State != "up_to_date" || st.LastError != "" || st.Stale ||
		st.Target.Release.Stage != "stable" || indices.Load() != 2 {
		t.Fatalf("switch back to upstream: %+v %v", st, err)
	}
}

func TestUpstreamLegacyReleaseLinks(t *testing.T) {
	info := fixture("v1.14.14")
	for lang, note := range info.Content.Notes {
		info.Content.Notes[lang] = strings.Replace(note, Repository, legacyRepository, 1)
	}
	info.Update.UpgradeGuideURL = info.Content.Notes["zh"]
	if err := info.Validate(info.Release.Version); err != nil {
		t.Fatal(err)
	}
	s := New(&memoryStore{}, "v1.14.13", "", false)
	s.state = State{
		Preference: "stable",
		Index:      &Index{Channels: map[string]*Target{"stable": {Version: info.Release.Version}}},
		Releases:   map[string]ReleaseInfo{info.Release.Version: info},
	}
	st := s.snapshot()
	if st.Target == nil || !strings.HasPrefix(st.Target.Update.UpgradeGuideURL, Repository+"/blob/") {
		t.Fatalf("legacy guide not redirected: %+v", st)
	}
	info.Update.UpgradeGuideURL = Repository + "-other/guide"
	if info.Validate(info.Release.Version) == nil {
		t.Fatal("accepted an unrelated repository")
	}
}
