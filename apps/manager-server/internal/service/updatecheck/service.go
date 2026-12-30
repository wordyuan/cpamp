package updatecheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Store interface {
	LoadUpdateCheck(context.Context) ([]byte, error)
	SaveUpdateCheck(context.Context, []byte) error
	ClaimUpdateNotification(context.Context, string) (bool, error)
	DismissUpdateNotification(context.Context, string) error
}

// 两个更新源独立记录检查结果，防止沿用另一个源的成功时间和冷却时间。
type checkHistory struct {
	LastAttempt time.Time `json:"last_attempt_at"`
	LastSuccess time.Time `json:"last_success_at"`
	LastError   string    `json:"last_error,omitempty"`
}

type State struct {
	checkHistory
	SchemaVersion int                    `json:"schema_version"`
	Preference    string                 `json:"channel_preference"`
	Fork          forkState              `json:"fork"`
	Index         *Index                 `json:"index,omitempty"`
	Releases      map[string]ReleaseInfo `json:"releases"`
}
type Status struct {
	CurrentVersion    string        `json:"current_version"`
	SourceCommit      string        `json:"source_commit"`
	ChannelPreference string        `json:"channel_preference"`
	Channel           string        `json:"channel"`
	Automatic         bool          `json:"automatic"`
	State             string        `json:"state"`
	LastSuccess       time.Time     `json:"last_success_at"`
	LastError         string        `json:"last_error,omitempty"`
	Stale             bool          `json:"stale"`
	Target            *ReleaseInfo  `json:"target,omitempty"`
	UpgradeAction     string        `json:"upgrade_action,omitempty"`
	V2Feed            *V2FeedStatus `json:"v2_feed,omitempty"`
}
type Service struct {
	mu                  sync.Mutex
	store               Store
	current, commit     string
	automatic           bool
	loaded              bool
	persistenceFailed   bool
	state               State
	v2Mu                sync.Mutex
	v2Loaded            bool
	v2LoadError         string
	v2PersistenceFailed bool
	v2State             V2FeedState
	v2Checking          atomic.Bool
	v2WG                sync.WaitGroup
	v2FetchTimeout      time.Duration
	client              *http.Client
	indexURL            string
	releaseURL          func(string) string
	v2IndexURL          string
	v2ReleaseURL        func(string) string
	now                 func() time.Time
}

func New(store Store, current, commit string, automatic bool) *Service {
	return &Service{
		store:          store,
		current:        current,
		commit:         commit,
		automatic:      automatic,
		now:            time.Now,
		v2State:        defaultV2FeedState(),
		v2FetchTimeout: defaultV2FetchTimeout,
		indexURL:       IndexURL,
		releaseURL:     func(tag string) string { return Repository + "/releases/download/" + tag + "/release-info.json" },
		v2IndexURL:     V2IndexURL,
		v2ReleaseURL: func(relPath string) string {
			return V2Repository + "/" + strings.TrimPrefix(relPath, "/")
		},
		client: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			h := req.URL.Host
			if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil || (h != "github.com" && h != "release-assets.githubusercontent.com" && h != "objects.githubusercontent.com" && h != "raw.githubusercontent.com") {
				return errors.New("untrusted update redirect")
			}
			return nil
		}},
	}
}

// 加载旧版上游状态及本分支隔离的 GHCR 记录。
func (s *Service) load(ctx context.Context) error {
	if s.loaded {
		return nil
	}
	data, err := s.store.LoadUpdateCheck(ctx)
	if err != nil {
		return err
	}
	st := State{SchemaVersion: 1, Preference: "auto", Releases: map[string]ReleaseInfo{}}
	if len(data) > 0 {
		if err = json.Unmarshal(data, &st); err != nil {
			return errors.New("invalid persisted update state")
		}
		if st.SchemaVersion != 1 || !ValidPreference(st.Preference) || st.Releases == nil {
			return errors.New("unsupported persisted update state")
		}
		// 个性化版缓存只存镜像身份，失效时不影响上游通道。
		if st.Fork.Image != nil && !st.Fork.Image.valid() {
			st.Fork = forkState{Selected: st.Fork.Selected}
		}
		if st.Index != nil {
			if err = st.Index.Validate(); err != nil {
				return err
			}
		}
		for tag, info := range st.Releases {
			if err = info.Validate(tag); err != nil {
				return err
			}
		}
	}
	s.state = st
	s.loaded = true
	return nil
}
func (s *Service) save(ctx context.Context) error {
	data, err := json.Marshal(s.state)
	if err == nil {
		err = s.store.SaveUpdateCheck(ctx, data)
	}
	s.persistenceFailed = err != nil
	return err
}

// ValidPreference 在接口和持久化边界共用允许的通道列表。
func ValidPreference(p string) bool {
	return p == "auto" || p == "fork" || p == "stable" || p == "rc" || p == "beta"
}

// 显式选择个性化版时保留旧版可读取的 channel_preference，便于切回上游镜像。
func (s *Service) preference() string {
	if s.state.Fork.Selected {
		return "fork"
	}
	return s.state.Preference
}

// 自动模式跟随当前镜像，手动选择的上游阶段不受个性化版本号影响。
func (s *Service) channel() string {
	if pref := s.preference(); pref != "auto" {
		return pref
	}
	if forkVersionPattern.MatchString(s.current) {
		return "fork"
	}
	v, err := ParseVersion(s.current)
	if err != nil || v.Stage == "" {
		return "stable"
	}
	return v.Stage
}

// 根据当前生效的更新源隔离检查记录，沿用原有上游缓存格式。
func (s *Service) history() *checkHistory {
	if s.channel() == "fork" {
		return &s.state.Fork.checkHistory
	}
	return &s.state.checkHistory
}

// 只展示所选更新源的候选版本，个性化版单独比较构建号。
func (s *Service) snapshot() Status {
	h := s.history()
	out := Status{
		CurrentVersion: s.current, SourceCommit: s.commit, ChannelPreference: s.preference(),
		Channel: s.channel(), Automatic: s.automatic, State: "never_checked",
		LastSuccess: h.LastSuccess, LastError: h.LastError,
		Stale: h.LastSuccess.IsZero() || s.now().Sub(h.LastSuccess) > 7*time.Hour,
	}
	if s.persistenceFailed {
		out.LastError = "update state persistence failed"
	}
	cur, err := runningVersion(s.current)
	if err != nil || cur.Stage == "" {
		out.State = "unknown_version"
		return out
	}
	if out.Channel == "fork" {
		return s.forkSnapshot(out, cur)
	}
	if s.state.Index == nil {
		return out
	}
	target := s.state.Index.Channels[out.Channel]
	if target == nil {
		out.State = "no_candidate"
		return out
	}
	v, _ := ParseVersion(target.Version)
	cmp := Compare(v, cur)
	if cmp < 0 {
		out.State = "ahead_of_channel"
		return out
	}
	info, ok := s.state.Releases[target.Version]
	if !ok {
		return out
	}
	// 仅将展示给用户的旧升级指南指向迁移后的仓库，保留缓存内的原始发行信息。
	if suffix, ok := strings.CutPrefix(info.Update.UpgradeGuideURL, legacyRepository+"/"); ok {
		info.Update.UpgradeGuideURL = Repository + "/" + suffix
	}
	out.Target = &info
	if cmp == 0 {
		out.State = "up_to_date"
		return out
	}
	out.State = "update_available"
	out.UpgradeAction = "direct"
	// Major transitions, breaking changes, or migration requirements always require a reviewed guide.
	if info.Update.Breaking ||
		info.Update.MigrationRequired ||
		v.core[0] != cur.core[0] {
		out.UpgradeAction = "migration_guide"
	}
	if min := info.Update.MinimumDirectUpgradeVersion; min != nil {
		m, _ := ParseVersion(*min)
		if Compare(cur, m) < 0 {
			out.UpgradeAction = "migration_guide"
		}
	}
	return out
}
func (s *Service) Status(ctx context.Context) (Status, error) {
	s.mu.Lock()
	if err := s.load(ctx); err != nil {
		s.mu.Unlock()
		return Status{}, err
	}
	out := s.snapshot()
	s.mu.Unlock()
	out.V2Feed = s.v2Status(ctx)
	return out, nil
}

// SetChannel 保存失败时回滚通道和个性化选择，释放主锁后再处理独立的 V2 订阅。
func (s *Service) SetChannel(ctx context.Context, p string) (Status, error) {
	if !ValidPreference(p) {
		return Status{}, errors.New("invalid channel")
	}
	s.mu.Lock()
	if err := s.load(ctx); err != nil {
		s.mu.Unlock()
		return Status{}, err
	}
	old, selected := s.state.Preference, s.state.Fork.Selected
	s.state.Fork.Selected = p == "fork"
	if s.state.Fork.Selected {
		p = "auto"
	}
	s.state.Preference = p
	if err := s.save(ctx); err != nil {
		s.state.Preference, s.state.Fork.Selected = old, selected
		s.mu.Unlock()
		return Status{}, err
	}
	out, err := s.checkLocked(ctx, true)
	s.mu.Unlock()
	s.triggerV2CheckAsync(ctx)
	out.V2Feed = s.v2Status(ctx)
	return out, err
}

// 上游索引及发行信息使用 GitHub 的 JSON 接口。
func (s *Service) fetch(ctx context.Context, raw string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	return fetchJSON(s.client, req, dst)
}

// 两个来源共享响应大小限制与单一 JSON 文档校验，重定向策略由各自的客户端控制。
func fetchJSON(client *http.Client, req *http.Request, dst any) error {
	res, err := client.Do(req)
	if err != nil {
		return errors.New("update network request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("update source returned HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 256*1024+1))
	if err != nil {
		return errors.New("update download failed")
	}
	if len(data) > 256*1024 {
		return errors.New("update metadata too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err = dec.Decode(dst); err != nil {
		return errors.New("invalid update JSON")
	}
	if err = dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing update JSON")
	}
	return nil
}

// The mutex serializes discovery/download/persistence. Normal checks for each source share a 60-second
// cooldown; channel changes force an immediate check. Failed persistence retains downloaded data in memory.
func (s *Service) Check(ctx context.Context) (Status, error) {
	s.mu.Lock()
	if err := s.load(ctx); err != nil {
		s.mu.Unlock()
		return Status{}, err
	}
	out, err := s.checkLocked(ctx, false)
	s.mu.Unlock()
	// Refresh v2 feed asynchronously so slow v2 network I/O never stalls 1.x checks or locks.
	s.triggerV2CheckAsync(ctx)
	out.V2Feed = s.v2Status(ctx)
	return out, err
}

// 冷却时间和失败记录只对本次检查的来源生效。
func (s *Service) checkLocked(ctx context.Context, force bool) (Status, error) {
	h := s.history()
	now := s.now()
	if !force && !h.LastAttempt.IsZero() && now.Sub(h.LastAttempt) < time.Minute {
		if s.persistenceFailed {
			if err := s.save(ctx); err != nil {
				return s.snapshot(), err
			}
		}
		return s.snapshot(), nil
	}
	h.LastAttempt = now
	err := s.discover(ctx)
	if err != nil {
		h.LastError = err.Error()
	} else {
		h.LastSuccess = s.now()
		h.LastError = ""
	}
	if e := s.save(ctx); e != nil {
		return s.snapshot(), e
	}
	return s.snapshot(), nil
}

// 按生效通道访问唯一来源，检查失败时禁止回落到另一来源。
func (s *Service) discover(ctx context.Context) error {
	cur, err := runningVersion(s.current)
	if err != nil || cur.Stage == "" {
		return errors.New("unknown running version")
	}
	if s.channel() == "fork" {
		return s.discoverFork(ctx)
	}
	var idx Index
	if err = s.fetch(ctx, s.indexURL, &idx); err != nil {
		return err
	}
	if err = idx.Validate(); err != nil {
		return err
	}
	if old := s.state.Index; old != nil {
		if idx.Revision < old.Revision {
			return errors.New("stale index revision")
		}
		if idx.Revision == old.Revision {
			a, _ := json.Marshal(old)
			b, _ := json.Marshal(idx)
			if !bytes.Equal(a, b) {
				return errors.New("conflicting index revision")
			}
		}
	}
	target := idx.Channels[s.channel()]
	if target != nil {
		v, _ := ParseVersion(target.Version)
		if Compare(v, cur) >= 0 {
			if _, ok := s.state.Releases[target.Version]; !ok {
				var info ReleaseInfo
				if err = s.fetch(ctx, s.releaseURL(target.Version), &info); err != nil {
					return err
				}
				if err = info.Validate(target.Version); err != nil {
					return err
				}
				s.state.Releases[target.Version] = info
			}
		}
	}
	s.state.Index = &idx
	return nil
}
func (s *Service) Claim(ctx context.Context) (*ReleaseInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(ctx); err != nil {
		return nil, err
	}
	st := s.snapshot()
	if st.State != "update_available" || st.Stale || st.LastError != "" {
		return nil, nil
	}
	// Persist downloaded metadata before exposing a notification.
	if err := s.save(ctx); err != nil {
		return nil, err
	}
	ok, err := s.store.ClaimUpdateNotification(ctx, st.Target.Release.Version)
	if err != nil || !ok {
		return nil, err
	}
	return st.Target, nil
}
func (s *Service) Dismiss(ctx context.Context, tag string) error {
	if _, err := ParseVersion(tag); err != nil {
		return err
	}
	return s.store.DismissUpdateNotification(ctx, tag)
}
func (s *Service) Run(ctx context.Context) {
	if !s.automatic {
		return
	}
	delay := time.Duration(5+rand.IntN(55)) * time.Second
	for {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		st, err := s.Check(ctx)
		delay = 6*time.Hour + time.Duration(rand.IntN(3601)-1800)*time.Second
		if err != nil || st.LastError != "" {
			delay = time.Duration(15+rand.IntN(16)) * time.Minute
		}
	}
}
