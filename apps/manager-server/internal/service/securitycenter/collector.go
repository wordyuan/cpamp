package securitycenter

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

var errRejected = errors.New("CPA authentication rejected")
var errBindingChanged = errors.New("CPA binding changed")

// 仅持久化地址摘要，用于隔离不同 CPA 的游标和信任记录。
func apiCheckpointKey(base string) string {
	return fmt.Sprintf("api:%x", sha256.Sum256([]byte(strings.TrimRight(base, "/"))))
}

// 进度与安全事件共用独立数据库，未初始化的来源从首次读取策略开始。
func (s *Service) checkpoint(ctx context.Context, key string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, "SELECT v FROM state WHERE k=?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

var errOversized = errors.New("oversized CPA log entry")

type pageStats struct {
	Lines, Matched int
	Skipped        int
	Lag            int64
	More           bool
	Binding        string
}

// 只接受管理员试读时确认的地址摘要，保存设置和执行任务均不自动转移信任。
func (s *Service) matchesBinding(ctx context.Context, src Source) bool {
	if s.resolve == nil || src.Binding == "" {
		return false
	}
	setup, ok, err := s.resolve(ctx)
	return err == nil && ok && setup.CPAUpstreamURL != "" && src.Binding == apiCheckpointKey(setup.CPAUpstreamURL)
}

// 复用当前绑定的 CPA，禁止将管理密钥发送至重定向地址。更换 CPA 后游标独立。
func (s *Service) pollAPI(ctx context.Context, c *Config, src Source, preview bool) (pageStats, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	var stats pageStats
	if s.resolve == nil {
		return stats, errors.New("missing CPA")
	}
	setup, ok, err := s.resolve(ctx)
	if err != nil || !ok || setup.ManagementKey == "" || setup.CPAUpstreamURL == "" {
		return stats, errors.New("missing CPA")
	}
	base := strings.TrimRight(setup.CPAUpstreamURL, "/")
	key := apiCheckpointKey(base)
	if !preview && src.Trusted && src.Binding != key {
		return stats, errBindingChanged
	}
	cursor, err := s.checkpoint(ctx, key)
	if err != nil {
		return stats, err
	}
	params := url.Values{}
	if cursor != "" && !preview {
		params.Set("cursor", cursor)
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// 大页缩小重试。单条响应允许有界扩读，只在确认单条超长且游标合法时跳过。
	for _, limit := range []int{500, 100, 20, 1} {
		params.Set("limit", strconv.Itoa(limit))
		req, err := http.NewRequestWithContext(ctx, "GET", base+"/v0/management/logs?"+params.Encode(), nil)
		if err != nil {
			return stats, err
		}
		req.Header.Set("Authorization", "Bearer "+setup.ManagementKey)
		resp, err := client.Do(req)
		if err != nil {
			return stats, err
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			if resp.StatusCode == 401 || resp.StatusCode == 403 {
				return stats, errRejected
			}
			return stats, errors.New("log request failed")
		}
		maxBytes := int64(2 << 20)
		if limit == 1 {
			maxBytes = 8 << 20
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		resp.Body.Close()
		if err != nil {
			return stats, err
		}
		if int64(len(data)) > maxBytes {
			continue
		}
		var page struct {
			Lines []string `json:"lines"`
			Next  string   `json:"next-cursor"`
			Reset bool     `json:"cursor-reset"`
		}
		invalid := json.Unmarshal(data, &page) != nil || page.Next == "" || len(page.Next) > 8192 || len(page.Lines) > limit
		if len(data) > 2<<20 && (invalid || len(page.Lines) != 1 || len(page.Lines[0]) <= 32768 || page.Next == cursor) {
			return stats, errOversized
		}
		if invalid || (len(page.Lines) > 0 && page.Next == cursor && !page.Reset) {
			return stats, errors.New("invalid cursor page")
		}
		stats.Lines, stats.Binding = len(page.Lines), key
		stats.More = stats.Lines == limit && cursor != page.Next
		for _, line := range page.Lines {
			if len(line) > 32768 {
				stats.Skipped++
			}
		}
		events := src.parse(page.Lines)
		if len(events) > 0 {
			stats.Lag = max(0, time.Now().Unix()-events[len(events)-1].At)
		}
		if !preview && (cursor != page.Next || page.Reset) {
			if page.Reset || (cursor == "" && !src.History) {
				events = nil
			}
			err = s.record(ctx, c, events, key, page.Next, cursor == "" || page.Reset)
		}
		stats.Matched = len(events)
		if err != nil {
			stats.Skipped = 0
		}
		return stats, err
	}
	return stats, errOversized
}

// 时间统一为 Unix 秒。日志无法验证来源时只做观察。
func (src Source) parse(lines []string) []Event {
	zone, _ := time.LoadLocation(src.Zone)
	var events []Event
	for _, line := range lines {
		if e, ok := parseLine(line, src.Kind == "npm", zone); ok && (!src.ScanOnly || e.Kind == "scan") && (!src.ExcludeScans || e.Kind != "scan") {
			e.Source, e.Eligible = src.Name, src.Trusted
			events = append(events, e)
		}
	}
	return events
}

// 只在运维配置的根目录内匹配普通日志文件，限制展开数量，避免目录逃逸。
func (s *Service) files(src Source) (*os.Root, []string, error) {
	if s.root == "" {
		return nil, nil, errors.New("missing log root")
	}
	root, err := os.OpenRoot(s.root)
	if err != nil {
		return nil, nil, err
	}
	var files []string
	seen := map[string]bool{}
	for _, pattern := range src.Paths {
		dir := path.Dir(pattern)
		info, err := root.Stat(dir)
		if err != nil || !info.IsDir() {
			root.Close()
			return nil, nil, errors.New("invalid directory")
		}
		d, err := root.Open(dir)
		if err != nil {
			root.Close()
			return nil, nil, err
		}
		entries, err := d.ReadDir(4097)
		d.Close()
		if (err != nil && err != io.EOF) || len(entries) > 4096 {
			root.Close()
			return nil, nil, errors.New("invalid directory")
		}
		for _, entry := range entries {
			name := path.Join(dir, entry.Name())
			match, _ := path.Match(pattern, name)
			if !match || seen[name] || !entry.Type().IsRegular() {
				continue
			}
			seen[name] = true
			files = append(files, name)
		}
	}
	if len(files) == 0 || len(files) > 64 {
		root.Close()
		return nil, nil, errors.New("expected 1..64 logs")
	}
	return root, files, nil
}

type position struct {
	Offset, End int64
	Mark        string
	Skip        bool
}

// 校验偏移前的字节，检测同名文件被截断或替换。
func mark(f *os.File, offset int64) (string, error) {
	b := make([]byte, min(offset, 128))
	if _, err := f.ReadAt(b, offset-int64(len(b))); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

// 每个文件独立提交偏移，未写完的尾行留给下次处理。单批最多读取 1 MiB。
func (s *Service) readFile(ctx context.Context, c *Config, src Source, root *os.Root, name string, seen map[string]bool, preview bool) (int, int, error) {
	// 同名文件被多个来源匹配时拒绝采集，避免轮询先后决定是否信任。
	if !preview {
		for _, other := range c.Sources {
			if !other.Enabled || other.Name == src.Name {
				continue
			}
			for _, pattern := range other.Paths {
				if match, _ := path.Match(pattern, name); match {
					return 0, 0, errors.New("overlapping sources")
				}
			}
		}
	}
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return 0, 0, errors.New("invalid log")
	}
	f, err := root.Open(name)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return 0, 0, errors.New("invalid log")
	}
	key := "file:" + fileIdentity(fi, name)
	if seen[key] {
		return 0, 0, errors.New("overlapping logs")
	}
	seen[key] = true
	raw, err := s.checkpoint(ctx, key)
	if err != nil {
		return 0, 0, err
	}
	// 路径已见但 inode 或内容变化表示轮转。新文件从头读取，首批存量只供观察。
	pathKey := "path:" + name
	prior, err := s.checkpoint(ctx, pathKey)
	if err != nil {
		return 0, 0, err
	}
	var pos position
	if raw != "" {
		if json.Unmarshal([]byte(raw), &pos) != nil || pos.Offset < 0 {
			return 0, 0, errors.New("invalid position")
		}
		m, err := mark(f, pos.Offset)
		if pos.Offset > fi.Size() || err != nil || m != pos.Mark {
			raw = ""
			pos = position{}
		}
	}
	if raw == "" {
		pos.End = fi.Size()
		if !src.History && prior == "" {
			pos.Offset = fi.Size()
		}
	}
	if preview {
		pos = position{Offset: max(0, fi.Size()-65536)}
	}
	if _, err = f.Seek(pos.Offset, io.SeekStart); err != nil {
		return 0, 0, err
	}
	replay := pos.Offset < pos.End
	size := fi.Size()
	if replay {
		size = pos.End
	}
	reader := bufio.NewReaderSize(io.LimitReader(f, min(1<<20, max(0, size-pos.Offset))), 32768)
	var lines []string
	for len(lines) < 500 {
		line, e := reader.ReadSlice('\n')
		if e == bufio.ErrBufferFull {
			pos.Skip = true
			pos.Offset += int64(len(line))
			continue
		}
		if e == io.EOF {
			if replay && pos.Offset+int64(len(line)) == pos.End {
				pos.End = pos.Offset
			}
			break
		}
		if e != nil {
			return 0, 0, e
		}
		pos.Offset += int64(len(line))
		if !pos.Skip {
			lines = append(lines, strings.TrimRight(string(line), "\r\n"))
		}
		pos.Skip = false
	}
	events := src.parse(lines)
	if !preview {
		pos.Mark, err = mark(f, pos.Offset)
		if err != nil {
			return 0, 0, err
		}
		value, _ := json.Marshal(pos)
		if string(value) != raw {
			err = s.record(ctx, c, events, key, string(value), replay)
		}
		if err == nil && prior != key && c == s.cfg.Load() {
			_, err = s.db.ExecContext(ctx, "INSERT OR REPLACE INTO state VALUES(?,?)", pathKey, key)
		}
	}
	return len(lines), len(events), err
}

// 按来源节流。匹配同一文件的多个来源只允许首个采集。
func (s *Service) pollFiles(ctx context.Context, c *Config, src Source, next map[string]time.Time, seen map[string]bool) {
	if time.Now().Before(next[src.Name]) {
		return
	}
	next[src.Name] = time.Now().Add(time.Duration(src.Interval) * time.Second)
	root, files, err := s.files(src)
	n, m := 0, 0
	if err == nil {
		defer root.Close()
		for _, file := range files {
			if ctx.Err() != nil || s.cfg.Load() != c {
				return
			}
			a, b, e := s.readFile(ctx, c, src, root, file, seen, false)
			n += a
			m += b
			if e != nil {
				err = e
			}
			if a >= 500 {
				next[src.Name] = time.Now()
			}
		}
	}
	s.report(c, src.Name, Health{Lines: n, Matched: m}, err)
}

// Preview 不更新进度或执行规则，只返回匹配文件和计数。
func (s *Service) Preview(ctx context.Context, src Source) (map[string]any, error) {
	if err := src.validate(); err != nil {
		return nil, err
	}
	var n, m int
	var files []string
	var err error
	if src.Kind == "api" {
		page, err := s.pollAPI(ctx, nil, src, true)
		return map[string]any{"Lines": page.Lines, "Matched": page.Matched, "Binding": page.Binding}, err
	} else if src.Kind != "panel" {
		var root *os.Root
		root, files, err = s.files(src)
		if err == nil {
			defer root.Close()
			seen := map[string]bool{}
			for _, file := range files {
				a, b, e := s.readFile(ctx, nil, src, root, file, seen, true)
				if e != nil {
					return nil, e
				}
				n += a
				m += b
			}
		}
	}
	return map[string]any{"Lines": n, "Matched": m, "Files": files}, err
}
