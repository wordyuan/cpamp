package securitycenter

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"time"
)

// 安全中心沿用大写 JSON 字段，排行和事件共享相同的单 IP 展示信息。
type ipLocation struct {
	Region, ISP    string
	ASOrg, Company string `json:",omitempty"`
	ASN, Style     string `json:",omitempty"`
	Wrap           bool   `json:",omitempty"`
}

type Item struct {
	ipLocation
	Label         string
	N, Last, High int64
	Eligible      bool   `json:",omitempty"`
	cityRegion    string // 仅用于前 50 个 IP 的地区汇总，不随 IP 行返回。
}

// SettingsSnapshot 让设置页在统计查询失败时仍可读取配置并关闭采集。
type SettingsSnapshot struct {
	Config           *Config
	Health           map[string]Health
	CollectionPaused bool
	StoragePercent   int64
}

// Settings 只读取当前配置和运行状态，不查询历史记录或宿主机。
func (s *Service) Settings() SettingsSnapshot {
	cfg := s.cfg.Load()
	percent := s.storagePercent.Load()
	s.healthMu.Lock()
	health := maps.Clone(s.health)
	s.healthMu.Unlock()
	return SettingsSnapshot{
		Config: cfg, Health: health, StoragePercent: percent,
		CollectionPaused: percent >= storagePausePercent && cfg.Mode != "off",
	}
}

type Dashboard struct {
	SettingsSnapshot
	Now, Since, Step, Failures, Hosts, Denied, High, Total int64
	Dropped, Late                                          uint64
	Page                                                   int
	Sources, Types, Routes, Trend, IPs, Regions            []Item
	Events                                                 []Event
	Bridge                                                 bool
	StopWarning                                            bool
	Queued, Retrying                                       int64
}

type overviewEntry struct {
	ready      chan struct{}
	data       Dashboard
	until      time.Time
	generation uint64
}

// 列表统一限制单次返回量，越界时回到有效末页。
func pageSize(size int) int {
	if size == 20 || size == 50 {
		return size
	}
	return 10
}

func pagination(q url.Values, total int64) (int, int) {
	page, _ := strconv.Atoi(q.Get("page"))
	size, _ := strconv.Atoi(q.Get("pageSize"))
	size = pageSize(size)
	return max(1, min(page, (int(total)+size-1)/size)), size
}

// Board 缓存与页码无关的概览。前 50 个 IP 同时用于地区统计，深页单独按同一时间窗口查询。
func (s *Service) Board(ctx context.Context, q url.Values) (Dashboard, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	days, _ := strconv.ParseInt(q.Get("days"), 10, 32)
	if days != 7 && days != 30 {
		days = 1
	}
	cache := q.Get("tab") == "overview"
	for _, key := range []string{"source", "ip", "kind", "status", "path", "operation"} {
		if q.Get(key) != "" {
			cache = false
		}
	}
	var d Dashboard
	var err error
	if cache {
		d, err = s.cachedOverview(ctx, days, q)
	} else {
		d, err = s.queryBoard(ctx, days, q)
	}
	if err != nil {
		return Dashboard{}, err
	}
	d.SettingsSnapshot = s.Settings()
	if q.Get("tab") == "overview" {
		page, size := pagination(q, d.Hosts)
		d.Page = page
		offset := (page - 1) * size
		if offset+size <= len(d.IPs) || int64(len(d.IPs)) >= d.Hosts {
			// 排名会被多个请求共享，只在当前页副本上标记最新保护名单。
			d.IPs = slices.Clone(d.IPs[min(offset, len(d.IPs)):min(offset+size, len(d.IPs))])
		} else {
			where, args := d.eventFilter(q)
			d.IPs, err = s.rankIPs(ctx, where, args, size, offset)
			if err != nil {
				return Dashboard{}, err
			}
		}
		for i := range d.IPs {
			addr, _ := netip.ParseAddr(d.IPs[i].Label)
			d.IPs[i].Eligible = d.Config.eligible(addr)
		}
	}
	d.Dropped = s.dropped.Load()
	d.Late = s.late.Load()
	d.Bridge = s.socket != ""
	d.StopWarning = s.stopWarning.Load()
	if d.Config.Mode == "protect" {
		err = s.db.QueryRowContext(ctx, "SELECT count(*),count(*) FILTER(WHERE attempts>0) FROM pending_auto").Scan(&d.Queued, &d.Retrying)
	}
	return d, err
}

// 每个时间范围只允许一个加载者，失败不缓存。切换 IP 库后旧概览中的地区统计立即失效。
func (s *Service) cachedOverview(ctx context.Context, days int64, q url.Values) (Dashboard, error) {
	for {
		s.overviewMu.Lock()
		entry := s.overviews[days]
		if entry != nil && entry.ready != nil {
			ready := entry.ready
			s.overviewMu.Unlock()
			select {
			case <-ctx.Done():
				return Dashboard{}, ctx.Err()
			case <-ready:
				continue
			}
		}
		generation := s.regions.Generation()
		if entry != nil && entry.generation == generation && time.Now().Before(entry.until) {
			d := entry.data
			s.overviewMu.Unlock()
			return d, nil
		}
		entry = &overviewEntry{ready: make(chan struct{}), generation: generation}
		s.overviews[days] = entry
		s.overviewMu.Unlock()
		d, err := s.queryBoard(ctx, days, q)
		s.overviewMu.Lock()
		if err == nil {
			entry.data = d
			entry.until = time.Now().Add(30 * time.Second)
		}
		close(entry.ready)
		entry.ready = nil
		s.overviewMu.Unlock()
		return d, err
	}
}

// 概览与安全事件共用风险范围。清理边界和筛选条件在计数、汇总和分页前生效。
func (d Dashboard) eventFilter(q url.Values) (string, []any) {
	where := "at>=? AND at<=?"
	args := []any{d.Since, d.Now}
	for _, col := range []string{"source", "ip", "kind", "status", "path", "operation"} {
		if val := q.Get(col); val != "" {
			if col == "path" && q.Get("tab") == "audit" {
				where += " AND (path=? OR reason=? OR target=?)"
				args = append(args, val, val, val)
				continue
			}
			if col == "path" && q.Get("tab") == "bans" {
				where += " AND (path=? OR reason=?)"
				args = append(args, val, val)
				continue
			}
			where += " AND " + col + "=?"
			args = append(args, val)
		}
	}
	switch q.Get("tab") {
	case "audit":
		where += " AND (" + visibleAudit + " OR " + banKinds + " OR kind='cleanup')"
	case "bans":
		where += " AND " + banKinds
	case "events", "overview":
		where += " AND " + visibleEvents
	default:
		where += " AND (" + visibleEvents + " OR " + visibleAudit + " OR " + banKinds + " OR kind='cleanup')"
	}
	return where, args
}

// IP 行显示区县、所属组织和归属机构，地区汇总只使用同一次查询的城市名。数量相同时按最近出现时间和地址排序。
func (s *Service) rankIPs(ctx context.Context, filter string, args []any, size, offset int) ([]Item, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ip,count(*),max(at),sum(risk) FROM events WHERE `+filter+
		" GROUP BY ip ORDER BY 2 DESC,3 DESC,ip ASC LIMIT ? OFFSET ?", append(args, size, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Item
	for rows.Next() {
		var it Item
		if err = rows.Scan(&it.Label, &it.N, &it.Last, &it.High); err != nil {
			return nil, err
		}
		if s.regions != nil {
			loc, city := s.regions.Locate(it.Label)
			it.ipLocation, it.cityRegion = ipLocation(loc), city
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

// 先在整个筛选范围内找出同秒、同一固定操作的两条成功记录。风险记录也参与计数，
// 避免同秒第三条记录被排除后错误配对。两端都提供对象时必须一致，避免误折叠不同凭证。
func auditForwards(ctx context.Context, tx *sql.Tx, where string, args []any, sources []Source) (map[int64]int64, error) {
	kinds := make(map[string]string, len(sources))
	for _, src := range sources {
		kinds[src.Name] = src.Kind
	}
	rows, err := tx.QueryContext(ctx, `WITH candidates AS (
		SELECT min(id) AS lo, max(id) AS hi FROM events
		WHERE `+where+` AND `+adminActions+` AND status BETWEEN 200 AND 299
			AND operation NOT IN ('','other_read','other_write')
		GROUP BY at,method,path,operation,status
		HAVING count(*)=2 AND max(risk)=0
	)
	SELECT a.id,a.source,a.ip,b.id,b.source,b.ip FROM candidates
	JOIN events a ON a.id=lo JOIN events b ON b.id=hi
	WHERE a.target='' OR b.target='' OR a.target=b.target`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	pairs := make(map[int64]int64)
	for rows.Next() {
		var panel, upstream Event
		if err = rows.Scan(&panel.ID, &panel.Source, &panel.IP, &upstream.ID, &upstream.Source, &upstream.IP); err != nil {
			return nil, err
		}
		if kinds[upstream.Source] == "panel" {
			panel, upstream = upstream, panel
		}
		kind := kinds[upstream.Source]
		if kinds[panel.Source] != "panel" || (kind != "api" && kind != "cpa") {
			continue
		}
		ip, err := netip.ParseAddr(upstream.IP)
		if err == nil && (ip.IsPrivate() || ip.IsLoopback() || panel.IP == upstream.IP) {
			pairs[panel.ID] = upstream.ID
		}
	}
	return pairs, rows.Err()
}

// 分页行和折叠的 CPA 详情读取同一快照，按各自 IP 查询所属组织和归属机构。仅管理审计页读取对象和详情。
func (s *Service) eventRows(ctx context.Context, tx *sql.Tx, cfg *Config, tab, where string, args ...any) ([]Event, error) {
	fields := "'',''"
	if tab == "audit" {
		fields = "target,detail"
	}
	rows, err := tx.QueryContext(ctx, "SELECT id,at,source,kind,ip,method,path,status,risk,peer,reason,operation,"+fields+" FROM events WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []Event
	for rows.Next() {
		var e Event
		var detail string
		if err = rows.Scan(&e.ID, &e.At, &e.Source, &e.Kind, &e.IP, &e.Method, &e.Path, &e.Status, &e.Risk, &e.Peer, &e.Reason, &e.Operation, &e.Target, &detail); err != nil {
			return nil, err
		}
		if detail != "" {
			if err := json.Unmarshal([]byte(detail), &e.Audit); err != nil {
				return nil, err
			}
		}
		ip, _ := netip.ParseAddr(e.IP)
		e.Eligible = cfg.eligible(ip)
		if s.regions != nil && e.IP != "" {
			loc, _ := s.regions.Locate(e.IP)
			e.ipLocation = ipLocation(loc)
		}
		events = append(events, e)
	}
	return events, rows.Err()
}

// 概览按城市汇总地区。管理审计可按折叠后的可见行分页，来源或 IP 筛选始终返回原始记录。
func (s *Service) queryBoard(ctx context.Context, days int64, q url.Values) (Dashboard, error) {
	d := Dashboard{Now: time.Now().Unix(), Step: 3600}
	if days > 1 {
		d.Step = 86400
	}
	d.Since = d.Now - days*86400
	// 当前封禁由桥接单独分页，此处只需面板配置和健康状态，不查历史总数和明细。
	if q.Get("tab") == "active" {
		return d, nil
	}
	where, args := d.eventFilter(q)
	if q.Get("tab") == "overview" {
		err := s.db.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE kind='auth'),count(DISTINCT ip),
			count(*) FILTER(WHERE kind='denied'),count(*) FILTER(WHERE risk) FROM events WHERE `+where, args...).Scan(&d.Total, &d.Failures, &d.Hosts, &d.Denied, &d.High)
		if err != nil {
			return d, err
		}
		for _, group := range []struct {
			expr, order string
			items       *[]Item
		}{
			{"kind", "2 DESC,1 ASC LIMIT 10", &d.Types}, {"source", "2 DESC,1 ASC LIMIT 10", &d.Sources},
			{"path", "2 DESC,1 ASC LIMIT 10", &d.Routes},
			{"(at-" + strconv.FormatInt(d.Since, 10) + ")/" + strconv.FormatInt(d.Step, 10), "1 ASC", &d.Trend},
		} {
			rows, err := s.db.QueryContext(ctx, "SELECT "+group.expr+",count(*),max(at),sum(risk) FROM events WHERE "+where+" GROUP BY 1 ORDER BY "+group.order, args...)
			if err != nil {
				return d, err
			}
			for rows.Next() {
				var it Item
				if err = rows.Scan(&it.Label, &it.N, &it.Last, &it.High); err != nil {
					rows.Close()
					return d, err
				}
				*group.items = append(*group.items, it)
			}
			rows.Close()
			if err = rows.Err(); err != nil {
				return d, err
			}
		}
		d.IPs, err = s.rankIPs(ctx, where, args, 50, 0)
		if err != nil {
			return d, err
		}
		regions := map[string]int64{}
		for _, v := range d.IPs {
			regions[v.cityRegion] += v.N
		}
		for label, n := range regions {
			d.Regions = append(d.Regions, Item{Label: label, N: n})
		}
		sort.Slice(d.Regions, func(i, j int) bool {
			a, b := d.Regions[i], d.Regions[j]
			if a.N == b.N {
				return a.Label < b.Label
			}
			return a.N > b.N
		})
		return d, nil
	}
	// 计数、配对和分页使用相同的清理边界，避免后台采集或清理导致同一页总数与明细不符。
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return d, err
	}
	defer tx.Rollback()
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM events WHERE "+where, args...).Scan(&d.Total); err != nil {
		return d, err
	}
	cfg := s.cfg.Load()
	var pairs map[int64]int64
	if q.Get("tab") == "audit" && q.Get("fold") == "true" && q.Get("source") == "" && q.Get("ip") == "" {
		pairs, err = auditForwards(ctx, tx, where, args, cfg.Sources)
		if err != nil {
			return d, err
		}
	}
	if len(pairs) > 0 {
		// 只把需隐藏的 CPA ID 传回 SQLite，避免为每个配对展开一个查询参数。
		hidden, err := json.Marshal(slices.Collect(maps.Values(pairs)))
		if err != nil {
			return d, err
		}
		where += " AND id NOT IN (SELECT value FROM json_each(?))"
		args = append(args, string(hidden))
		d.Total -= int64(len(pairs))
	}
	page, size := pagination(q, d.Total)
	d.Page = page
	d.Events, err = s.eventRows(ctx, tx, cfg, q.Get("tab"), where+" ORDER BY at DESC,id DESC LIMIT ? OFFSET ?", append(args, size, (page-1)*size)...)
	if err != nil || len(pairs) == 0 {
		return d, err
	}
	// 仅补查当前页的上游记录，保持面板行的顺序及客户端 IP。
	panels := make(map[int64]*Event)
	for i := range d.Events {
		if upstreamID, ok := pairs[d.Events[i].ID]; ok {
			panels[upstreamID] = &d.Events[i]
		}
	}
	if len(panels) > 0 {
		ids, err := json.Marshal(slices.Collect(maps.Keys(panels)))
		if err != nil {
			return d, err
		}
		details, err := s.eventRows(ctx, tx, cfg, q.Get("tab"), "id IN (SELECT value FROM json_each(?))", string(ids))
		if err != nil {
			return d, err
		}
		for i := range details {
			panels[details[i].ID].PossibleForward = &details[i]
		}
	}
	return d, nil
}
