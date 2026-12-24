package securitycenter

import (
	"context"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"time"
)

type Item struct {
	Label, Region, ISP string
	N, Last, High      int64
}

type Dashboard struct {
	Config                                                 *Config
	Health                                                 map[string]Health
	Now, Since, Step, Failures, Hosts, Denied, High, Total int64
	Dropped, Late                                          uint64
	CollectionPaused                                       bool
	Page                                                   int
	Sources, Types, Routes, Trend, IPs, Regions            []Item
	Events                                                 []Event
	Bridge                                                 bool
	StopWarning                                            bool
	StoragePercent, Queued, Retrying                       int64
}

type overviewEntry struct {
	ready chan struct{}
	data  Dashboard
	until time.Time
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
	if q.Get("tab") == "overview" {
		page, size := pagination(q, d.Hosts)
		d.Page = page
		offset := (page - 1) * size
		if offset+size <= len(d.IPs) || int64(len(d.IPs)) >= d.Hosts {
			d.IPs = d.IPs[min(offset, len(d.IPs)):min(offset+size, len(d.IPs))]
		} else {
			where, args := d.eventFilter(q)
			d.IPs, err = s.rankIPs(ctx, where+suspectFilter, args, size, offset)
			if err != nil {
				return Dashboard{}, err
			}
		}
	}
	d.Config = s.cfg.Load()
	d.Dropped = s.dropped.Load()
	d.Late = s.late.Load()
	d.Bridge = s.socket != ""
	d.StopWarning = s.stopWarning.Load()
	d.StoragePercent = s.storagePercent.Load()
	d.CollectionPaused = d.StoragePercent >= storagePausePercent && d.Config.Mode != "off"
	d.Health = map[string]Health{}
	s.healthMu.Lock()
	for k, v := range s.health {
		d.Health[k] = v
	}
	s.healthMu.Unlock()
	if d.Config.Mode == "protect" {
		err = s.db.QueryRowContext(ctx, "SELECT count(*),count(*) FILTER(WHERE attempts>0) FROM pending_auto").Scan(&d.Queued, &d.Retrying)
	}
	return d, err
}

// 每个时间范围只允许一个加载者，失败不缓存，等待方可独立取消。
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
		if entry != nil && time.Now().Before(entry.until) {
			d := entry.data
			s.overviewMu.Unlock()
			return d, nil
		}
		entry = &overviewEntry{ready: make(chan struct{})}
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

const suspectFilter = " AND (kind IN ('auth','denied','scan','model','model_list') OR risk=1)"

// 清理边界和筛选条件统一在计数、汇总和分页前生效，封禁历史始终独立查询。
func (d Dashboard) eventFilter(q url.Values) (string, []any) {
	where := "at>=? AND at<=?"
	args := []any{d.Since, d.Now}
	for _, col := range []string{"source", "ip", "kind", "status", "path", "operation"} {
		if val := q.Get(col); val != "" {
			if col == "path" && (q.Get("tab") == "bans" || q.Get("tab") == "audit") {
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

// 分组数量相同时按最近出现时间和地址排序，避免翻页时相同排名随机换序。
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
			r := s.regions.Lookup(it.Label)
			it.Region, it.ISP = r.Region, r.ISP
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

// 只标记同页、同秒、固定接口一对一的成功请求，不改变原始列表、分页总数或防护计数。
// 没有共享请求 ID，认证失败、风险事件、并发歧义和不同公网来源均不折叠。
func markPossibleForwards(events []Event, sources []Source) {
	kinds := make(map[string]string)
	for _, src := range sources {
		kinds[src.Name] = src.Kind
	}
	type key struct {
		at                      int64
		method, path, operation string
		status                  int
	}
	groups := make(map[key][]*Event)
	for i := range events {
		e := &events[i]
		if e.Operation == "" || e.Operation == "other_read" || e.Operation == "other_write" ||
			(e.Kind != "access" && e.Kind != "change") || e.Status < 200 || e.Status >= 300 {
			continue
		}
		k := key{e.At, e.Method, e.Path, e.Operation, e.Status}
		groups[k] = append(groups[k], e)
	}
	for _, group := range groups {
		if len(group) != 2 {
			continue
		}
		panel, upstream := group[0], group[1]
		if kinds[upstream.Source] == "panel" {
			panel, upstream = upstream, panel
		}
		kind := kinds[upstream.Source]
		if kinds[panel.Source] != "panel" || (kind != "api" && kind != "cpa") || panel.Risk || upstream.Risk {
			continue
		}
		ip, err := netip.ParseAddr(upstream.IP)
		if err == nil && (ip.IsPrivate() || ip.IsLoopback() || panel.IP == upstream.IP) {
			upstream.PossiblePanelID = panel.ID
		}
	}
}

// 事件保留原始分页，仅为未按地址或来源筛选的列表标记疑似转发。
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
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM events WHERE "+where, args...).Scan(&d.Total); err != nil {
		return d, err
	}
	if q.Get("tab") == "overview" {
		filter := where + suspectFilter
		err := s.db.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE kind='auth'),count(DISTINCT ip),
			count(*) FILTER(WHERE kind='denied'),count(*) FILTER(WHERE risk) FROM events WHERE `+filter, args...).Scan(&d.Failures, &d.Hosts, &d.Denied, &d.High)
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
			rows, err := s.db.QueryContext(ctx, "SELECT "+group.expr+",count(*),max(at),sum(risk) FROM events WHERE "+filter+" GROUP BY 1 ORDER BY "+group.order, args...)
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
		d.IPs, err = s.rankIPs(ctx, filter, args, 50, 0)
		if err != nil {
			return d, err
		}
		regions := map[string]int64{}
		for _, v := range d.IPs {
			regions[v.Region] += v.N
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
	page, size := pagination(q, d.Total)
	d.Page = page
	// 前后各多读一条以判断同秒请求是否跨页。跨页时看不到完整候选集，保留该秒全部原始行。
	group := (q.Get("tab") == "events" || q.Get("tab") == "audit") && q.Get("source") == "" && q.Get("ip") == ""
	offset, limit := (page-1)*size, size
	if group {
		limit++
		if offset > 0 {
			offset--
			limit++
		}
	}
	rows, err := s.db.QueryContext(ctx, "SELECT id,at,source,kind,ip,method,path,status,risk,peer,reason,operation FROM events WHERE "+where+" ORDER BY at DESC,id DESC LIMIT ? OFFSET ?", append(args, limit, offset)...)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		var e Event
		if err = rows.Scan(&e.ID, &e.At, &e.Source, &e.Kind, &e.IP, &e.Method, &e.Path, &e.Status, &e.Risk, &e.Peer, &e.Reason, &e.Operation); err != nil {
			return d, err
		}
		d.Events = append(d.Events, e)
	}
	if err = rows.Err(); err != nil {
		return d, err
	}
	cfg := s.cfg.Load()
	if group {
		var before, after int64
		if page > 1 && len(d.Events) > 0 {
			before, d.Events = d.Events[0].At, d.Events[1:]
		}
		if len(d.Events) > size {
			after, d.Events = d.Events[size].At, d.Events[:size]
		}
		complete := d.Events
		for len(complete) > 0 && complete[0].At == before {
			complete = complete[1:]
		}
		for len(complete) > 0 && complete[len(complete)-1].At == after {
			complete = complete[:len(complete)-1]
		}
		markPossibleForwards(complete, cfg.Sources)
	}
	for i, e := range d.Events {
		ip, _ := netip.ParseAddr(e.IP)
		d.Events[i].Eligible = cfg.eligible(ip)
		if s.regions != nil && e.IP != "" {
			r := s.regions.Lookup(e.IP)
			d.Events[i].Region, d.Events[i].ISP = r.Region, r.ISP
		}
	}
	return d, nil
}
