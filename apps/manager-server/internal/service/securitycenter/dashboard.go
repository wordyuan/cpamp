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

// 操作按采集时写入的固定标识精确筛选，在计数和分页前应用。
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
		where += " AND kind IN ('auth','denied','access','change','request_error','settings','ban','unban','failure','pending')"
	case "bans":
		where += " AND kind IN ('ban','unban','failure','pending')"
	case "events":
		where += " AND kind NOT IN ('settings','ban','unban','failure','pending')"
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

// 事件直接读取操作标识，地区统计只取前 50 个可疑 IP。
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
	rows, err := s.db.QueryContext(ctx, "SELECT id,at,source,kind,ip,method,path,status,risk,peer,reason,operation FROM events WHERE "+where+" ORDER BY at DESC,id DESC LIMIT ? OFFSET ?", append(args, size, (page-1)*size)...)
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
