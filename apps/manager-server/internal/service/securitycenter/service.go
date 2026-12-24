package securitycenter

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/ipregion"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/model"
	_ "modernc.org/sqlite"
)

type pending struct {
	cfg   *Config
	event Event
}

type Health struct {
	At             int64
	Lines, Matched int
	Skipped        int
	Lag            int64
	More           bool
	Error          string
}

type Service struct {
	db             *sql.DB
	cfg            atomic.Pointer[Config]
	inbox          chan pending
	dropped        atomic.Uint64
	late           atomic.Uint64
	wake           chan struct{}
	guard          sync.Mutex
	actions        sync.Mutex
	stopFile       string
	stopWarning    atomic.Bool
	storagePercent atomic.Int64
	overviewMu     sync.Mutex
	overviews      map[int64]*overviewEntry
	healthMu       sync.Mutex
	health         map[string]Health
	root, socket   string
	resolve        func(context.Context) (model.Setup, bool, error)
	regions        *ipregion.Manager
	epoch          int64
}

// 达到软上限时为设置、封禁与解禁审计预留空间，保留期内不主动删除事件。
const storagePausePercent = 95

var errStoragePressure = errors.New("security storage collection paused")

const schema = `
PRAGMA journal_mode=WAL;
PRAGMA busy_timeout=1500;
PRAGMA max_page_count=131072;
CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY,v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pending_auto(
 ip TEXT PRIMARY KEY, source TEXT NOT NULL, kind TEXT NOT NULL, expires INTEGER NOT NULL,
 due INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS sc_due ON pending_auto(due);
CREATE TABLE IF NOT EXISTS events(
 id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL,
 ip TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL, risk INTEGER NOT NULL,
 live INTEGER NOT NULL, peer TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS sc_manual_actions ON events(ip,id DESC) WHERE kind IN ('ban','unban');
CREATE INDEX IF NOT EXISTS sc_time ON events(at DESC,id DESC);
CREATE INDEX IF NOT EXISTS sc_released ON events(ip,at DESC) WHERE kind='unban';
CREATE INDEX IF NOT EXISTS sc_actions ON events(at DESC,id DESC) WHERE kind IN ('ban','unban','failure','pending');
CREATE INDEX IF NOT EXISTS sc_rule ON events(source,ip,kind,live,at);
CREATE INDEX IF NOT EXISTS sc_ip ON events(ip,at DESC);
`

// Open 使用独立数据库，初始化失败交给调用方降级，不更改业务数据库。
func Open(dir string, resolve func(context.Context) (model.Setup, bool, error), regions *ipregion.Manager) (*Service, error) {
	if dir == "" {
		return nil, errors.New("missing data directory")
	}
	file := filepath.Join(dir, "security.sqlite")
	f, err := os.OpenFile(file, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	f.Close()
	db, err := sql.Open("sqlite", file)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	// 为已有安全库补齐原因字段，旧记录保留空值，不改动用量库。
	var hasReason bool
	err = db.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('events') WHERE name='reason')").Scan(&hasReason)
	if err == nil && !hasReason {
		_, err = db.Exec("ALTER TABLE events ADD COLUMN reason TEXT NOT NULL DEFAULT ''")
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	c := defaults()
	var raw string
	err = db.QueryRow("SELECT v FROM state WHERE k='config'").Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		db.Close()
		return nil, err
	}
	if err == nil {
		if json.Unmarshal([]byte(raw), &c) != nil || c.validate() != nil {
			db.Close()
			return nil, errors.New("invalid security configuration")
		}
	}
	s := &Service{db: db, resolve: resolve, regions: regions, root: os.Getenv("CPAMP_SECURITY_LOG_ROOT"),
		socket: os.Getenv("CPAMP_SECURITY_SOCKET"), health: map[string]Health{}, wake: make(chan struct{}, 1), stopFile: filepath.Join(dir, "security-center.stop"), overviews: make(map[int64]*overviewEntry), inbox: make(chan pending, 2048), epoch: time.Now().UnixNano()}
	if _, err := os.Stat(s.stopFile); !errors.Is(err, os.ErrNotExist) {
		c.Mode = "off"
		s.stopWarning.Store(true)
	}
	for i, src := range c.Sources {
		if c.Mode == "off" || (src.Kind == "api" && src.Binding == "") {
			c.Sources[i].Trusted = false
			c.Sources[i].Binding = ""
		}
	}
	s.cfg.Store(&c)
	return s, nil
}

// Close 在后台采集结束后释放安全库。
func (s *Service) Close() error { return s.db.Close() }

// Save 和封禁提交串行化；配置切换时丢弃旧规则下排队的事件。
func (s *Service) Save(ctx context.Context, c Config, peer string) error {
	s.actions.Lock()
	defer s.actions.Unlock()
	return s.save(ctx, c, peer)
}

// Stop 即使无法加载概览也能关闭采集，保留当前规则和来源配置。
func (s *Service) Stop(ctx context.Context, peer string) error {
	s.actions.Lock()
	defer s.actions.Unlock()
	c := *s.cfg.Load()
	c.Mode = "off"
	return s.save(ctx, c, peer)
}

// 配置写入失败时仍停止防护。独立标记可阻止重启后读到旧的自动封禁配置。
func (s *Service) halt() {
	c := *s.cfg.Load()
	c.Mode = "off"
	c.Sources = append([]Source{}, c.Sources...)
	for i := range c.Sources {
		c.Sources[i].Trusted = false
		c.Sources[i].Binding = ""
	}
	s.cfg.Store(&c)
	s.stopWarning.Store(true)
	if err := os.WriteFile(s.stopFile, []byte("off\n"), 0600); err != nil {
		s.report(&c, "Storage", Health{}, err)
	}
}

// 调用方持有 actions，配置及规则窗口与旧任务同步切换。
func (s *Service) save(ctx context.Context, c Config, peer string) error {
	c.Sources = append([]Source{}, c.Sources...)
	c.Rules = append([]Rule{}, c.Rules...)
	c.Allow = append([]string{}, c.Allow...)
	for i, src := range c.Sources {
		c.Sources[i].Paths = append([]string{}, src.Paths...)
		if !src.Enabled || c.Mode == "off" {
			c.Sources[i].Trusted = false
		}
		if !c.Sources[i].Trusted || src.Kind != "api" {
			c.Sources[i].Binding = ""
		}
	}
	if c.Mode == "protect" && s.socket == "" {
		return errors.New("missing Fail2ban bridge")
	}
	if err := c.validate(); err != nil {
		return err
	}
	// 可信 API 只对应当前已核对的 CPA。切换绑定后不能沿用旧地址的封禁权限。
	for _, src := range c.Sources {
		if src.Kind == "api" && src.Trusted && !s.matchesBinding(ctx, src) {
			return errBindingChanged
		}
	}
	s.guard.Lock()
	defer s.guard.Unlock()
	if c.Mode == "off" {
		s.halt()
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO state VALUES('config',?)", string(raw)); err != nil {
		return err
	}
	// 单纯调整保留天数不丢弃待执行任务。规则、来源或保护名单变化时撤销旧决策。
	current := s.cfg.Load()
	if c.Mode != "protect" || current.Mode != "protect" || !reflect.DeepEqual(c.Sources, current.Sources) ||
		!reflect.DeepEqual(c.Allow, current.Allow) || !reflect.DeepEqual(c.Rules, current.Rules) {
		if _, err = tx.ExecContext(ctx, "DELETE FROM pending_auto"); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, insertEvent, time.Now().Unix(), "System", "settings", "", "PUT", c.Mode, 200, false, 0, peer); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if err = os.Remove(s.stopFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.halt()
		return err
	}
	s.stopWarning.Store(false)
	s.epoch = time.Now().UnixNano()
	s.cfg.Store(&c)
	s.healthMu.Lock()
	s.health = map[string]Health{}
	s.healthMu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

// 日志采集、面板队列和封禁独立运行，关闭数据库前等待后台任务退出。
func (s *Service) Run(ctx context.Context) {
	var workers sync.WaitGroup
	workers.Go(func() { s.consumePanel(ctx) })
	workers.Go(func() { s.runBans(ctx) })
	defer workers.Wait()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	next := map[string]time.Time{}
	var cleanup time.Time
	var paused *Config
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
			next = map[string]time.Time{}
			cleanup = time.Time{}
		case <-tick.C:
		}
		cfg := s.cfg.Load()
		if cfg.Mode == "off" {
			continue
		}
		if time.Now().After(cleanup) {
			res, err := s.db.ExecContext(ctx, "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE at<? LIMIT 2000)", time.Now().AddDate(0, 0, -cfg.Days).Unix())
			cleanup = time.Now().Add(time.Minute)
			if err == nil {
				err = s.measureStorage(ctx)
			}
			if err != nil {
				s.report(cfg, "Storage", Health{}, err)
			} else {
				s.report(cfg, "Storage", Health{}, nil)
				if n, _ := res.RowsAffected(); n == 2000 {
					cleanup = time.Now()
				}
			}
		}
		if s.storagePercent.Load() >= storagePausePercent {
			continue
		}
		seen := map[string]bool{}
		for _, src := range cfg.Sources {
			if !src.Enabled || src.Kind == "panel" || ctx.Err() != nil || cfg != s.cfg.Load() {
				continue
			}
			if src.Kind == "api" {
				if cfg == paused || time.Now().Before(next[src.Name]) {
					continue
				}
				page, err := s.pollAPI(ctx, cfg, src, false)
				s.report(cfg, src.Name, Health{Lines: page.Lines, Matched: page.Matched, Skipped: page.Skipped, Lag: page.Lag, More: page.More}, err)
				// 避免失效密钥连续重试触发 CPA 自身的管理端封禁。
				if errors.Is(err, errRejected) || errors.Is(err, errBindingChanged) {
					paused = cfg
					continue
				}
				delay := src.Interval
				if err != nil {
					delay = max(60, delay)
				} else if page.More {
					// 有积压时每个时钟周期最多读取一页，避免连续请求挤占其他来源。
					delay = 0
				}
				next[src.Name] = time.Now().Add(time.Duration(delay) * time.Second)
			} else {
				s.pollFiles(ctx, cfg, src, next, seen)
			}
		}
	}
}

// 只公开固定错误类别。超长行按当前配置累计，延迟和满页标记反映最近一次读取。
func (s *Service) report(c *Config, name string, h Health, err error) {
	h.At = time.Now().Unix()
	if err != nil {
		h.Error = "read_failed"
		if errors.Is(err, errRejected) {
			h.Error = "auth_rejected"
		} else if errors.Is(err, errOversized) {
			h.Error = "oversized"
		} else if errors.Is(err, errBindingChanged) {
			h.Error = "binding_changed"
		}
	}
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if c == s.cfg.Load() {
		h.Skipped += s.health[name].Skipped
		s.health[name] = h
	}
}

const insertEvent = "INSERT INTO events(at,source,kind,ip,method,path,status,risk,live,peer) VALUES(?,?,?,?,?,?,?,?,?,?)"

// 认证封禁只统计登录流程的配置读取。其他管理 401 独立判断频率，只告警。
const (
	loginPath    = "/v0/management/config"
	loginV8Path  = "/v8/management/config"
	fallbackPath = "/usage-service/config"
	loginSQL     = `method='GET' AND path IN ('` + loginPath + `','` + loginV8Path + `','` + fallbackPath + `')`
)

// 备用验证可能落在下一批日志中。只合并紧邻主验证的首次备用请求，保留每一条原始事件。
func loginAttempt(ctx context.Context, tx *sql.Tx, e Event, epoch int64) (bool, error) {
	var stale bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM events WHERE source=? AND ip=? AND kind='access'
		AND live=? AND at>? AND status=200 AND `+loginSQL+`)`, e.Source, e.IP, epoch, e.At).Scan(&stale)
	if err != nil || stale || e.Path != fallbackPath {
		return !stale, err
	}
	var paired bool
	err = tx.QueryRowContext(ctx, `SELECT coalesce((SELECT live=? AND path=? FROM events
		WHERE ip=? AND source=? AND kind='auth' AND method='GET' AND at BETWEEN ? AND ?
		AND path IN (?,?) ORDER BY at DESC,id DESC LIMIT 1),0)`,
		epoch, loginPath, e.IP, e.Source, e.At-2, e.At, loginPath, fallbackPath).Scan(&paired)
	return !paired, err
}

// 同一事务提交本批事件、认证窗口和游标。仅允许启用后新到的、已确认来源的事件参与封禁。
func (s *Service) record(ctx context.Context, c *Config, events []Event, key, cursor string, replay bool) error {
	s.guard.Lock()
	defer s.guard.Unlock()
	if s.cfg.Load() != c || c.Mode == "off" {
		return nil
	}
	if len(events) > 0 {
		// 在每批写入前检查软上限，暂停后由定期清理任务重新测量。
		if s.storagePercent.Load() < storagePausePercent {
			if err := s.measureStorage(ctx); err != nil {
				return err
			}
		}
		if s.storagePercent.Load() >= storagePausePercent {
			return errStoragePressure
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var late uint64
	now := time.Now().Unix()
	targets := map[string]Event{}
	released := map[string]int64{}
	var threshold *sql.Stmt
	sources := map[string]Source{}
	for _, src := range c.Sources {
		if src.Enabled {
			sources[src.Name] = src
		}
	}
	var insert *sql.Stmt
	if len(events) > 0 {
		insert, err = tx.PrepareContext(ctx, insertEvent)
		if err != nil {
			return err
		}
	}
	for _, e := range events {
		if e.At < now-int64(c.Days)*86400 || e.At > now+60 {
			continue
		}
		var live int64
		src := sources[e.Source]
		if !replay && e.At > s.epoch/1e9 && e.At >= now-int64(max(90, src.Interval+30)) && e.At <= now {
			live = s.epoch
		} else if !replay && e.At > s.epoch/1e9 && e.At <= now && src.Trusted && e.Eligible && c.Mode == "protect" {
			late++
		}
		if (e.Kind == "access" || e.Kind == "change") && e.Eligible {
			err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM events WHERE source=? AND ip=? AND kind='auth' AND live=? AND at BETWEEN ? AND ? LIMIT 1 OFFSET 2)", e.Source, e.IP, live, e.At-300, e.At).Scan(&e.Risk)
			if err != nil {
				return err
			}
		}
		// 先计算失败后成功的风险，再撤销同来源尚未执行的认证封禁。扫描和模型规则独立。
		login := e.Method == "GET" && (e.Path == loginPath || e.Path == loginV8Path || e.Path == fallbackPath)
		if live != 0 && e.Kind == "access" && e.Status == 200 && login {
			if _, err = tx.ExecContext(ctx, `UPDATE events SET live=0 WHERE source=? AND ip=? AND kind='auth' AND live=? AND at<=?`, e.Source, e.IP, live, e.At); err != nil {
				return err
			}
			if pending := targets[e.IP]; pending.Kind == "auth" && pending.Source == e.Source && pending.At <= e.At {
				delete(targets, e.IP)
			}
			if _, err = tx.ExecContext(ctx, `DELETE FROM pending_auto WHERE ip=? AND source=? AND kind='auth'
				AND NOT EXISTS(SELECT 1 FROM events WHERE source=? AND ip=? AND kind='auth' AND live=? AND risk=1 AND at>? AND `+loginSQL+`)`,
				e.IP, e.Source, e.Source, e.IP, live, e.At); err != nil {
				return err
			}
		}
		countAttempt := true
		if e.Kind == "auth" && login && live != 0 {
			countAttempt, err = loginAttempt(ctx, tx, e, live)
			if err != nil {
				return err
			}
			if !countAttempt {
				live = 0
			}
		}
		for _, r := range c.Rules {
			if !r.Enabled || r.Kind != e.Kind || !countAttempt {
				continue
			}
			// 长间隔轮询可能在解禁后才收到旧日志，不能让它们计入新的封禁窗口。
			if live != 0 && c.Mode == "protect" && src.Trusted && e.Eligible {
				last, ok := released[e.IP]
				if !ok {
					if err = tx.QueryRowContext(ctx, "SELECT coalesce(max(at),0) FROM events WHERE kind='unban' AND ip=?", e.IP).Scan(&last); err != nil {
						return err
					}
					released[e.IP] = last
				}
				if e.At <= last {
					live = 0
				}
			}
			// 同一批复用阈值查询，找到所需数量的记录即停止扫描。
			if threshold == nil {
				threshold, err = tx.PrepareContext(ctx, `SELECT EXISTS(SELECT 1 FROM events
					WHERE source=? AND ip=? AND kind=? AND live=? AND at BETWEEN ? AND ?
					AND (kind!='auth' OR (`+loginSQL+`)=?) LIMIT 1 OFFSET ?)`)
				if err != nil {
					return err
				}
			}
			if err = threshold.QueryRowContext(ctx, e.Source, e.IP, e.Kind, live, e.At-int64(r.Seconds), e.At, login, r.Count-2).Scan(&e.Risk); err != nil {
				return err
			}
			if !e.Risk || live == 0 || !e.Eligible || c.Mode != "protect" || !src.Trusted || src.Kind == "panel" || (e.Kind == "auth" && !login) {
				continue
			}
			ip, _ := netip.ParseAddr(e.IP)
			// 同一地址同时触发多类规则时，优先保留不会被登录成功撤销的任务。
			previous := targets[e.IP]
			if c.eligible(ip) && (e.Kind != "auth" || previous.Kind == "" || (previous.Kind == "auth" && e.At >= previous.At)) {
				targets[e.IP] = e
			}
		}
		if _, err = insert.ExecContext(ctx, e.At, e.Source, e.Kind, e.IP, e.Method, e.Path, e.Status, e.Risk, live, ""); err != nil {
			return err
		}
	}
	if key != "" {
		if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO state VALUES(?,?)", key, cursor); err != nil {
			return err
		}
	}
	// 任务与游标同事务落库。执行次数按轮限制，不截断同一批中的其他地址。
	for ip, e := range targets {
		if _, err = tx.ExecContext(ctx, `INSERT INTO pending_auto(ip,source,kind,expires,due)
			SELECT ?,?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM events WHERE ip=? AND kind IN ('ban','unban') AND at>=?)
			ON CONFLICT(ip) DO UPDATE SET source=excluded.source,kind=excluded.kind,expires=excluded.expires,due=excluded.due,attempts=0
			WHERE pending_auto.kind='auth' AND excluded.kind!='auth'`,
			ip, e.Source, e.Kind, now+300, now, ip, now-60); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	s.late.Add(late)
	return nil
}

// 统计在用页，不把已释放可复用的空间算入容量告警。
func (s *Service) measureStorage(ctx context.Context) error {
	var pages, free, limit int64
	for _, v := range []struct {
		pragma string
		value  *int64
	}{{"page_count", &pages}, {"freelist_count", &free}, {"max_page_count", &limit}} {
		if err := s.db.QueryRowContext(ctx, "PRAGMA "+v.pragma).Scan(v.value); err != nil {
			return err
		}
	}
	if limit <= 0 {
		return errors.New("unknown storage capacity")
	}
	s.storagePercent.Store((pages - free) * 100 / limit)
	return nil
}
