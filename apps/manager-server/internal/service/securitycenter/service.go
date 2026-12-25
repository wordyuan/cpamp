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
	"slices"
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
	reclaimHistory atomic.Bool
	overviewMu     sync.Mutex
	overviews      map[int64]*overviewEntry
	healthMu       sync.Mutex
	health         map[string]Health
	root, socket   string
	resolve        func(context.Context) (model.Setup, bool, error)
	regions        *ipregion.Manager
	epoch          int64
	hiddenResets   map[[2]string]int64
	resetCleanup   int64
}

// 达到软上限时为设置、清理、封禁与解禁审计预留空间。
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
-- 每个 IP 只派发一次。不同来源的认证窗口随待办一起持久化、清理。
CREATE TABLE IF NOT EXISTS pending_auth(
 ip TEXT NOT NULL, source TEXT NOT NULL, epoch INTEGER NOT NULL, at INTEGER NOT NULL,
 PRIMARY KEY(ip,source));
CREATE TRIGGER IF NOT EXISTS sc_clear_auth AFTER DELETE ON pending_auto WHEN OLD.kind='auth'
BEGIN DELETE FROM pending_auth WHERE ip=OLD.ip; END;
CREATE TRIGGER IF NOT EXISTS sc_replace_auth AFTER UPDATE OF kind ON pending_auto WHEN OLD.kind='auth' AND NEW.kind!='auth'
BEGIN DELETE FROM pending_auth WHERE ip=OLD.ip; END;
CREATE TABLE IF NOT EXISTS events(
 id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL,
 ip TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL, risk INTEGER NOT NULL,
 live INTEGER NOT NULL, peer TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', operation TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS sc_manual_actions ON events(ip,id DESC) WHERE kind IN ('ban','unban');
CREATE INDEX IF NOT EXISTS sc_time ON events(at DESC,id DESC);
CREATE INDEX IF NOT EXISTS sc_overview ON events(at,kind,ip,source,path,risk);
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
	// 旧记录没有精确操作或详情，保留空值，不用已归类的路径反推历史行为。
	for _, column := range []string{"reason", "operation", "target", "detail"} {
		var present bool
		err = db.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('events') WHERE name=?)", column).Scan(&present)
		if err == nil && !present {
			_, err = db.Exec("ALTER TABLE events ADD COLUMN " + column + " TEXT NOT NULL DEFAULT ''")
		}
		if err != nil {
			db.Close()
			return nil, err
		}
	}
	c, err := loadConfig(db)
	if err != nil {
		db.Close()
		return nil, err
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

// 旧代理来源和宽泛的模型 401 规则失效时，同事务清理对应任务，保留历史与其他规则。
func loadConfig(db *sql.DB) (Config, error) {
	var raw string
	err := db.QueryRow("SELECT v FROM state WHERE k='config'").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return defaults(), nil
	}
	if err != nil {
		return Config{}, err
	}
	var c Config
	if json.Unmarshal([]byte(raw), &c) != nil {
		return Config{}, errors.New("invalid security configuration")
	}
	// 旧版独立采集升级为双侧记录，只移除配置项，保留来源开关、历史和防护任务。
	retiredForwarding := c.ForwardedLogSource != ""
	c.ForwardedLogSource = ""
	var removed []string
	kept := c.Sources[:0]
	for _, src := range c.Sources {
		if src.Kind == "npm" {
			removed = append(removed, src.Name)
		} else {
			kept = append(kept, src)
		}
	}
	c.Sources = kept
	retiredModel := false
	for i, rule := range c.Rules {
		if rule.Kind == "model" {
			// 旧任务没有请求路径，无法证明只来自模型列表。新规则需重新确认后开启。
			retiredModel = true
			c.Rules[i] = modelListRule
			if rule.Count != 30 || rule.Seconds != 300 {
				c.Rules[i].Count, c.Rules[i].Seconds = rule.Count, rule.Seconds
			}
		}
	}
	if c.validate() != nil {
		return Config{}, errors.New("invalid security configuration")
	}
	if len(removed) == 0 && !retiredModel && !retiredForwarding {
		return c, nil
	}
	data, err := json.Marshal(c)
	if err != nil {
		return Config{}, err
	}
	tx, err := db.Begin()
	if err != nil {
		return Config{}, err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE state SET v=? WHERE k='config'", string(data)); err != nil {
		return Config{}, err
	}
	if retiredModel {
		if _, err = tx.Exec("DELETE FROM pending_auto WHERE kind='model'"); err != nil {
			return Config{}, err
		}
	}
	for _, name := range removed {
		if _, err = tx.Exec("DELETE FROM pending_auto WHERE source=?", name); err != nil {
			return Config{}, err
		}
	}
	return c, tx.Commit()
}

// Close 在后台采集结束后释放安全库。
func (s *Service) Close() error { return s.db.Close() }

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

// Save 将关闭采集和其他设置修改统一与封禁提交串行化。单独修改审计和代理设置不撤销 CPA 防护任务。
func (s *Service) Save(ctx context.Context, c Config, peer string) error {
	s.actions.Lock()
	defer s.actions.Unlock()
	// 忽略旧面板提交的独立采集选项。
	c.ForwardedLogSource = ""
	c.Sources = append([]Source{}, c.Sources...)
	c.Rules = append([]Rule{}, c.Rules...)
	c.Allow = append([]string{}, c.Allow...)
	c.DisabledOperations = slices.Clone(c.DisabledOperations)
	c.PanelProxy.Peers = slices.Clone(c.PanelProxy.Peers)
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
	// 保留天数和操作审计不改变防护判断，保留计数窗口及未写入审计的成功重置时间。
	current := s.cfg.Load()
	resetWindow := c.Mode != current.Mode || !reflect.DeepEqual(c.Sources, current.Sources) ||
		!slices.Equal(c.Allow, current.Allow) || !slices.Equal(c.Rules, current.Rules)
	if c.Mode != "protect" || resetWindow {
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
	if resetWindow {
		s.epoch = time.Now().UnixNano()
		s.hiddenResets = nil
	}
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

// 采集关闭时仍分批回收管理员已清理的记录，原有按保留天数过期的逻辑仅在采集开启时运行。
func (s *Service) Run(ctx context.Context) {
	var workers sync.WaitGroup
	workers.Go(func() { s.consumePanel(ctx) })
	workers.Go(func() { s.runBans(ctx) })
	defer workers.Wait()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	next := map[string]time.Time{}
	var cleanup, reclaim time.Time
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
		// 启动和手动清理后按批回收，之后每小时复查已离开防护窗口的记录。
		reclaimDue := s.reclaimHistory.Swap(false) || time.Now().After(reclaim)
		expireDue := cfg.Mode != "off" && time.Now().After(cleanup)
		var reclaimErr, expireErr error
		if reclaimDue {
			var n int64
			n, reclaimErr = s.pruneCleared(ctx)
			switch {
			case reclaimErr != nil:
				reclaim = time.Now().Add(time.Minute)
			case n == 2000:
				reclaim = time.Now()
			default:
				reclaim = time.Now().Add(time.Hour)
			}
		}
		if expireDue {
			var res sql.Result
			res, expireErr = s.db.ExecContext(ctx, "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE at<? LIMIT 2000)", time.Now().AddDate(0, 0, -cfg.Days).Unix())
			cleanup = time.Now().Add(time.Minute)
			if expireErr == nil {
				var n int64
				n, expireErr = res.RowsAffected()
				if n == 2000 {
					cleanup = time.Now()
				}
			}
		}
		if reclaimDue || expireDue {
			s.report(cfg, "Storage", Health{}, errors.Join(reclaimErr, expireErr, s.measureStorage(ctx)))
		}
		if cfg.Mode == "off" || s.storagePercent.Load() >= storagePausePercent {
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
		AND live=? AND at>=? AND status=200 AND `+loginSQL+`)`, e.Source, e.IP, epoch, e.At).Scan(&stale)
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

// 同一事务写入事件、代理对端、认证窗口和游标。关闭操作记录仍保留 401/403 和成功重置。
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
	// 超过最大来源延迟的事件不会参与实时窗口，旧重置时间也随之失效。
	if len(s.hiddenResets) > 0 && now >= s.resetCleanup {
		for key, at := range s.hiddenResets {
			if at < now-(maxSourceInterval+30) {
				delete(s.hiddenResets, key)
			}
		}
		s.resetCleanup = now + 60
	}
	targets := map[[2]string]Event{}
	recheck := map[string]bool{}
	released := map[string]int64{}
	var threshold *sql.Stmt
	sources := map[string]Source{}
	for _, src := range c.Sources {
		if src.Enabled {
			sources[src.Name] = src
		}
	}
	var insert *sql.Stmt
	var resets map[[2]string]int64
	if len(events) > 0 {
		insert, err = tx.PrepareContext(ctx, "INSERT INTO events(at,source,kind,ip,method,path,status,risk,live,peer,operation,target,detail) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")
		if err != nil {
			return err
		}
	}
	for _, e := range events {
		if e.At < now-int64(c.Days)*86400 || e.At > now+60 {
			continue
		}
		login := e.Method == "GET" && (e.Path == loginPath || e.Path == loginV8Path || e.Path == fallbackPath)
		skip := e.Operation != "" && slices.Contains(c.DisabledOperations, e.Operation)
		if skip && (e.Kind == "auth" || e.Kind == "denied") {
			// 拒绝访问仍是安全事件，不单独记录已关闭的操作。
			e.Operation, e.Target, e.Audit = "", "", AuditDetail{}
			skip = false
		}
		if skip && !(login && e.Status == 200) {
			continue
		}
		var live int64
		src := sources[e.Source]
		if !replay && e.At > s.epoch/1e9 && e.At >= now-int64(max(90, src.Interval+30)) && e.At <= now {
			live = s.epoch
		} else if !replay && e.At > s.epoch/1e9 && e.At <= now && src.Trusted && e.Eligible && c.Mode == "protect" {
			late++
		}
		if !skip && (e.Kind == "access" || e.Kind == "change") && e.Eligible {
			err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM events WHERE source=? AND ip=? AND kind='auth' AND live=? AND at BETWEEN ? AND ? LIMIT 1 OFFSET 2)", e.Source, e.IP, live, e.At-300, e.At).Scan(&e.Risk)
			if err != nil {
				return err
			}
		}
		// 同秒先后无法从日志确定，成功优先。重启前排队的认证依据也必须撤销。
		if !replay && e.At <= now && e.Kind == "access" && e.Status == 200 && login {
			// 延迟到重启后的成功只能撤销已保存的依据，不能参与新窗口计数。
			result, err := tx.ExecContext(ctx, `UPDATE events SET live=0 WHERE source=? AND ip=? AND kind='auth'
				AND live IN (nullif(?,0),(SELECT epoch FROM pending_auth WHERE ip=? AND source=?)) AND at<=?`,
				e.Source, e.IP, live, e.IP, e.Source, e.At)
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed > 0 && c.Mode == "protect" && src.Trusted {
				recheck[e.IP] = true
			}
		}
		if skip {
			// 同一来源的旧失败可能延迟到达。关闭配置读取审计时，仅在进程内暂存最近的重置时间。
			if live != 0 {
				if resets == nil {
					resets = make(map[[2]string]int64)
				}
				key := [2]string{e.Source, e.IP}
				resets[key] = max(resets[key], e.At)
			}
			continue
		}
		countAttempt := true
		if e.Kind == "auth" && login && live != 0 {
			id := [2]string{e.Source, e.IP}
			if max(resets[id], s.hiddenResets[id]) >= e.At {
				countAttempt = false
			} else {
				countAttempt, err = loginAttempt(ctx, tx, e, live)
			}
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
			key := [2]string{e.Source, e.IP}
			previous := targets[key]
			if c.eligible(ip) && (e.Kind != "auth" || previous.Kind == "" || (previous.Kind == "auth" && e.At >= previous.At)) {
				targets[key] = e
			}
		}
		// 在写入队列的消费端序列化，普通安全事件不生成详情。
		var detail string
		if e.Audit != (AuditDetail{}) {
			data, err := json.Marshal(e.Audit)
			if err != nil {
				return err
			}
			detail = string(data)
		}
		if _, err = insert.ExecContext(ctx, e.At, e.Source, e.Kind, e.IP, e.Method, e.Path, e.Status, e.Risk, live, e.Peer, e.Operation, e.Target, detail); err != nil {
			return err
		}
	}
	if key != "" {
		if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO state VALUES(?,?)", key, cursor); err != nil {
			return err
		}
	}
	// 任务与游标同事务落库。执行次数按轮限制，不截断同一批中的其他地址。
	for _, e := range targets {
		ip := e.IP
		if _, err = tx.ExecContext(ctx, `INSERT INTO pending_auto(ip,source,kind,expires,due)
			SELECT ?,?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM events WHERE ip=? AND kind IN ('ban','unban') AND at>=?)
			ON CONFLICT(ip) DO UPDATE SET source=excluded.source,kind=excluded.kind,expires=excluded.expires,due=excluded.due,attempts=0
			WHERE pending_auto.kind='auth' AND excluded.kind!='auth'`,
			ip, e.Source, e.Kind, now+300, now, ip, now-60); err != nil {
			return err
		}
		// 同 IP 的多个来源共享派发和重试次数，但保留各自触发时的窗口。
		if e.Kind == "auth" {
			if _, err = tx.ExecContext(ctx, `INSERT INTO pending_auth(ip,source,epoch,at)
				SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM pending_auto WHERE ip=? AND kind='auth')
				ON CONFLICT(ip,source) DO UPDATE SET epoch=excluded.epoch,at=excluded.at
				WHERE excluded.at>=pending_auth.at`, ip, e.Source, s.epoch, e.At, ip); err != nil {
				return err
			}
		}
	}
	for ip := range recheck {
		if err = recheckAuth(ctx, tx, c, ip); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	// 事务失败不能留下重置标记，否则重试时会跳过尚未处理的失败请求。
	if s.hiddenResets == nil {
		s.hiddenResets = resets
	} else {
		for id, at := range resets {
			s.hiddenResets[id] = max(s.hiddenResets[id], at)
		}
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
