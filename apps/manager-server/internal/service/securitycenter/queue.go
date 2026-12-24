package securitycenter

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"time"
)

// 面板请求只做非阻塞入队，批量写入不等待 CPA 轮询或宿主机响应。
func (s *Service) consumePanel(ctx context.Context) {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		cfg := s.cfg.Load()
		var batch []Event
		for n := min(len(s.inbox), 512); n > 0; n-- {
			item := <-s.inbox
			if item.cfg == cfg && cfg.Mode != "off" {
				batch = append(batch, item.event)
			}
		}
		if len(batch) == 0 {
			continue
		}
		err := s.record(ctx, cfg, batch, "", "", false)
		if err != nil {
			s.dropped.Add(uint64(len(batch)))
		}
		s.report(cfg, batch[0].Source, len(batch), len(batch), err)
	}
}

// 每个任务独立取得操作锁，避免慢桥接阻塞采集或整批占用设置开关。
func (s *Service) runBans(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		cfg := s.cfg.Load()
		if cfg.Mode != "protect" {
			continue
		}
		for range 8 {
			handled, err := s.nextBan(ctx, cfg)
			if !handled && err == nil {
				break
			}
			s.report(cfg, "Fail2ban", 0, 0, err)
			if !handled || ctx.Err() != nil {
				break
			}
		}
	}
}

// 仅执行当前配置下仍可信且未过期的任务。失败后按 5、30、90 秒退避，过期不补封。
func (s *Service) nextBan(ctx context.Context, c *Config) (bool, error) {
	s.actions.Lock()
	defer s.actions.Unlock()
	if c != s.cfg.Load() || c.Mode != "protect" {
		return false, nil
	}
	now := time.Now().Unix()
	var ip, source, kind string
	var expires int64
	var attempts int
	err := s.db.QueryRowContext(ctx, `SELECT ip,source,kind,expires,attempts FROM pending_auto
 WHERE due<=? ORDER BY due,rowid LIMIT 1`, now).Scan(&ip, &source, &kind, &expires, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	addr, _ := netip.ParseAddr(ip)
	var trusted bool
	for _, src := range c.Sources {
		if src.Name == source && src.Enabled && src.Trusted && src.Kind != "panel" {
			trusted = src.Kind != "api" || s.matchesBinding(ctx, src)
			break
		}
	}
	if expires <= now || !trusted || !c.eligible(addr) {
		if _, err = s.db.ExecContext(ctx, "DELETE FROM pending_auto WHERE ip=?", ip); err != nil {
			return false, err
		}
		return true, errors.New("expired or untrusted automatic ban")
	}
	_, err = s.control(ctx, Command{Action: "ban", IP: ip, Jail: "auto"}, source, kind, "")
	if err == nil {
		return true, nil
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	delays := [...]int64{5, 30, 90}
	var dbErr error
	if attempts >= len(delays) {
		_, dbErr = s.db.ExecContext(ctx, "DELETE FROM pending_auto WHERE ip=?", ip)
	} else {
		_, dbErr = s.db.ExecContext(ctx, "UPDATE pending_auto SET attempts=attempts+1,due=? WHERE ip=?", time.Now().Unix()+delays[attempts], ip)
	}
	if dbErr != nil {
		return false, dbErr
	}
	return true, err
}
