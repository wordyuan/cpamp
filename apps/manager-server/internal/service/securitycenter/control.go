package securitycenter

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type Command struct {
	Action, IP, Jail string
	Page             int      `json:",omitempty"`
	PageSize         int      `json:",omitempty"`
	IPs              []string `json:",omitempty"`
	Reason           string   `json:",omitempty"`
}

type Ban struct {
	IP, Jail, Until string
	Region          string `json:",omitempty"`
	ISP             string `json:",omitempty"`
	ASOrg           string `json:",omitempty"`
	Reason          string `json:",omitempty"`
}

type Result struct {
	OK, AuditWarning    bool
	ReasonsUnavailable  bool `json:",omitempty"`
	Bans                []Ban
	Cloudflare          string
	State               string `json:",omitempty"`
	Page, Total, Unique int
	Matches             []string
}

// 只连接部署时指定的受限 Unix socket，不向面板开放原始 Fail2ban 管理协议。
func (s *Service) bridge(ctx context.Context, cmd Command) (Result, error) {
	var out Result
	if s.socket == "" {
		return out, errors.New("bridge disabled")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", s.socket)
	if err != nil {
		return out, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	// 自定义原因仅供面板审计，不传到宿主机。
	cmd.Reason = ""
	if err = json.NewEncoder(conn).Encode(cmd); err != nil {
		return out, err
	}
	if err = json.NewDecoder(io.LimitReader(conn, 2<<20)).Decode(&out); err != nil || !out.OK {
		return Result{}, errors.New("bridge rejected operation")
	}
	return out, nil
}

// Fail2banStatus 只在管理员查看设置或保存防护模式时探测。桥接不可达时无法推断安装状态。
func (s *Service) Fail2banStatus(ctx context.Context) string {
	if s.socket == "" {
		return "unconfigured"
	}
	out, err := s.bridge(ctx, Command{Action: "status"})
	if err == nil {
		switch out.State {
		case "ready", "client_missing", "service_unavailable", "jail_unavailable":
			return out.State
		}
	}
	return "bridge_unavailable"
}

// Control 只允许分页读取、按 IP 核对及手动管理专属 Jail。名单读取失败时仍可按地址解禁。
func (s *Service) Control(ctx context.Context, cmd Command, peer string) (Result, error) {
	if cmd.Action == "list" {
		out, err := s.bridge(ctx, Command{Action: "list", Page: max(1, cmd.Page), PageSize: pageSize(cmd.PageSize)})
		if err == nil && (out.Page < 1 || out.Bans == nil || len(out.Bans) > pageSize(cmd.PageSize)) {
			return Result{}, errors.New("invalid bridge page")
		}
		if err == nil && len(out.Bans) > 0 {
			// 审计库不可用时仍然返回实际名单，保留紧急解禁能力。
			out.ReasonsUnavailable = s.loadBanReasons(ctx, out.Bans) != nil
			// 仅在面板查询本页地址的区县、运营商和归属组织，避免让宿主机桥接接触离线库。
			if s.regions != nil {
				for i, ban := range out.Bans {
					r := s.regions.Lookup(ban.IP)
					out.Bans[i].Region, out.Bans[i].ISP, out.Bans[i].ASOrg = r.DisplayRegion(), r.ISP, r.ASOrg
				}
			}
		}
		return out, err
	}
	if cmd.Action == "lookup" {
		if len(cmd.IPs) > 50 {
			return Result{}, errors.New("too many addresses")
		}
		ips := make([]string, 0, len(cmd.IPs))
		for _, raw := range cmd.IPs {
			addr, err := netip.ParseAddr(raw)
			if err != nil || addr.Zone() != "" {
				return Result{}, errors.New("invalid IP")
			}
			ips = append(ips, addr.Unmap().String())
		}
		return s.bridge(ctx, Command{Action: "lookup", IPs: ips})
	}
	if cmd.Action != "unban" && (cmd.Action != "ban" || (cmd.Jail != "manual" && cmd.Jail != "permanent")) {
		return Result{}, errors.New("invalid action")
	}
	if cmd.Action == "ban" {
		cmd.Reason = strings.TrimSpace(cmd.Reason)
		if cmd.Reason == "" || utf8.RuneCountInString(cmd.Reason) > 120 || strings.IndexFunc(cmd.Reason, unicode.IsControl) >= 0 {
			return Result{}, errors.New("invalid manual ban reason")
		}
	} else {
		cmd.Reason = ""
	}
	s.actions.Lock()
	defer s.actions.Unlock()
	return s.control(ctx, Command{Action: cmd.Action, IP: cmd.IP, Jail: cmd.Jail, Reason: cmd.Reason}, "System", "manual", peer)
}

// 先记录意图再调用宿主机，响应丢失时保留待核实的历史，不把通信成功等同于防火墙实测。
func (s *Service) control(ctx context.Context, cmd Command, source, reason, peer string) (Result, error) {
	addr, err := netip.ParseAddr(cmd.IP)
	if err != nil || addr.Zone() != "" {
		return Result{}, errors.New("invalid IP")
	}
	cfg := s.cfg.Load()
	if cmd.Action == "ban" && (cfg.Mode == "off" || !cfg.eligible(addr)) {
		return Result{}, errors.New("protected IP or disabled")
	}
	cmd.IP = addr.Unmap().String()
	if cmd.Action == "unban" {
		cmd.Jail = ""
	}
	// 认证成功可能在任务出队后到达。写入操作意图时再次确认该任务仍在队列中。
	query := `INSERT INTO events(at,source,kind,ip,method,path,status,risk,live,peer,reason)
		SELECT ?,?,'pending',?,?,?,0,0,0,?,?`
	path := reason
	if cmd.Jail != "" {
		path += "/" + cmd.Jail
	}
	args := []any{time.Now().Unix(), source, cmd.IP, cmd.Action, path, peer, cmd.Reason}
	if cmd.Jail == "auto" {
		query += ` WHERE EXISTS(SELECT 1 FROM pending_auto WHERE ip=? AND source=? AND kind=?)`
		args = append(args, cmd.IP, source, reason)
	}
	var id int64
	err = s.db.QueryRowContext(ctx, query+" RETURNING id", args...).Scan(&id)
	if cmd.Jail == "auto" && errors.Is(err, sql.ErrNoRows) {
		return Result{}, nil
	}
	if err != nil {
		if cmd.Action != "unban" || ctx.Err() != nil {
			return Result{}, err
		}
		// 审计库不可写也允许紧急解禁，先暂停防护，防止队列重新封禁。
		s.halt()
		out, callErr := s.bridge(ctx, cmd)
		out.AuditWarning = true
		return out, callErr
	}
	out, callErr := s.bridge(ctx, cmd)
	kind := cmd.Action
	if callErr != nil {
		kind = "failure"
	}
	if err = s.finishAction(id, kind, cmd.IP); err != nil {
		s.halt()
		out.AuditWarning = true
	}
	return out, callErr
}

// 解禁同时清空规则窗口，手动操作与自动任务成功都取消该地址的待执行任务。
func (s *Service) finishAction(id int64, kind, ip string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if kind == "unban" {
		if _, err = tx.Exec("UPDATE events SET live=0 WHERE ip=? AND live<>0", ip); err != nil {
			return err
		}
	}
	if kind == "ban" || kind == "unban" {
		if _, err = tx.Exec("DELETE FROM pending_auto WHERE ip=?", ip); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("UPDATE events SET kind=?,at=? WHERE id=?", kind, time.Now().Unix(), id); err != nil {
		return err
	}
	return tx.Commit()
}

// 仅为当前名单补充同一地址和 Jail 最近一次成功封禁的原因。解禁后不沿用旧原因。
func (s *Service) loadBanReasons(ctx context.Context, bans []Ban) error {
	raw, err := json.Marshal(bans)
	if err != nil {
		return err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT b.key,coalesce((
		SELECT e.reason FROM events e WHERE e.ip=json_extract(b.value,'$.IP')
		AND e.kind IN ('ban','unban')
		AND (e.kind='unban' OR e.path='manual/'||json_extract(b.value,'$.Jail'))
		ORDER BY e.id DESC LIMIT 1
	),'') FROM json_each(?) b WHERE json_extract(b.value,'$.Jail') IN ('manual','permanent')`, string(raw))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var i int
		var reason string
		if err = rows.Scan(&i, &reason); err != nil {
			return err
		}
		bans[i].Reason = reason
	}
	return rows.Err()
}

var ErrInvalidBatch = errors.New("invalid batch")

type BanTarget struct {
	IP, Status string
}

// PreviewBans 规范化地址，指定 Jail 时对完整名单查重，不受当前页限制。
func (s *Service) PreviewBans(ctx context.Context, ips []string, jail string) ([]BanTarget, error) {
	if len(ips) == 0 || len(ips) > 50 || (jail != "" && jail != "manual" && jail != "permanent") {
		return nil, ErrInvalidBatch
	}
	var ready []string
	c := s.cfg.Load()
	seen := map[netip.Addr]bool{}
	items := make([]BanTarget, 0, len(ips))
	for _, raw := range ips {
		item := BanTarget{IP: strings.TrimSpace(raw), Status: "invalid"}
		if ip, err := netip.ParseAddr(item.IP); err == nil && ip.Zone() == "" {
			ip = ip.Unmap()
			item.IP = ip.String()
			switch {
			case seen[ip]:
				item.Status = "duplicate"
			case !c.eligible(ip):
				item.Status = "protected"
			default:
				item.Status = "ready"
				ready = append(ready, item.IP)
			}
			seen[ip] = true
		}
		items = append(items, item)
	}
	if jail != "" && len(ready) > 0 {
		out, err := s.bridge(ctx, Command{Action: "lookup", IPs: ready, Jail: jail})
		if err != nil {
			return nil, err
		}
		for i, item := range items {
			if item.Status == "ready" && slices.Contains(out.Matches, item.IP) {
				items[i].Status = "active"
			}
		}
	}
	return items, nil
}
