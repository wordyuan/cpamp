package securitycenter

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// 管理 401/403 和高风险读写在两张列表共享。查询、清理和回收共用分类，各列表按自增 ID 独立清理。
const (
	eventsThrough = "coalesce((SELECT cast(v AS INTEGER) FROM state WHERE k='clear:events'),0)"
	auditThrough  = "coalesce((SELECT cast(v AS INTEGER) FROM state WHERE k='clear:audit'),0)"
	adminActions  = "kind IN ('access','change')"
	sharedKinds   = "(kind IN ('auth','denied') OR (" + adminActions + " AND risk=1))"
	auditKinds    = "(kind IN ('settings','request_error') OR (" + adminActions + " AND risk=0))"
	eventKinds    = "kind IN ('scan','model','model_list')"
	banKinds      = "kind IN ('ban','unban','failure','pending')"
	visibleEvents = "(id>" + eventsThrough + " AND (" + sharedKinds + " OR " + eventKinds + "))"
	visibleAudit  = "(id>" + auditThrough + " AND (" + sharedKinds + " OR " + auditKinds + "))"
)

var ErrInvalidCleanup = errors.New("invalid or outdated history preview")

// HistoryPreview 限定确认范围。两张列表一起清理时，共享记录只计一次。
type HistoryPreview struct {
	Scope     string
	ThroughID int64
	Count     int64
}

// 预览和提交复用同一个范围，提交时只核对预览上限内的数据，防止误清并发写入。
func historyPreview(ctx context.Context, tx *sql.Tx, scope string, through int64) (HistoryPreview, error) {
	var filter string
	switch scope {
	case "events":
		filter = visibleEvents
	case "audit":
		filter = visibleAudit
	case "both":
		filter = visibleEvents + " OR " + visibleAudit
	default:
		return HistoryPreview{}, ErrInvalidCleanup
	}
	result := HistoryPreview{Scope: scope}
	err := tx.QueryRowContext(ctx, "SELECT coalesce(max(id),0),count(*) FROM events WHERE id<=? AND ("+filter+")",
		through).Scan(&result.ThroughID, &result.Count)
	return result, err
}

// PreviewHistory 按所选列表全部历史预览，不使用页面的时间范围、搜索条件或分页。
func (s *Service) PreviewHistory(ctx context.Context, scope string) (HistoryPreview, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return HistoryPreview{}, err
	}
	defer tx.Rollback()
	return historyPreview(ctx, tx, scope, 1<<63-1)
}

// ClearHistory 只推进已确认列表的清理边界，保留原始防护依据、封禁历史、任务和采集游标。
// 审计写入失败时整个事务回滚。预览后到达的事件即使时间较早也不受影响。
func (s *Service) ClearHistory(ctx context.Context, preview HistoryPreview, peer string) error {
	if preview.ThroughID <= 0 || preview.Count <= 0 {
		return ErrInvalidCleanup
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := historyPreview(ctx, tx, preview.Scope, preview.ThroughID)
	if err != nil {
		return err
	}
	if current != preview {
		return ErrInvalidCleanup
	}
	for _, scope := range []string{"events", "audit"} {
		if preview.Scope != "both" && preview.Scope != scope {
			continue
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO state(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE
			SET v=excluded.v WHERE cast(v AS INTEGER)<cast(excluded.v AS INTEGER)`, "clear:"+scope, preview.ThroughID)
		if err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO events(at,source,kind,ip,method,path,status,risk,live,peer,reason)
		VALUES(?,'System','cleanup','','POST',?,200,0,0,?,?)`, time.Now().Unix(), preview.Scope, peer, strconv.FormatInt(preview.Count, 10))
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.overviewMu.Lock()
	clear(s.overviews)
	s.overviewMu.Unlock()
	// 单独通知回收，避免重置来源轮询和常规过期清理的时间。
	s.reclaimHistory.Store(true)
	return nil
}

// 仅回收已从所有相关列表清理的记录。认证、探测、模型列表和成功登录须覆盖最长规则窗口、
// 采集容差和任务有效期，且不能删除仍待复核的认证依据。独立的封禁操作不在回收范围内。
func (s *Service) pruneCleared(ctx context.Context) (int64, error) {
	const removable = "(" + eventKinds + " AND id<=" + eventsThrough + ") OR " +
		"(" + auditKinds + " AND id<=" + auditThrough + ") OR " +
		"(" + sharedKinds + " AND id<=min(" + eventsThrough + "," + auditThrough + "))"
	const evidenceSeconds = 86400 + maxSourceInterval + 30 + 300
	result, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE id IN (
		SELECT id FROM events WHERE id<=max(`+eventsThrough+`,`+auditThrough+`) AND (`+removable+`)
		AND (at<? OR (kind NOT IN ('auth','scan','model_list') AND NOT (kind='access' AND `+loginSQL+`)))
		AND (kind!='auth' OR NOT EXISTS (SELECT 1 FROM pending_auth a WHERE a.ip=events.ip AND a.source=events.source))
		LIMIT 2000)`, time.Now().Unix()-evidenceSeconds)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
