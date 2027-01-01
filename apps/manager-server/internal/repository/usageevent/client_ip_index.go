package usageevent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"time"
)

const clientIPIndexName = "idx_cpamp_resolved_client_ip_timestamp"

// EnsureClientIPIndex 与筛选共用同一表达式。时间升序配合隐含的行号，倒扫即可满足同毫秒的明细分页。
func (r *repository) EnsureClientIPIndex(ctx context.Context, proxy netip.Addr) error {
	expr := AnalyticsFilter{TrustedProxyIP: proxy}.ClientIPExpression()
	definition := "CREATE INDEX " + clientIPIndexName + " ON usage_events(" + expr + ", timestamp_ms)"
	return replaceClientIPIndex(ctx, r.db, definition)
}

// DropClientIPIndex 供离线切回未注册转发链解析函数的版本前使用。
func DropClientIPIndex(ctx context.Context, db *sql.DB) error {
	return replaceClientIPIndex(ctx, db, "")
}

// 仅在表达式变化时替换索引，空定义表示移除。建索引和统计在同一事务中完成，失败保留原索引。
func replaceClientIPIndex(ctx context.Context, db *sql.DB, definition string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var table, current string
	err = tx.QueryRowContext(ctx, `select tbl_name, sql from sqlite_schema
		where type = 'index' and name = ? collate nocase`, clientIPIndexName).Scan(&table, &current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("inspect client IP index: %w", err)
	}
	if table != "" && table != "usage_events" {
		return fmt.Errorf("index %s belongs to %s", clientIPIndexName, table)
	}
	if current == definition {
		return nil
	}

	start := time.Now()
	if current != "" {
		if _, err := tx.ExecContext(ctx, "DROP INDEX "+clientIPIndexName); err != nil {
			return fmt.Errorf("drop client IP index: %w", err)
		}
	}
	if definition != "" {
		log.Printf("[startup] building client IP index")
		if _, err := tx.ExecContext(ctx, definition); err != nil {
			return fmt.Errorf("create client IP index: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "ANALYZE "+clientIPIndexName); err != nil {
			return fmt.Errorf("analyze client IP index: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if definition != "" {
		log.Printf("[startup] client IP index ready in %s", time.Since(start))
	}
	return nil
}
