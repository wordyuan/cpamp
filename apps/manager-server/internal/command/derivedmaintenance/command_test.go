package derivedmaintenance

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/processlock"
	"github.com/seakee/cpa-manager-plus/apps/manager-server/internal/store"
)

func TestRunFinalizesPairedAndOrphanMonitoringFTSJobs(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "usage.sqlite")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open cleanup fixture: %v", err)
	}
	for _, statement := range []string{
		`create table usage_monitoring_event_projection_v1_legacy_g000001 (
			event_id integer primary key, search_text text not null
		)`,
		`create virtual table usage_monitoring_event_search_v1_legacy_g000001 using fts5(
			search_text,
			content = 'usage_monitoring_event_projection_v1_legacy_g000001',
			content_rowid = 'event_id', columnsize = 0, detail = 'none', tokenize = 'trigram'
		)`,
		`insert into usage_monitoring_event_projection_v1_legacy_g000001 values (1, 'first searchable row'), (2, 'second searchable row')`,
		`insert into usage_monitoring_event_search_v1_legacy_g000001(rowid, search_text)
			select event_id, search_text from usage_monitoring_event_projection_v1_legacy_g000001`,
		`insert into usage_derived_cleanup_jobs (
			generation, kind, status, projection_table, fts_table,
			processed_rows, created_at_ms, updated_at_ms
		) values (1, 'monitoring_fts', 'online_cleanup',
			'usage_monitoring_event_projection_v1_legacy_g000001',
			'usage_monitoring_event_search_v1_legacy_g000001', 0, 1, 1)`,
		`create virtual table usage_monitoring_event_search_v1_legacy_g000002 using fts5(search_text)`,
		`insert into usage_derived_cleanup_jobs (
			generation, kind, status, projection_table, fts_table,
			processed_rows, created_at_ms, updated_at_ms
		) values (2, 'monitoring_fts', 'offline_required', null,
			'usage_monitoring_event_search_v1_legacy_g000002', 0, 1, 1)`,
	} {
		if _, err := db.Exec(statement); err != nil {
			_ = db.Close()
			t.Fatalf("prepare cleanup fixture: %v", err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close cleanup fixture: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"--db-path", dbPath}, &stdout, &stderr); err != nil {
		t.Fatalf("run derived cleanup: %v stderr=%s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "jobs=2") || !strings.Contains(stdout.String(), "processed_rows=2") {
		t.Fatalf("cleanup output = %q", stdout.String())
	}
	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("reopen cleanup database: %v", err)
	}
	defer db.Close()
	var completed, retained int
	if err := db.QueryRow(`select count(*) from usage_derived_cleanup_jobs where status = 'completed'`).Scan(&completed); err != nil {
		t.Fatalf("count completed jobs: %v", err)
	}
	if err := db.QueryRow(`select count(*) from sqlite_master where type = 'table' and name in (
		'usage_monitoring_event_projection_v1_legacy_g000001',
		'usage_monitoring_event_search_v1_legacy_g000001',
		'usage_monitoring_event_search_v1_legacy_g000002'
	)`).Scan(&retained); err != nil {
		t.Fatalf("count retained cleanup tables: %v", err)
	}
	if completed != 2 || retained != 0 {
		t.Fatalf("cleanup state = completed:%d retained:%d", completed, retained)
	}
}

func TestCleanupDerivedCommandDropClientIPIndex(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "usage.sqlite")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UsageEvents.EnsureClientIPIndex(ctx, netip.MustParseAddr("172.22.0.1")); err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`create index keep_ip on usage_events(client_ip)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`insert into usage_events(event_hash, timestamp_ms, timestamp, model, created_at_ms, client_ip, x_forwarded_for)
		values (printf('%064x', 1), 1, 't', 'm', 1, '172.22.0.1', '203.0.113.1')`); err != nil {
		t.Fatal(err)
	}
	args := []string{"--db-path", path, "--drop-client-ip-index"}
	var stdout, stderr bytes.Buffer
	lock, err := processlock.Acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	err = Run(ctx, args, &stdout, &stderr)
	if closeErr := lock.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if !errors.Is(err, processlock.ErrLocked) {
		t.Fatalf("locked cleanup = %v", err)
	}
	checkDatabase := func(want int) {
		t.Helper()
		var indexes, retained, events int
		if err := db.QueryRow(`select
			(select count(*) from sqlite_schema where type='index' and sql like '%cpamp_last_forwarded_ip%'),
			(select count(*) from sqlite_schema where name='keep_ip'),
			(select count(*) from usage_events where client_ip='172.22.0.1' and x_forwarded_for='203.0.113.1')`).
			Scan(&indexes, &retained, &events); err != nil {
			t.Fatal(err)
		}
		if indexes != want || retained != 1 || events != 1 {
			t.Fatalf("IP indexes = %d (want %d), retained = %d, events = %d", indexes, want, retained, events)
		}
	}
	checkDatabase(1)
	for range 2 {
		if err := Run(ctx, args, &stdout, &stderr); err != nil {
			t.Fatal(err)
		}
		checkDatabase(0)
	}
}

func TestRunRejectsMissingDatabase(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := Run(context.Background(), []string{"--db-path", filepath.Join(t.TempDir(), "missing.sqlite")}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "SQLite database not found") {
		t.Fatalf("error = %v", err)
	}
}

func TestRunIsIdempotentAndLeavesMaintenanceStatusClean(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "usage.sqlite")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	var firstStdout, firstStderr bytes.Buffer
	if err := Run(context.Background(), []string{"--db-path", dbPath}, &firstStdout, &firstStderr); err != nil {
		t.Fatalf("run initial derived cleanup: %v stderr=%s", err, firstStderr.String())
	}
	if !strings.Contains(firstStdout.String(), "Derived cleanup completed:") {
		t.Fatalf("initial cleanup output = %q", firstStdout.String())
	}

	var secondStdout, secondStderr bytes.Buffer
	if err := Run(context.Background(), []string{"--db-path", dbPath}, &secondStdout, &secondStderr); err != nil {
		t.Fatalf("run repeated derived cleanup: %v stderr=%s", err, secondStderr.String())
	}
	if strings.TrimSpace(secondStdout.String()) != "No pending derived cleanup jobs." {
		t.Fatalf("repeated cleanup output = %q", secondStdout.String())
	}

	st, err = store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st.Close()
	status, err := st.DerivedMaintenanceStatus(context.Background())
	if err != nil {
		t.Fatalf("read maintenance status: %v", err)
	}
	if status.Required || status.PerformanceDegraded || status.DeferredIndexes != 0 || status.OfflineJobs != 0 {
		t.Fatalf("maintenance status after repeated cleanup = %+v", status)
	}
}

func TestRunRejectsActiveManagerBeforeMutatingCleanupState(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "usage.sqlite")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open cleanup fixture: %v", err)
	}
	for _, statement := range []string{
		`create virtual table usage_monitoring_event_search_v1_legacy_g000099 using fts5(search_text)`,
		`insert into usage_derived_cleanup_jobs (
			generation, kind, status, projection_table, fts_table,
			processed_rows, created_at_ms, updated_at_ms
		) values (99, 'monitoring_fts', 'offline_required', null,
			'usage_monitoring_event_search_v1_legacy_g000099', 0, 1, 1)`,
	} {
		if _, err := db.Exec(statement); err != nil {
			_ = db.Close()
			t.Fatalf("prepare locked cleanup fixture: %v", err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close cleanup fixture: %v", err)
	}

	databaseLock, err := processlock.Acquire(dbPath)
	if err != nil {
		t.Fatalf("hold manager process lock: %v", err)
	}
	defer databaseLock.Close()
	var stdout, stderr bytes.Buffer
	err = Run(context.Background(), []string{"--db-path", dbPath}, &stdout, &stderr)
	if !errors.Is(err, processlock.ErrLocked) || !strings.Contains(err.Error(), "stop Manager Server") {
		t.Fatalf("locked cleanup error = %v", err)
	}

	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("reopen locked cleanup fixture: %v", err)
	}
	defer db.Close()
	var status string
	if err := db.QueryRow(`select status from usage_derived_cleanup_jobs where generation = 99`).Scan(&status); err != nil {
		t.Fatalf("read locked cleanup state: %v", err)
	}
	if status != "offline_required" {
		t.Fatalf("locked cleanup status = %q, want offline_required", status)
	}
	var tableCount int
	if err := db.QueryRow(`select count(*) from sqlite_master where type = 'table'
		and name = 'usage_monitoring_event_search_v1_legacy_g000099'`).Scan(&tableCount); err != nil {
		t.Fatalf("inspect locked cleanup table: %v", err)
	}
	if tableCount != 1 {
		t.Fatalf("locked cleanup table count = %d, want 1", tableCount)
	}
}
