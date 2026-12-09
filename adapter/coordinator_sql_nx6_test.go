package adapter

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Zero-dependency strict SQL test driver for SQLCoordinator NX-6 tests
// Supports:
//   - Strict PostgreSQL validation: $1..$N placeholders, zero '?', DDL types
//     (BYTEA/BOOLEAN/BIGINT), pg_advisory_xact_lock($1), FOR SHARE / FOR UPDATE
//     row locking, non-nil BYTEA enforcement, and ReadOnly MVCC snapshot txs
//     that forbid ExecContext / FOR UPDATE / FOR SHARE.
//   - SQLite WAL simulation: DB-level exclusive write lock for write txs, plus
//     lock-free ReadOnly snapshot txs that read committed rows without waiting
//     on the writer lock and forbid ExecContext / UPDATE.
// ---------------------------------------------------------------------------

var nx6CoordPGPlaceholderRe = regexp.MustCompile(`\$(\d+)`)

type nx6CoordSQLDB struct {
	dialect SQLDialect

	mu   sync.Mutex
	cond *sync.Cond
	rows map[string]*fakeSQLRow

	ddlSeen        []string
	schemaLocks    atomic.Int64
	sqliteWrites   atomic.Int64
	pgShareLocks   atomic.Int64
	pgUpdateLocks  atomic.Int64
	readOnlyTxs    atomic.Int64
	readOnlySelect atomic.Int64
	directSelects  atomic.Int64

	sqliteWriter *nx6CoordSQLTx
	pgShared     map[string]map[*nx6CoordSQLTx]bool
	pgExcl       map[string]*nx6CoordSQLTx
	pgAdv        map[int64]*nx6CoordSQLTx
}

func newNX6CoordSQLDB(t *testing.T, dialect SQLDialect) (*nx6CoordSQLDB, *sql.DB, *sql.DB) {
	t.Helper()
	d := &nx6CoordSQLDB{
		dialect:  dialect,
		rows:     make(map[string]*fakeSQLRow),
		pgShared: make(map[string]map[*nx6CoordSQLTx]bool),
		pgExcl:   make(map[string]*nx6CoordSQLTx),
		pgAdv:    make(map[int64]*nx6CoordSQLTx),
	}
	d.cond = sync.NewCond(&d.mu)

	writeDB := sql.OpenDB(&nx6CoordSQLConnector{db: d})
	if dialect == DialectSQLite {
		writeDB.SetMaxOpenConns(1)
	} else {
		writeDB.SetMaxOpenConns(16)
	}
	readDB := sql.OpenDB(&nx6CoordSQLConnector{db: d})
	readDB.SetMaxOpenConns(16)

	t.Cleanup(func() {
		_ = writeDB.Close()
		_ = readDB.Close()
	})
	return d, writeDB, readDB
}

func (d *nx6CoordSQLDB) acquirePGAdv(tx *nx6CoordSQLTx, key int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for d.pgAdv[key] != nil && d.pgAdv[key] != tx {
		d.cond.Wait()
	}
	d.pgAdv[key] = tx
	tx.heldAdv[key] = true
	if key == sqlSchemaAdvisoryLock {
		d.schemaLocks.Add(1)
	}
}

func (d *nx6CoordSQLDB) acquireSQLiteWrite(tx *nx6CoordSQLTx) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sqliteWriter == tx {
		return
	}
	for d.sqliteWriter != nil && d.sqliteWriter != tx {
		d.cond.Wait()
	}
	d.sqliteWriter = tx
	d.sqliteWrites.Add(1)
}

func (d *nx6CoordSQLDB) acquirePGShare(tx *nx6CoordSQLTx, scope string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for d.pgExcl[scope] != nil && d.pgExcl[scope] != tx {
		d.cond.Wait()
	}
	if d.pgShared[scope] == nil {
		d.pgShared[scope] = map[*nx6CoordSQLTx]bool{}
	}
	d.pgShared[scope][tx] = true
	d.pgShareLocks.Add(1)
}

func (d *nx6CoordSQLDB) acquirePGUpdate(tx *nx6CoordSQLTx, scope string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for {
		excl := d.pgExcl[scope]
		if excl != nil && excl != tx {
			d.cond.Wait()
			continue
		}
		otherShared := false
		for holder := range d.pgShared[scope] {
			if holder != tx {
				otherShared = true
				break
			}
		}
		if otherShared {
			d.cond.Wait()
			continue
		}
		d.pgExcl[scope] = tx
		d.pgUpdateLocks.Add(1)
		return
	}
}

func (d *nx6CoordSQLDB) releaseLocks(tx *nx6CoordSQLTx) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sqliteWriter == tx {
		d.sqliteWriter = nil
	}
	for k := range tx.heldAdv {
		if d.pgAdv[k] == tx {
			delete(d.pgAdv, k)
		}
	}
	tx.heldAdv = nil
	for scope, holders := range d.pgShared {
		delete(holders, tx)
		if len(holders) == 0 {
			delete(d.pgShared, scope)
		}
	}
	for scope, holder := range d.pgExcl {
		if holder == tx {
			delete(d.pgExcl, scope)
		}
	}
	d.cond.Broadcast()
}

type nx6CoordSQLConnector struct{ db *nx6CoordSQLDB }

func (c *nx6CoordSQLConnector) Connect(context.Context) (driver.Conn, error) {
	return &nx6CoordSQLConn{db: c.db}, nil
}
func (c *nx6CoordSQLConnector) Driver() driver.Driver { return nil }

type nx6CoordSQLConn struct {
	db *nx6CoordSQLDB
	tx *nx6CoordSQLTx
}

func (c *nx6CoordSQLConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *nx6CoordSQLConn) Close() error {
	if c.tx != nil {
		_ = c.tx.Rollback()
	}
	return nil
}
func (c *nx6CoordSQLConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *nx6CoordSQLConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.tx != nil {
		return nil, errors.New("nx6_coord_sql: nested tx")
	}
	tx := &nx6CoordSQLTx{
		conn:     c,
		readOnly: opts.ReadOnly,
		staged:   make(map[string]*fakeSQLRow),
		heldAdv:  make(map[int64]bool),
	}
	if opts.ReadOnly {
		c.db.mu.Lock()
		tx.snapRows = make(map[string]*fakeSQLRow, len(c.db.rows))
		for k, v := range c.db.rows {
			cp := *v
			cp.tokenSHA256 = append([]byte(nil), v.tokenSHA256...)
			cp.sealedToken = append([]byte(nil), v.sealedToken...)
			tx.snapRows[k] = &cp
		}
		c.db.mu.Unlock()
		c.db.readOnlyTxs.Add(1)
	}
	c.tx = tx
	return tx, nil
}

type nx6CoordSQLTx struct {
	conn     *nx6CoordSQLConn
	readOnly bool
	snapRows map[string]*fakeSQLRow
	staged   map[string]*fakeSQLRow
	heldAdv  map[int64]bool
	done     bool
}

func (t *nx6CoordSQLTx) Commit() error {
	if t.done {
		return errors.New("nx6_coord_sql: already finished")
	}
	t.done = true
	db := t.conn.db
	if !t.readOnly {
		db.mu.Lock()
		for k, v := range t.staged {
			cp := *v
			cp.tokenSHA256 = append([]byte(nil), v.tokenSHA256...)
			cp.sealedToken = append([]byte(nil), v.sealedToken...)
			db.rows[k] = &cp
		}
		db.mu.Unlock()
	}
	t.conn.tx = nil
	db.releaseLocks(t)
	return nil
}

func (t *nx6CoordSQLTx) Rollback() error {
	if t.done {
		return nil
	}
	t.done = true
	t.conn.tx = nil
	t.conn.db.releaseLocks(t)
	return nil
}

func nx6CoordValidatePlaceholders(dialect SQLDialect, query string, argCount int) error {
	norm := strings.Join(strings.Fields(strings.TrimSpace(query)), " ")
	switch dialect {
	case DialectPostgres:
		if strings.Contains(norm, "?") {
			return fmt.Errorf("nx6_coord_sql(postgres): unexpected '?' in %q", norm)
		}
		matches := nx6CoordPGPlaceholderRe.FindAllStringSubmatch(norm, -1)
		seen := make(map[int]bool, len(matches))
		maxIdx := 0
		for _, m := range matches {
			idx, err := strconv.Atoi(m[1])
			if err != nil || idx < 1 {
				return fmt.Errorf("nx6_coord_sql(postgres): invalid placeholder %q", m[0])
			}
			seen[idx] = true
			if idx > maxIdx {
				maxIdx = idx
			}
		}
		if maxIdx != argCount {
			return fmt.Errorf("nx6_coord_sql(postgres): max placeholder $%d != arg count %d in %q", maxIdx, argCount, norm)
		}
		for i := 1; i <= maxIdx; i++ {
			if !seen[i] {
				return fmt.Errorf("nx6_coord_sql(postgres): missing placeholder $%d in %q", i, norm)
			}
		}
	case DialectSQLite:
		if nx6CoordPGPlaceholderRe.MatchString(norm) {
			return fmt.Errorf("nx6_coord_sql(sqlite): unexpected $N placeholder in %q", norm)
		}
		if strings.Count(norm, "?") != argCount {
			return fmt.Errorf("nx6_coord_sql(sqlite): '?' count != arg count %d in %q", argCount, norm)
		}
	}
	return nil
}

func (c *nx6CoordSQLConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.tx != nil && c.tx.readOnly {
		return nil, fmt.Errorf("nx6_coord_sql: ExecContext forbidden inside ReadOnly tx: %q", strings.TrimSpace(query))
	}
	if err := nx6CoordValidatePlaceholders(c.db.dialect, query, len(args)); err != nil {
		return nil, err
	}
	norm := strings.Join(strings.Fields(strings.TrimSpace(query)), " ")

	switch {
	case strings.HasPrefix(norm, "SELECT pg_advisory_xact_lock"):
		if c.db.dialect != DialectPostgres {
			return nil, errors.New("nx6_coord_sql: pg_advisory_xact_lock only valid on postgres")
		}
		if c.tx == nil {
			return nil, errors.New("nx6_coord_sql: pg_advisory_xact_lock requires tx")
		}
		key, ok := args[0].Value.(int64)
		if !ok {
			return nil, fmt.Errorf("nx6_coord_sql: expected int64 advisory lock key, got %T", args[0].Value)
		}
		c.db.acquirePGAdv(c.tx, key)
		return driver.RowsAffected(0), nil

	case strings.HasPrefix(norm, "CREATE TABLE IF NOT EXISTS nex_fence_leases"):
		if c.db.dialect == DialectPostgres {
			if c.tx == nil || !c.tx.heldAdv[sqlSchemaAdvisoryLock] {
				return nil, errors.New("nx6_coord_sql(postgres): CREATE TABLE missing schema advisory lock")
			}
			for _, want := range []string{"scope TEXT PRIMARY KEY", "generation BIGINT NOT NULL", "token_sha256 BYTEA NOT NULL", "sealed_token BYTEA NOT NULL", "checkpoint_set BOOLEAN NOT NULL", "fence_proof BOOLEAN NOT NULL"} {
				if !strings.Contains(norm, want) {
					return nil, fmt.Errorf("nx6_coord_sql(postgres): DDL missing %q in %q", want, norm)
				}
			}
			if strings.Contains(norm, "BLOB") {
				return nil, fmt.Errorf("nx6_coord_sql(postgres): unexpected BLOB in %q", norm)
			}
		} else {
			if !strings.Contains(norm, "BLOB NOT NULL") || strings.Contains(norm, "BYTEA") {
				return nil, fmt.Errorf("nx6_coord_sql(sqlite): unexpected DDL %q", norm)
			}
		}
		c.db.mu.Lock()
		c.db.ddlSeen = append(c.db.ddlSeen, norm)
		c.db.mu.Unlock()
		return driver.RowsAffected(0), nil

	case strings.HasPrefix(norm, "INSERT INTO nex_fence_leases"):
		if c.db.dialect == DialectSQLite && c.tx != nil {
			c.db.acquireSQLiteWrite(c.tx)
		}
		if c.db.dialect == DialectPostgres {
			if b, ok := args[3].Value.([]byte); !ok || b == nil {
				return nil, errors.New("nx6_coord_sql(postgres): nil token_sha256 violates BYTEA NOT NULL")
			}
			if b, ok := args[4].Value.([]byte); !ok || b == nil {
				return nil, errors.New("nx6_coord_sql(postgres): nil sealed_token violates BYTEA NOT NULL")
			}
		}
		scope := args[0].Value.(string)
		row := &fakeSQLRow{
			scope:       scope,
			version:     toInt64(args[1].Value),
			state:       args[2].Value.(string),
			tokenSHA256: toBytes(args[3].Value),
			sealedToken: toBytes(args[4].Value),
			admission:   args[5].Value.(string),
		}
		c.db.mu.Lock()
		_, exists := c.db.rows[scope]
		if c.tx != nil {
			if _, ok := c.tx.staged[scope]; ok {
				exists = true
			}
		}
		if !exists {
			if c.tx != nil {
				c.tx.staged[scope] = row
			} else {
				c.db.rows[scope] = row
			}
		}
		c.db.mu.Unlock()
		return driver.RowsAffected(1), nil

	case strings.HasPrefix(norm, "UPDATE nex_fence_leases SET version = version"):
		if c.db.dialect != DialectSQLite {
			return nil, errors.New("nx6_coord_sql: SQLite lock-upgrade UPDATE issued on postgres")
		}
		if c.tx != nil {
			c.db.acquireSQLiteWrite(c.tx)
		}
		return driver.RowsAffected(1), nil

	case strings.HasPrefix(norm, "UPDATE nex_fence_leases"):
		if c.db.dialect == DialectSQLite && c.tx != nil {
			c.db.acquireSQLiteWrite(c.tx)
		}
		if c.db.dialect == DialectPostgres {
			if b, ok := args[4].Value.([]byte); !ok || b == nil {
				return nil, errors.New("nx6_coord_sql(postgres): nil token_sha256 on UPDATE violates BYTEA NOT NULL")
			}
			if b, ok := args[5].Value.([]byte); !ok || b == nil {
				return nil, errors.New("nx6_coord_sql(postgres): nil sealed_token on UPDATE violates BYTEA NOT NULL")
			}
		}
		scope := args[11].Value.(string)
		c.db.mu.Lock()
		_, exists := c.db.rows[scope]
		if c.tx != nil {
			if _, ok := c.tx.staged[scope]; ok {
				exists = true
			}
		}
		if !exists {
			c.db.mu.Unlock()
			return driver.RowsAffected(0), nil
		}
		row := &fakeSQLRow{
			scope:          scope,
			version:        toInt64(args[0].Value),
			state:          args[1].Value.(string),
			generation:     toInt64(args[2].Value),
			ownerID:        args[3].Value.(string),
			tokenSHA256:    toBytes(args[4].Value),
			sealedToken:    toBytes(args[5].Value),
			admission:      args[6].Value.(string),
			checkpointSet:  toBool(args[7].Value),
			checkpointGen:  toInt64(args[8].Value),
			checkpointHead: args[9].Value.(string),
			fenceProof:     toBool(args[10].Value),
		}
		if c.tx != nil {
			c.tx.staged[scope] = row
		} else {
			c.db.rows[scope] = row
		}
		c.db.mu.Unlock()
		return driver.RowsAffected(1), nil

	default:
		return nil, fmt.Errorf("nx6_coord_sql: unexpected Exec %q", norm)
	}
}

func (c *nx6CoordSQLConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := nx6CoordValidatePlaceholders(c.db.dialect, query, len(args)); err != nil {
		return nil, err
	}
	norm := strings.Join(strings.Fields(strings.TrimSpace(query)), " ")
	if !strings.HasPrefix(norm, "SELECT version, state") {
		return nil, fmt.Errorf("nx6_coord_sql: unexpected Query %q", norm)
	}
	scope := args[0].Value.(string)

	if c.tx != nil && c.tx.readOnly {
		// Postgres forbids FOR UPDATE and hot standby forbids FOR SHARE inside READ ONLY txs.
		if strings.HasSuffix(norm, "FOR UPDATE") || strings.HasSuffix(norm, "FOR SHARE") {
			return nil, fmt.Errorf("nx6_coord_sql: locking clause forbidden inside ReadOnly tx: %q", norm)
		}
		c.db.readOnlySelect.Add(1)
		row := c.tx.snapRows[scope]
		var cp *fakeSQLRow
		if row != nil {
			v := *row
			v.tokenSHA256 = append([]byte(nil), row.tokenSHA256...)
			v.sealedToken = append([]byte(nil), row.sealedToken...)
			cp = &v
		}
		return &fakeSQLRows{dialect: c.db.dialect, row: cp}, nil
	}

	if c.tx == nil {
		c.db.directSelects.Add(1)
	} else if c.db.dialect == DialectPostgres {
		if strings.HasSuffix(norm, "FOR UPDATE") {
			c.db.acquirePGUpdate(c.tx, scope)
		} else if strings.HasSuffix(norm, "FOR SHARE") {
			c.db.acquirePGShare(c.tx, scope)
		}
	}

	c.db.mu.Lock()
	var row *fakeSQLRow
	if c.tx != nil {
		row = c.tx.staged[scope]
	}
	if row == nil {
		row = c.db.rows[scope]
	}
	var cp *fakeSQLRow
	if row != nil {
		v := *row
		v.tokenSHA256 = append([]byte(nil), row.tokenSHA256...)
		v.sealedToken = append([]byte(nil), row.sealedToken...)
		cp = &v
	}
	c.db.mu.Unlock()
	return &fakeSQLRows{dialect: c.db.dialect, row: cp}, nil
}

type nx6TestSealer struct {
	mu     sync.Mutex
	sealed []uint64
}

func (s *nx6TestSealer) SealFenceEpoch(_ context.Context, _ string, generation uint64) error {
	s.mu.Lock()
	s.sealed = append(s.sealed, generation)
	s.mu.Unlock()
	return nil
}

// ---------------------------------------------------------------------------
// 1. Strict PostgreSQL audit for SQLCoordinator (DDL, locks, $1..$12, ReadOnly)
// ---------------------------------------------------------------------------

func TestNX6CoordinatorPostgresStrictAudit(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	key := testKey(t)

	backing, writeDB, readDB := newNX6CoordSQLDB(t, DialectPostgres)

	// Fail-closed validation checks.
	if _, err := OpenSQLCoordinatorWithReadDB(canceledCtx, writeDB, readDB, DialectPostgres, "scope-cancel", key); err == nil {
		t.Fatal("expected error for canceled ctx")
	}
	if _, err := OpenSQLCoordinatorWithReadDB(ctx, nil, readDB, DialectPostgres, "scope-nildb", key); !errors.Is(err, ErrItem) {
		t.Fatalf("expected ErrItem for nil writeDB, got %v", err)
	}
	if _, err := OpenSQLCoordinatorWithReadDB(ctx, writeDB, readDB, "mysql", "scope-bad", key); !errors.Is(err, ErrItem) {
		t.Fatalf("expected ErrItem for unsupported dialect, got %v", err)
	}

	coord, err := OpenSQLCoordinatorWithReadDB(ctx, writeDB, readDB, DialectPostgres, "nx6-pg-scope", key)
	if err != nil {
		t.Fatalf("OpenSQLCoordinatorWithReadDB(postgres): %v", err)
	}
	if backing.schemaLocks.Load() != 1 {
		t.Fatalf("expected 1 pg schema advisory lock, got %d", backing.schemaLocks.Load())
	}

	// DisableFenceProof on unissued genesis row must not violate Postgres BYTEA NOT NULL!
	if err := coord.DisableFenceProof(); err != nil {
		t.Fatalf("DisableFenceProof on unissued genesis row failed: %v", err)
	}

	// ReadOnly queries on unissued scope must use readDB ReadOnly tx without FOR SHARE/FOR UPDATE.
	if adm := coord.Admission(); adm != coordAdmissionStopped {
		t.Fatalf("unissued Admission=%q want %q", adm, coordAdmissionStopped)
	}
	if _, err := coord.Current(); !errors.Is(err, ErrFenced) {
		t.Fatalf("unissued Current=%v want ErrFenced", err)
	}
	if _, err := coord.Historical(); !errors.Is(err, ErrFenced) {
		t.Fatalf("unissued Historical=%v want ErrFenced", err)
	}
	if err := coord.ReadyForHandoff(); !errors.Is(err, ErrActivation) {
		t.Fatalf("unissued ReadyForHandoff=%v want ErrActivation", err)
	}
	if backing.readOnlyTxs.Load() < 4 || backing.readOnlySelect.Load() < 4 {
		t.Fatalf("expected >=4 readOnly txs & selects, got txs=%d sels=%d", backing.readOnlyTxs.Load(), backing.readOnlySelect.Load())
	}
	if backing.directSelects.Load() != 0 {
		t.Fatalf("expected 0 directSelects when readDB != nil, got %d", backing.directSelects.Load())
	}

	// Issue -> Current/Admission -> RecordCheckpoint -> Authorize (FOR SHARE) -> StopAdmission -> Resume -> StopAndFence (with sealer) -> Historical/ReadyForHandoff -> Activate.
	sealer := &nx6TestSealer{}
	coord.SetEpochSealer(sealer)

	f1, err := coord.Issue("owner-1")
	if err != nil || f1.Generation != 1 {
		t.Fatalf("Issue: f=%+v err=%v", f1, err)
	}
	cur, err := coord.Current()
	if err != nil || !FencesEqual(cur, f1) {
		t.Fatalf("Current via readDB: cur=%+v err=%v", cur, err)
	}
	if adm := coord.Admission(); adm != coordAdmissionOpen {
		t.Fatalf("Admission via readDB=%q want open", adm)
	}
	if err := coord.RecordCheckpoint("head-pg-1"); err != nil {
		t.Fatalf("RecordCheckpoint: %v", err)
	}
	if err := coord.Authorize(f1, func() error { return nil }); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if backing.pgShareLocks.Load() < 1 {
		t.Fatalf("expected Postgres FOR SHARE lock on Authorize, got %d", backing.pgShareLocks.Load())
	}
	if err := coord.StopAdmission(); err != nil {
		t.Fatalf("StopAdmission: %v", err)
	}
	if adm := coord.Admission(); adm != coordAdmissionStopped {
		t.Fatalf("Admission after StopAdmission=%q want stopped", adm)
	}
	if err := coord.Resume(); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	fenced, err := coord.StopAndFence("owner-1")
	if err != nil || !FencesEqual(fenced, f1) {
		t.Fatalf("StopAndFence: fenced=%+v err=%v", fenced, err)
	}
	hist, err := coord.Historical()
	if err != nil || !FencesEqual(hist, f1) {
		t.Fatalf("Historical via readDB: hist=%+v err=%v", hist, err)
	}
	if err := coord.ReadyForHandoff(); err != nil {
		t.Fatalf("ReadyForHandoff via readDB: %v", err)
	}
	f2, err := coord.Activate("owner-2", "head-pg-1")
	if err != nil || f2.Generation != 2 {
		t.Fatalf("Activate: f2=%+v err=%v", f2, err)
	}
	if backing.pgUpdateLocks.Load() < 6 {
		t.Fatalf("expected >=6 Postgres FOR UPDATE write locks, got %d", backing.pgUpdateLocks.Load())
	}
	if backing.directSelects.Load() != 0 {
		t.Fatalf("expected 0 directSelects throughout readDB lifecycle, got %d", backing.directSelects.Load())
	}
}

// ---------------------------------------------------------------------------
// 2. Lock-free SQLite readDB bypasses c.sqliteMu.Lock() & SQLite write lock
// ---------------------------------------------------------------------------

func TestNX6CoordinatorSQLiteLockFreeReadDBBypassesWriterMutex(t *testing.T) {
	ctx := context.Background()
	key := testKey(t)

	backing, writeDB, readDB := newNX6CoordSQLDB(t, DialectSQLite)
	coord, err := OpenSQLCoordinatorWithReadDB(ctx, writeDB, readDB, DialectSQLite, "nx6-sqlite-coord", key)
	if err != nil {
		t.Fatalf("OpenSQLCoordinatorWithReadDB(sqlite): %v", err)
	}
	f1, err := coord.Issue("owner-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := coord.RecordCheckpoint("head-wal-1"); err != nil {
		t.Fatal(err)
	}

	// Hold BOTH c.sqliteMu.Lock() AND SQLite DB-level write lock inside Authorize callback!
	holding := make(chan struct{})
	release := make(chan struct{})
	authDone := make(chan error, 1)
	go func() {
		authDone <- coord.Authorize(f1, func() error {
			close(holding)
			<-release
			return nil
		})
	}()
	<-holding

	// Confirm a writer (StopAndFence) STILL blocks while Authorize holds c.sqliteMu + write lock.
	stopDone := make(chan error, 1)
	go func() {
		_, err := coord.StopAndFence("owner-a")
		stopDone <- err
	}()
	select {
	case err := <-stopDone:
		close(release)
		t.Fatalf("StopAndFence bypassed active Authorize write lock (err=%v)", err)
	case <-time.After(40 * time.Millisecond):
	}

	writesBefore := backing.sqliteWrites.Load()
	roTxsBefore := backing.readOnlyTxs.Load()
	roSelBefore := backing.readOnlySelect.Load()

	// Fire 16 concurrent readers hitting Current, Admission, Historical, ReadyForHandoff!
	const readers = 16
	readErrs := make(chan error, readers)
	var wg sync.WaitGroup
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cur, err := coord.Current()
			if err != nil || !FencesEqual(cur, f1) {
				readErrs <- fmt.Errorf("reader %d Current: cur=%+v err=%v", idx, cur, err)
				return
			}
			if adm := coord.Admission(); adm != coordAdmissionOpen {
				readErrs <- fmt.Errorf("reader %d Admission=%q want open", idx, adm)
				return
			}
			if _, err := coord.Historical(); !errors.Is(err, ErrFenced) {
				readErrs <- fmt.Errorf("reader %d Historical=%v want ErrFenced", idx, err)
				return
			}
			if err := coord.ReadyForHandoff(); !errors.Is(err, ErrActivation) {
				readErrs <- fmt.Errorf("reader %d ReadyForHandoff=%v want ErrActivation", idx, err)
				return
			}
			readErrs <- nil
		}(i)
	}

	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	select {
	case <-doneCh:
	case <-time.After(15 * time.Second):
		close(release)
		t.Fatal("SQLCoordinator readDB readers blocked while Authorize held c.sqliteMu.Lock()")
	}
	close(readErrs)
	for err := range readErrs {
		if err != nil {
			close(release)
			t.Fatal(err)
		}
	}

	// Zero SQLite write locks issued by readers; all 4*16 reads executed inside ReadOnly txs.
	if backing.sqliteWrites.Load() != writesBefore {
		close(release)
		t.Fatalf("SQLite readDB reads acquired write locks: before=%d after=%d", writesBefore, backing.sqliteWrites.Load())
	}
	if backing.readOnlyTxs.Load()-roTxsBefore != int64(readers*4) {
		close(release)
		t.Fatalf("expected %d ReadOnly txs, got %d", readers*4, backing.readOnlyTxs.Load()-roTxsBefore)
	}
	if backing.readOnlySelect.Load()-roSelBefore != int64(readers*4) {
		close(release)
		t.Fatalf("expected %d ReadOnly selects, got %d", readers*4, backing.readOnlySelect.Load()-roSelBefore)
	}

	// Release Authorize; StopAndFence must complete and readDB must immediately observe fenced state.
	close(release)
	if err := <-authDone; err != nil {
		t.Fatalf("Authorize failed: %v", err)
	}
	if err := <-stopDone; err != nil {
		t.Fatalf("StopAndFence failed: %v", err)
	}

	if _, err := coord.Current(); !errors.Is(err, ErrFenced) {
		t.Fatalf("post-fence Current=%v want ErrFenced", err)
	}
	hist, err := coord.Historical()
	if err != nil || !FencesEqual(hist, f1) {
		t.Fatalf("post-fence Historical=%+v err=%v", hist, err)
	}
	if err := coord.ReadyForHandoff(); err != nil {
		t.Fatalf("post-fence ReadyForHandoff=%v want nil", err)
	}
	if adm := coord.Admission(); adm != coordAdmissionStopped {
		t.Fatalf("post-fence Admission=%q want stopped", adm)
	}
}

// ---------------------------------------------------------------------------
// 3. Concurrent read/write + SetReadDB toggle -race stress + AEAD tamper check
// ---------------------------------------------------------------------------

func TestNX6CoordinatorReadDBToggleAndRaceStress(t *testing.T) {
	var nilCoord *SQLCoordinator
	nilCoord.SetReadDB(nil)

	ctx := context.Background()
	for _, dialect := range []SQLDialect{DialectPostgres, DialectSQLite} {
		t.Run(string(dialect), func(t *testing.T) {
			key := testKey(t)
			backing, writeDB, readDB := newNX6CoordSQLDB(t, dialect)

			coord, err := OpenSQLCoordinatorWithReadDB(ctx, writeDB, readDB, dialect, "nx6-race-"+string(dialect), key)
			if err != nil {
				t.Fatal(err)
			}
			f1, err := coord.Issue("owner-1")
			if err != nil {
				t.Fatal(err)
			}

			stop := make(chan struct{})
			errs := make(chan error, 32)
			var wg sync.WaitGroup

			// 10 concurrent readers across Current/Historical/Admission/ReadyForHandoff.
			for r := 0; r < 10; r++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						if _, err := coord.Current(); err != nil && !errors.Is(err, ErrFenced) {
							errs <- fmt.Errorf("reader %d Current: %w", idx, err)
							return
						}
						if _, err := coord.Historical(); err != nil && !errors.Is(err, ErrFenced) {
							errs <- fmt.Errorf("reader %d Historical: %w", idx, err)
							return
						}
						adm := coord.Admission()
						if adm != coordAdmissionOpen && adm != coordAdmissionStopped {
							errs <- fmt.Errorf("reader %d bad admission %q", idx, adm)
							return
						}
						if err := coord.ReadyForHandoff(); err != nil && !errors.Is(err, ErrActivation) {
							errs <- fmt.Errorf("reader %d ReadyForHandoff: %w", idx, err)
							return
						}
					}
				}(r)
			}

			// Concurrent SetReadDB toggler exercising atomic.Pointer under -race.
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 20; i++ {
					if i%2 == 0 {
						coord.SetReadDB(nil)
					} else {
						coord.SetReadDB(readDB)
					}
					time.Sleep(time.Millisecond)
				}
				coord.SetReadDB(readDB)
			}()

			// Writer cycling checkpoint + stop/resume + fence + activate across generations.
			curFence := f1
			for gen := 1; gen <= 4; gen++ {
				head := fmt.Sprintf("head-gen-%d", gen)
				if err := coord.RecordCheckpoint(head); err != nil {
					t.Fatalf("gen %d RecordCheckpoint: %v", gen, err)
				}
				if err := coord.Authorize(curFence, func() error { return nil }); err != nil {
					t.Fatalf("gen %d Authorize: %v", gen, err)
				}
				if err := coord.StopAdmission(); err != nil {
					t.Fatalf("gen %d StopAdmission: %v", gen, err)
				}
				if err := coord.Resume(); err != nil {
					t.Fatalf("gen %d Resume: %v", gen, err)
				}
				if _, err := coord.StopAndFence(curFence.Owner); err != nil {
					t.Fatalf("gen %d StopAndFence: %v", gen, err)
				}
				nextFence, err := coord.Activate(fmt.Sprintf("owner-%d", gen+1), head)
				if err != nil || nextFence.Generation != uint64(gen+1) {
					t.Fatalf("gen %d Activate: next=%+v err=%v", gen, nextFence, err)
				}
				curFence = nextFence
			}

			close(stop)
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Fatal(err)
				}
			}

			// Verify fallback when readDB == nil routes to selectRowDB (directSelects increases).
			coord.SetReadDB(nil)
			directBefore := backing.directSelects.Load()
			cur, err := coord.Current()
			if err != nil || !FencesEqual(cur, curFence) {
				t.Fatalf("Current with readDB=nil: cur=%+v err=%v", cur, err)
			}
			if backing.directSelects.Load() != directBefore+1 {
				t.Fatalf("expected +1 directSelect when readDB==nil, before=%d after=%d", directBefore, backing.directSelects.Load())
			}

			// Verify AEAD tamper detection still fails closed on lock-free readDB path!
			coord.SetReadDB(readDB)
			backing.mu.Lock()
			row := backing.rows["nx6-race-"+string(dialect)]
			origSealed := append([]byte(nil), row.sealedToken...)
			row.sealedToken[len(row.sealedToken)-1] ^= 0xff
			backing.mu.Unlock()

			if _, err := coord.Current(); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("tampered row on readDB Current=%v want ErrCorrupt", err)
			}
			if adm := coord.Admission(); adm != coordAdmissionStopped {
				t.Fatalf("tampered row on readDB Admission=%q want stopped", adm)
			}
			if err := coord.ReadyForHandoff(); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("tampered row on readDB ReadyForHandoff=%v want ErrCorrupt", err)
			}

			backing.mu.Lock()
			backing.rows["nx6-race-"+string(dialect)].sealedToken = origSealed
			backing.mu.Unlock()
		})
	}
}
