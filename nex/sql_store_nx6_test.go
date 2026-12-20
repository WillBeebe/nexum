package nex

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Zero-dependency strict PostgreSQL audit sql/driver harness for NX-6
// Verifies:
//   - exact $1..$N sequential placeholders (zero '?' placeholders)
//   - PostgreSQL DDL (BYTEA, BIGINT, TEXT, composite PK; zero BLOB/SQLite tables)
//   - pg_advisory_xact_lock($1) with int64 keys on schema init and writes
//   - non-nil BYTEA payloads on UPSERT (BYTEA NOT NULL safety)
//   - BeginTx(ctx, &sql.TxOptions{ReadOnly: true}) MVCC snapshots with zero Exec
//   - zero non-transactional queries
// ---------------------------------------------------------------------------

var nx6PGPlaceholderRe = regexp.MustCompile(`\$(\d+)`)

type nx6PGStrictDB struct {
	mu           sync.Mutex
	schemaReady  bool
	ddlSeen      []string
	queriesSeen  []string
	execsSeen    []string
	rows         map[memRowKey]memCheckpointRow
	lockMu       sync.Mutex
	advisory     map[int64]chan struct{}
	advisoryOwn  map[int64]*nx6PGStrictTx
	schemaLocks  atomic.Int64
	rowLocks     atomic.Int64
	readOnlyTxs  atomic.Int64
	readOnlySels atomic.Int64
	writeTxs     atomic.Int64
	nonTxOps     atomic.Int64
}

func newNX6PGStrictDB(t *testing.T) (*nx6PGStrictDB, *sql.DB, *sql.DB) {
	t.Helper()
	b := &nx6PGStrictDB{
		rows:        make(map[memRowKey]memCheckpointRow),
		advisory:    make(map[int64]chan struct{}),
		advisoryOwn: make(map[int64]*nx6PGStrictTx),
	}
	writeDB := sql.OpenDB(&nx6PGStrictConnector{db: b})
	writeDB.SetMaxOpenConns(16)
	readDB := sql.OpenDB(&nx6PGStrictConnector{db: b})
	readDB.SetMaxOpenConns(16)
	t.Cleanup(func() {
		_ = writeDB.Close()
		_ = readDB.Close()
	})
	return b, writeDB, readDB
}

func (b *nx6PGStrictDB) acquireAdvisory(ctx context.Context, tx *nx6PGStrictTx, key int64) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		b.lockMu.Lock()
		ch, held := b.advisory[key]
		if !held {
			w := make(chan struct{})
			b.advisory[key] = w
			b.advisoryOwn[key] = tx
			tx.heldLocks[key] = w
			b.lockMu.Unlock()
			if key == pgSchemaInitLockKey {
				b.schemaLocks.Add(1)
			} else {
				b.rowLocks.Add(1)
			}
			return nil
		}
		if b.advisoryOwn[key] == tx {
			b.lockMu.Unlock()
			return nil
		}
		b.lockMu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (b *nx6PGStrictDB) releaseLocks(tx *nx6PGStrictTx) {
	b.lockMu.Lock()
	defer b.lockMu.Unlock()
	for k, ch := range tx.heldLocks {
		if b.advisoryOwn[k] == tx {
			delete(b.advisory, k)
			delete(b.advisoryOwn, k)
			close(ch)
		}
	}
	tx.heldLocks = nil
}

type nx6PGStrictConnector struct{ db *nx6PGStrictDB }

func (c *nx6PGStrictConnector) Connect(context.Context) (driver.Conn, error) {
	return &nx6PGStrictConn{db: c.db}, nil
}
func (c *nx6PGStrictConnector) Driver() driver.Driver { return nil }

type nx6PGStrictConn struct {
	db *nx6PGStrictDB
	tx *nx6PGStrictTx
}

func (c *nx6PGStrictConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("nx6_pg_strict: Prepare unused")
}
func (c *nx6PGStrictConn) Close() error {
	if c.tx != nil {
		_ = c.tx.Rollback()
	}
	return nil
}
func (c *nx6PGStrictConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *nx6PGStrictConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.tx != nil {
		return nil, errors.New("nx6_pg_strict: nested tx")
	}
	tx := &nx6PGStrictTx{
		conn:      c,
		readOnly:  opts.ReadOnly,
		heldLocks: make(map[int64]chan struct{}),
		staged:    make(map[memRowKey]memCheckpointRow),
	}
	if opts.ReadOnly {
		c.db.mu.Lock()
		tx.snapSchema = c.db.schemaReady
		tx.snapRows = make(map[memRowKey]memCheckpointRow, len(c.db.rows))
		for k, v := range c.db.rows {
			tx.snapRows[k] = memCheckpointRow{version: v.version, payload: bytes.Clone(v.payload)}
		}
		c.db.mu.Unlock()
		c.db.readOnlyTxs.Add(1)
	} else {
		c.db.writeTxs.Add(1)
	}
	c.tx = tx
	return tx, nil
}

type nx6PGStrictTx struct {
	conn         *nx6PGStrictConn
	readOnly     bool
	snapSchema   bool
	snapRows     map[memRowKey]memCheckpointRow
	heldLocks    map[int64]chan struct{}
	stagedSchema bool
	staged       map[memRowKey]memCheckpointRow
	done         bool
}

func (tx *nx6PGStrictTx) Commit() error {
	if tx.done {
		return errors.New("nx6_pg_strict: already finished")
	}
	tx.done = true
	db := tx.conn.db
	defer func() {
		db.releaseLocks(tx)
		tx.conn.tx = nil
	}()
	if tx.readOnly {
		return nil
	}
	db.mu.Lock()
	if tx.stagedSchema {
		db.schemaReady = true
	}
	for k, v := range tx.staged {
		db.rows[k] = memCheckpointRow{version: v.version, payload: bytes.Clone(v.payload)}
	}
	db.mu.Unlock()
	return nil
}

func (tx *nx6PGStrictTx) Rollback() error {
	if tx.done {
		return nil
	}
	tx.done = true
	tx.conn.db.releaseLocks(tx)
	tx.conn.tx = nil
	return nil
}

func validatePostgresPlaceholders(norm string, argCount int) error {
	if strings.Contains(norm, "?") {
		return fmt.Errorf("nx6_pg_strict: unexpected '?' placeholder in %q", norm)
	}
	matches := nx6PGPlaceholderRe.FindAllStringSubmatch(norm, -1)
	seen := make(map[int]bool, len(matches))
	maxIdx := 0
	for _, m := range matches {
		idx, err := strconv.Atoi(m[1])
		if err != nil || idx < 1 {
			return fmt.Errorf("nx6_pg_strict: invalid placeholder %q in %q", m[0], norm)
		}
		seen[idx] = true
		if idx > maxIdx {
			maxIdx = idx
		}
	}
	if maxIdx != argCount {
		return fmt.Errorf("nx6_pg_strict: placeholder max $%d != arg count %d in %q", maxIdx, argCount, norm)
	}
	for i := 1; i <= maxIdx; i++ {
		if !seen[i] {
			return fmt.Errorf("nx6_pg_strict: missing placeholder $%d in %q", i, norm)
		}
	}
	return nil
}

func (c *nx6PGStrictConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	norm := normalizeSQL(query)
	if err := validatePostgresPlaceholders(norm, len(args)); err != nil {
		return nil, err
	}
	if c.tx == nil {
		c.db.nonTxOps.Add(1)
		return nil, fmt.Errorf("nx6_pg_strict: non-tx Exec %q", norm)
	}
	if c.tx.readOnly {
		return nil, fmt.Errorf("nx6_pg_strict: Exec %q forbidden in READ ONLY transaction", norm)
	}
	c.db.mu.Lock()
	c.db.execsSeen = append(c.db.execsSeen, norm)
	c.db.mu.Unlock()

	switch {
	case norm == "SELECT pg_advisory_xact_lock($1)":
		key, ok := args[0].Value.(int64)
		if !ok {
			return nil, fmt.Errorf("nx6_pg_strict: pg_advisory_xact_lock expected int64, got %T", args[0].Value)
		}
		if err := c.db.acquireAdvisory(ctx, c.tx, key); err != nil {
			return nil, err
		}
		return driver.RowsAffected(0), nil

	case strings.HasPrefix(norm, "CREATE TABLE IF NOT EXISTS nex_checkpoints"):
		if _, ok := c.tx.heldLocks[pgSchemaInitLockKey]; !ok {
			return nil, errors.New("nx6_pg_strict: CREATE TABLE missing pg_advisory_xact_lock(pgSchemaInitLockKey)")
		}
		for _, want := range []string{"namespace TEXT NOT NULL", "id TEXT NOT NULL", "version BIGINT NOT NULL", "payload BYTEA NOT NULL", "PRIMARY KEY (namespace, id)"} {
			if !strings.Contains(norm, want) {
				return nil, fmt.Errorf("nx6_pg_strict: DDL missing %q in %q", want, norm)
			}
		}
		if strings.Contains(norm, "BLOB") {
			return nil, fmt.Errorf("nx6_pg_strict: unexpected BLOB in Postgres DDL %q", norm)
		}
		c.db.mu.Lock()
		c.db.ddlSeen = append(c.db.ddlSeen, norm)
		c.db.mu.Unlock()
		c.tx.stagedSchema = true
		return driver.RowsAffected(0), nil

	case strings.HasPrefix(norm, "INSERT INTO nex_checkpoints"):
		ns, ok1 := args[0].Value.(string)
		id, ok2 := args[1].Value.(string)
		payload, ok3 := args[2].Value.([]byte)
		if !ok1 || !ok2 || !ok3 {
			return nil, errors.New("nx6_pg_strict: invalid UPSERT arg types")
		}
		if payload == nil {
			return nil, errors.New("nx6_pg_strict: nil []byte violates BYTEA NOT NULL")
		}
		wantLock := pgAdvisoryLockKey(ns, id)
		if _, ok := c.tx.heldLocks[wantLock]; !ok {
			return nil, fmt.Errorf("nx6_pg_strict: UPSERT missing pg_advisory_xact_lock for (%s, %s)", ns, id)
		}
		if !strings.Contains(norm, "ON CONFLICT (namespace, id) DO UPDATE SET version = nex_checkpoints.version + 1, payload = EXCLUDED.payload") {
			return nil, fmt.Errorf("nx6_pg_strict: unexpected UPSERT clause %q", norm)
		}
		key := memRowKey{namespace: ns, id: id}
		c.db.mu.Lock()
		cur, exists := c.db.rows[key]
		c.db.mu.Unlock()
		if staged, ok := c.tx.staged[key]; ok {
			cur, exists = staged, true
		}
		nextVer := int64(1)
		if exists {
			nextVer = cur.version + 1
		}
		c.tx.staged[key] = memCheckpointRow{version: nextVer, payload: bytes.Clone(payload)}
		return driver.RowsAffected(1), nil

	default:
		return nil, fmt.Errorf("nx6_pg_strict: unexpected Exec %q", norm)
	}
}

func (c *nx6PGStrictConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	norm := normalizeSQL(query)
	if err := validatePostgresPlaceholders(norm, len(args)); err != nil {
		return nil, err
	}
	if c.tx == nil {
		c.db.nonTxOps.Add(1)
		return nil, fmt.Errorf("nx6_pg_strict: non-tx Query %q", norm)
	}
	c.db.mu.Lock()
	c.db.queriesSeen = append(c.db.queriesSeen, norm)
	c.db.mu.Unlock()

	if strings.HasPrefix(norm, "SELECT id, version, payload FROM nex_checkpoints WHERE ") {
		if !c.tx.readOnly {
			return nil, fmt.Errorf("nx6_pg_strict: batch Query %q requires READ ONLY transaction", norm)
		}
		c.db.readOnlySels.Add(1)
		if !c.tx.snapSchema {
			return nil, errors.New("nx6_pg_strict: nex_checkpoints does not exist")
		}
		ns, ids, err := parseSQLBatchReadQuery(SQLDialectPostgres, norm, args)
		if err != nil {
			return nil, err
		}
		return buildBatchReadRows(ns, ids, func(k memRowKey) (memCheckpointRow, bool) {
			r, ok := c.tx.snapRows[k]
			return r, ok
		}), nil
	}

	if len(args) != 2 {
		return nil, fmt.Errorf("nx6_pg_strict: expected 2 query args for %q", norm)
	}
	ns, ok1 := args[0].Value.(string)
	id, ok2 := args[1].Value.(string)
	if !ok1 || !ok2 {
		return nil, errors.New("nx6_pg_strict: query args must be strings")
	}
	key := memRowKey{namespace: ns, id: id}

	var (
		row    memCheckpointRow
		exists bool
	)
	if c.tx.readOnly {
		c.db.readOnlySels.Add(1)
		if !c.tx.snapSchema {
			return nil, errors.New("nx6_pg_strict: nex_checkpoints does not exist")
		}
		row, exists = c.tx.snapRows[key]
	} else {
		wantLock := pgAdvisoryLockKey(ns, id)
		if _, ok := c.tx.heldLocks[wantLock]; !ok {
			return nil, fmt.Errorf("nx6_pg_strict: rw SELECT missing pg_advisory_xact_lock for (%s, %s)", ns, id)
		}
		c.db.mu.Lock()
		schemaOK := c.db.schemaReady || c.tx.stagedSchema
		row, exists = c.db.rows[key]
		c.db.mu.Unlock()
		if !schemaOK {
			return nil, errors.New("nx6_pg_strict: nex_checkpoints does not exist")
		}
		if staged, ok := c.tx.staged[key]; ok {
			row, exists = staged, true
		}
	}

	switch norm {
	case "SELECT 1 FROM nex_checkpoints WHERE namespace = $1 AND id = $2":
		if !exists {
			return &memSQLRows{cols: []string{"one"}}, nil
		}
		return &memSQLRows{cols: []string{"one"}, data: [][]driver.Value{{int64(1)}}}, nil
	case "SELECT version FROM nex_checkpoints WHERE namespace = $1 AND id = $2":
		if !exists {
			return &memSQLRows{cols: []string{"version"}}, nil
		}
		return &memSQLRows{cols: []string{"version"}, data: [][]driver.Value{{row.version}}}, nil
	case "SELECT version, payload FROM nex_checkpoints WHERE namespace = $1 AND id = $2":
		if !exists {
			return &memSQLRows{cols: []string{"version", "payload"}}, nil
		}
		return &memSQLRows{cols: []string{"version", "payload"}, data: [][]driver.Value{{row.version, bytes.Clone(row.payload)}}}, nil
	default:
		return nil, fmt.Errorf("nx6_pg_strict: unexpected Query %q", norm)
	}
}

func makeNX6TestContract(t *testing.T, nonce string) (*Contract, Identity, Identity, time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	buyer, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	seller, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bp, err := buyer.Public()
	if err != nil {
		t.Fatal(err)
	}
	sp, err := seller.Public()
	if err != nil {
		t.Fatal(err)
	}
	c, err := New("work.bounty", bp, sp, 42, map[string]string{"nonce": nonce}, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return c, buyer, seller, now
}

// ---------------------------------------------------------------------------
// 1. Strict PostgreSQL audit: DDL, advisory locks, $1..$N, ReadOnly readDB
// ---------------------------------------------------------------------------

func TestNX6PostgresStrictDriverAudit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	key := randomTestKey(t)
	strict, writeDB, readDB := newNX6PGStrictDB(t)

	st, err := OpenSQLStoreWithReadDB(ctx, writeDB, readDB, SQLDialectPostgres, "nx6-pg", key)
	if err != nil {
		t.Fatalf("OpenSQLStoreWithReadDB(postgres): %v", err)
	}
	if strict.schemaLocks.Load() != 1 {
		t.Fatalf("expected 1 pg schema init advisory lock, got %d", strict.schemaLocks.Load())
	}

	c, buyer, seller, now := makeNX6TestContract(t, "pg-strict-1")
	id := c.ID()
	if err := st.Create(c); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// View and Prepare must run on readDB inside a ReadOnly tx with zero advisory locks.
	rowLocksBefore := strict.rowLocks.Load()
	lockAcqBefore := st.Stats().LockAcquisitions

	view1, err := st.View(id)
	if err != nil || view1.Status != StatusOpen {
		t.Fatalf("View via readDB: view=%+v err=%v", view1, err)
	}
	lockOp, err := st.Prepare(id, "op-lock", "lock", "pg-ev")
	if err != nil {
		t.Fatalf("Prepare via readDB: %v", err)
	}
	if strict.rowLocks.Load() != rowLocksBefore {
		t.Fatalf("readDB View/Prepare acquired PG advisory lock: before=%d after=%d", rowLocksBefore, strict.rowLocks.Load())
	}
	if st.Stats().LockAcquisitions != lockAcqBefore {
		t.Fatalf("readDB View/Prepare incremented LockAcquisitions: before=%d after=%d", lockAcqBefore, st.Stats().LockAcquisitions)
	}
	if strict.readOnlyTxs.Load() < 2 || strict.readOnlySels.Load() < 2 {
		t.Fatalf("expected >=2 ReadOnly txs & selects, got txs=%d sels=%d", strict.readOnlyTxs.Load(), strict.readOnlySels.Load())
	}

	// Write path must acquire advisory lock and advance state through full lifecycle.
	if _, err := st.Apply(id, lockOp, Sign(buyer, "operation", lockOp), now); err != nil {
		t.Fatalf("Apply lock: %v", err)
	}
	agreeOp, err := st.Prepare(id, "op-agree", "agree", "")
	if err != nil {
		t.Fatalf("Prepare agree: %v", err)
	}
	if _, err := st.Apply(id, agreeOp, Sign(seller, "operation", agreeOp), now.Add(time.Minute)); err != nil {
		t.Fatalf("Apply agree: %v", err)
	}
	settleOp, err := st.Prepare(id, "op-settle", "settle", "pg-artifact")
	if err != nil {
		t.Fatalf("Prepare settle: %v", err)
	}
	res, err := st.Apply(id, settleOp, Sign(buyer, "operation", settleOp), now.Add(2*time.Minute))
	if err != nil || res.Status != StatusAccepted {
		t.Fatalf("Apply settle: res=%+v err=%v", res, err)
	}

	finalView, err := st.View(id)
	if err != nil || finalView.Status != StatusAccepted || !finalView.Agreed {
		t.Fatalf("final View: %+v err=%v", finalView, err)
	}

	// Verify read-only checkpointTx rejects accidental writes fail-closed before touching driver.
	if err := st.withReadOnly(id, func(tx checkpointTx) error {
		return tx.writeRaw(id, []byte("forbidden"))
	}); !errors.Is(err, errReadOnlySQLTx) {
		t.Fatalf("writeRaw inside withReadOnly got %v, want errReadOnlySQLTx", err)
	}

	// Verify advisory lock key separation across namespaces and schema init key.
	kA := pgAdvisoryLockKey("ns-a", id)
	kB := pgAdvisoryLockKey("ns-b", id)
	if kA == kB || kA == pgSchemaInitLockKey || kB == pgSchemaInitLockKey {
		t.Fatalf("advisory lock key collision: kA=%d kB=%d schema=%d", kA, kB, pgSchemaInitLockKey)
	}

	// Verify zero non-tx operations across the entire audit.
	if strict.nonTxOps.Load() != 0 {
		t.Fatalf("expected 0 non-tx operations, got %d", strict.nonTxOps.Load())
	}
	strict.mu.Lock()
	ddlCount := len(strict.ddlSeen)
	strict.mu.Unlock()
	if ddlCount != 1 {
		t.Fatalf("expected 1 Postgres CREATE TABLE DDL, got %d", ddlCount)
	}
}

// ---------------------------------------------------------------------------
// 2. Lock-free SQLite readDB bypasses writer b.mu.Lock() & sqliteWriteLock
// ---------------------------------------------------------------------------

func TestNX6SQLiteLockFreeReadDBBypassesWriterMutex(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	key := randomTestKey(t)

	writeDB, backing := newTestSQLDB(t, SQLDialectSQLite)
	writeDB.SetMaxOpenConns(1)
	readDB := openPeerSQLDB(t, backing)
	readDB.SetMaxOpenConns(16)

	st, err := OpenSQLStoreWithReadDB(ctx, writeDB, readDB, SQLDialectSQLite, "nx6-sqlite-wal", key)
	if err != nil {
		t.Fatalf("OpenSQLStoreWithReadDB(sqlite): %v", err)
	}
	c, buyer, _, now := makeNX6TestContract(t, "sqlite-wal-1")
	id := c.ID()
	if err := st.Create(c); err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Hold BOTH b.mu.Lock() AND SQLite's DB-level write lock inside a slow write tx.
	writerHolding := make(chan struct{})
	releaseWriter := make(chan struct{})
	writerErr := make(chan error, 1)
	go func() {
		writerErr <- st.withLocked(id, func(tx checkpointTx) error {
			close(writerHolding)
			<-releaseWriter
			return nil
		})
	}()
	<-writerHolding

	// Snapshot metrics while writer holds b.mu + sqliteWriteLock.
	beforeMetrics := backing.metrics()
	beforeLocks := st.Stats().LockAcquisitions

	// Verify a competing writer DOES block on b.mu / sqliteWriteLock.
	lockOp, err := st.Prepare(id, "op-lock-concurrent", "lock", "wal-ev")
	if err != nil {
		close(releaseWriter)
		t.Fatalf("Prepare while writer holds lock failed: %v", err)
	}
	competingEntered := make(chan error, 1)
	go func() {
		_, err := st.Apply(id, lockOp, Sign(buyer, "operation", lockOp), now)
		competingEntered <- err
	}()
	select {
	case err := <-competingEntered:
		close(releaseWriter)
		t.Fatalf("competing writer unexpectedly bypassed writer lock (err=%v)", err)
	case <-time.After(40 * time.Millisecond):
	}

	// Now hammer readDB with 16 concurrent readers while the writer STILL holds b.mu!
	// 12 goroutines run high-frequency lock-free withReadOnly + AEAD decrypt reads,
	// and 4 goroutines run full Contract View + Prepare deserialization.
	const readers = 16
	readDone := make(chan error, readers)
	var wg sync.WaitGroup
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx < 4 {
				v, err := st.View(id)
				if err != nil {
					readDone <- fmt.Errorf("reader %d View: %w", idx, err)
					return
				}
				if v.ID != id || v.Status != StatusOpen {
					readDone <- fmt.Errorf("reader %d unexpected view: %+v", idx, v)
					return
				}
				if _, err := st.Prepare(id, fmt.Sprintf("prep-%d", idx), "lock", "ev"); err != nil {
					readDone <- fmt.Errorf("reader %d Prepare: %w", idx, err)
					return
				}
			} else {
				for iter := 0; iter < 4; iter++ {
					if err := st.withReadOnly(id, func(tx checkpointTx) error {
						plain, meta, err := st.readEncryptedWithMeta(tx, id)
						if err != nil {
							return err
						}
						if len(plain) == 0 || !meta.exists || meta.version < 1 {
							return fmt.Errorf("unexpected meta=%+v plainLen=%d", meta, len(plain))
						}
						return nil
					}); err != nil {
						readDone <- fmt.Errorf("reader %d withReadOnly[%d]: %w", idx, iter, err)
						return
					}
				}
			}
			readDone <- nil
		}(i)
	}

	allReadersFinished := make(chan struct{})
	go func() {
		wg.Wait()
		close(allReadersFinished)
	}()

	select {
	case <-allReadersFinished:
	case <-time.After(15 * time.Second):
		close(releaseWriter)
		t.Fatal("lock-free SQLite readDB readers blocked while writer held b.mu.Lock()")
	}
	close(readDone)
	for err := range readDone {
		if err != nil {
			close(releaseWriter)
			t.Fatal(err)
		}
	}

	afterReadMetrics := backing.metrics()
	afterReadLocks := st.Stats().LockAcquisitions

	// Readers MUST NOT have acquired b.mu, LockAcquisitions, or SQLite write locks!
	const expectedReadOnlyOps = int64(4*2 + 12*4)
	if afterReadMetrics.sqliteWriteLocks != beforeMetrics.sqliteWriteLocks {
		close(releaseWriter)
		t.Fatalf("SQLite readDB reads issued write locks: before=%d after=%d", beforeMetrics.sqliteWriteLocks, afterReadMetrics.sqliteWriteLocks)
	}
	if afterReadLocks != beforeLocks {
		close(releaseWriter)
		t.Fatalf("SQLite readDB reads incremented LockAcquisitions: before=%d after=%d", beforeLocks, afterReadLocks)
	}
	if afterReadMetrics.readOnlyTxs-beforeMetrics.readOnlyTxs < expectedReadOnlyOps {
		close(releaseWriter)
		t.Fatalf("expected >= %d read-only txs, got delta=%d", expectedReadOnlyOps, afterReadMetrics.readOnlyTxs-beforeMetrics.readOnlyTxs)
	}
	if afterReadMetrics.readOnlyQueries-beforeMetrics.readOnlyQueries < expectedReadOnlyOps {
		close(releaseWriter)
		t.Fatalf("expected >= %d read-only queries, got delta=%d", expectedReadOnlyOps, afterReadMetrics.readOnlyQueries-beforeMetrics.readOnlyQueries)
	}
	if afterReadMetrics.nonTxQueries != 0 {
		close(releaseWriter)
		t.Fatalf("expected 0 non-tx queries, got %d", afterReadMetrics.nonTxQueries)
	}

	// Release the first writer; competing Apply writer must now complete cleanly.
	close(releaseWriter)
	if err := <-writerErr; err != nil {
		t.Fatalf("first writer failed: %v", err)
	}
	select {
	case err := <-competingEntered:
		if err != nil {
			t.Fatalf("competing writer Apply failed: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("competing writer did not finish after release")
	}

	// Subsequent readDB View immediately sees StatusLocked committed by writer.
	vAfter, err := st.View(id)
	if err != nil || vAfter.Status != StatusLocked {
		t.Fatalf("post-commit View via readDB: view=%+v err=%v", vAfter, err)
	}
}

// ---------------------------------------------------------------------------
// 3. Concurrent read/write + dynamic SetReadDB -race stress (SQLite & Postgres)
// ---------------------------------------------------------------------------

func TestNX6ReadDBConcurrentReadWriteRaceStress(t *testing.T) {
	t.Parallel()
	for _, dialect := range []SQLDialect{SQLDialectPostgres, SQLDialectSQLite} {
		dialect := dialect
		t.Run(string(dialect), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			key := randomTestKey(t)

			writeDB, backing := newTestSQLDB(t, dialect)
			if dialect == SQLDialectSQLite {
				writeDB.SetMaxOpenConns(1)
			}
			readDB := openPeerSQLDB(t, backing)
			readDB.SetMaxOpenConns(16)

			st, err := OpenSQLStoreWithReadDB(ctx, writeDB, readDB, dialect, "nx6-stress", key)
			if err != nil {
				t.Fatalf("OpenSQLStoreWithReadDB: %v", err)
			}

			const numContracts = 4
			type contractFixture struct {
				id     string
				buyer  Identity
				seller Identity
				now    time.Time
			}
			fixtures := make([]contractFixture, numContracts)
			for i := 0; i < numContracts; i++ {
				c, buyer, seller, now := makeNX6TestContract(t, fmt.Sprintf("stress-%s-%d", dialect, i))
				if err := st.Create(c); err != nil {
					t.Fatalf("Create %d: %v", i, err)
				}
				fixtures[i] = contractFixture{id: c.ID(), buyer: buyer, seller: seller, now: now}
			}

			stop := make(chan struct{})
			errs := make(chan error, 64)
			var wg sync.WaitGroup

			// 4 concurrent readers hitting View + Prepare, plus 8 fast lock-free
			// withReadOnly + AEAD decrypt readers hammering readDB under -race.
			for r := 0; r < 12; r++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					for i := 0; ; i++ {
						select {
						case <-stop:
							return
						default:
						}
						fx := fixtures[(idx+i)%numContracts]
						if idx < 4 {
							v, err := st.View(fx.id)
							if err != nil {
								errs <- fmt.Errorf("reader %d View: %w", idx, err)
								return
							}
							switch v.Status {
							case StatusOpen, StatusLocked, StatusAccepted:
							default:
								errs <- fmt.Errorf("reader %d invalid status %q", idx, v.Status)
								return
							}
							if _, err := st.Prepare(fx.id, fmt.Sprintf("p-%d-%d", idx, i), "lock", "ev"); err != nil {
								errs <- fmt.Errorf("reader %d Prepare: %w", idx, err)
								return
							}
							time.Sleep(2 * time.Millisecond)
						} else {
							if err := st.withReadOnly(fx.id, func(tx checkpointTx) error {
								plain, meta, err := st.readEncryptedWithMeta(tx, fx.id)
								if err != nil {
									return err
								}
								if len(plain) == 0 || !meta.exists || meta.version < 1 {
									return fmt.Errorf("bad meta=%+v", meta)
								}
								return nil
							}); err != nil {
								errs <- fmt.Errorf("reader %d withReadOnly: %w", idx, err)
								return
							}
						}
					}
				}(r)
			}

			// Dynamic SetReadDB toggler exercising atomic.Pointer race safety under -race.
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 20; i++ {
					if i%2 == 0 {
						st.SetReadDB(nil)
					} else {
						st.SetReadDB(readDB)
					}
					time.Sleep(time.Millisecond)
				}
				st.SetReadDB(readDB)
			}()

			// Writers transitioning every contract Open -> Locked -> Agreed -> Accepted.
			var writerWG sync.WaitGroup
			for i := 0; i < numContracts; i++ {
				fx := fixtures[i]
				writerWG.Add(1)
				go func(f contractFixture, idx int) {
					defer writerWG.Done()
					op1, err := st.Prepare(f.id, fmt.Sprintf("lock-%d", idx), "lock", "e1")
					if err != nil {
						errs <- fmt.Errorf("writer %d prep lock: %w", idx, err)
						return
					}
					if _, err := st.Apply(f.id, op1, Sign(f.buyer, "operation", op1), f.now); err != nil {
						errs <- fmt.Errorf("writer %d apply lock: %w", idx, err)
						return
					}
					op2, err := st.Prepare(f.id, fmt.Sprintf("agree-%d", idx), "agree", "")
					if err != nil {
						errs <- fmt.Errorf("writer %d prep agree: %w", idx, err)
						return
					}
					if _, err := st.Apply(f.id, op2, Sign(f.seller, "operation", op2), f.now.Add(time.Minute)); err != nil {
						errs <- fmt.Errorf("writer %d apply agree: %w", idx, err)
						return
					}
					op3, err := st.Prepare(f.id, fmt.Sprintf("settle-%d", idx), "settle", "done")
					if err != nil {
						errs <- fmt.Errorf("writer %d prep settle: %w", idx, err)
						return
					}
					res, err := st.Apply(f.id, op3, Sign(f.buyer, "operation", op3), f.now.Add(2*time.Minute))
					if err != nil || res.Status != StatusAccepted {
						errs <- fmt.Errorf("writer %d apply settle: res=%+v err=%v", idx, res, err)
						return
					}
				}(fx, i)
			}

			writerWG.Wait()
			close(stop)
			wg.Wait()
			close(errs)

			for err := range errs {
				if err != nil {
					t.Fatal(err)
				}
			}

			// Confirm final accepted state for all contracts and zero non-tx queries.
			for i, fx := range fixtures {
				v, err := st.View(fx.id)
				if err != nil || v.Status != StatusAccepted || !v.Agreed {
					t.Fatalf("contract %d final view=%+v err=%v", i, v, err)
				}
			}
			m := backing.metrics()
			if m.nonTxQueries != 0 {
				t.Fatalf("expected 0 non-tx queries, got %d", m.nonTxQueries)
			}
			if m.readOnlyTxs == 0 || m.readOnlyQueries == 0 {
				t.Fatalf("expected non-zero readOnlyTxs/Queries, got %+v", m)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 4. All 5 OpenSQL*WithReadDB constructors, SetReadDB fallback, AEAD tamper,
//    childSQLiteTx readOnly safety, and fail-closed validation
// ---------------------------------------------------------------------------

func TestNX6AllConstructorsFallbackAndSecurity(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	key := randomTestKey(t)

	// Nil-receiver and local filesystem SetReadDB are safe no-ops.
	var (
		nilStore  *Store
		nilProto  *ProtocolV3Store
		nilGoal   *GoalStore
		nilCoord  *CoordinationStore
		nilAccord *AccordV3Store
	)
	nilStore.SetReadDB(nil)
	nilProto.SetReadDB(nil)
	nilGoal.SetReadDB(nil)
	nilCoord.SetReadDB(nil)
	nilAccord.SetReadDB(nil)

	localStore, err := OpenStore(filepath.Join(t.TempDir(), "local-store"), key)
	if err != nil {
		t.Fatal(err)
	}
	localStore.SetReadDB(nil)

	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		writeDB, backing := newTestSQLDB(t, dialect)
		readDB := openPeerSQLDB(t, backing)

		// Fail-closed validation when writeDB is nil (even if readDB != nil) or inputs invalid.
		if _, err := OpenSQLStoreWithReadDB(ctx, nil, readDB, dialect, "ns", key); err == nil {
			t.Fatal("expected error for nil writeDB with non-nil readDB")
		}
		if _, err := OpenSQLStoreWithReadDB(canceledCtx, writeDB, readDB, dialect, "ns", key); err == nil {
			t.Fatal("expected error for canceled ctx")
		}
		if _, err := OpenSQLStoreWithReadDB(ctx, writeDB, readDB, SQLDialect("mysql"), "ns", key); err == nil {
			t.Fatal("expected error for invalid dialect")
		}
		if _, err := OpenSQLProtocolV3StoreWithReadDB(ctx, writeDB, readDB, dialect, "bad/ns", key); err == nil {
			t.Fatal("expected error for invalid protocol namespace")
		}
		if _, err := OpenSQLGoalStoreWithReadDB(ctx, writeDB, readDB, dialect, "g", key[:16]); err == nil {
			t.Fatal("expected error for short key")
		}
		if _, err := OpenSQLAccordV3StoreWithReadDB(ctx, nil, readDB, dialect, "a", key); err == nil {
			t.Fatal("expected error for nil writeDB on accord store")
		}

		// Open all 5 stores with readDB!
		st, err := OpenSQLStoreWithReadDB(ctx, writeDB, readDB, dialect, "nx6-c", key)
		if err != nil {
			t.Fatalf("OpenSQLStoreWithReadDB: %v", err)
		}
		ps, err := OpenSQLProtocolV3StoreWithReadDB(ctx, writeDB, readDB, dialect, "nx6-p", key)
		if err != nil {
			t.Fatalf("OpenSQLProtocolV3StoreWithReadDB: %v", err)
		}
		gs, err := OpenSQLGoalStoreWithReadDB(ctx, writeDB, readDB, dialect, "nx6-g", key)
		if err != nil {
			t.Fatalf("OpenSQLGoalStoreWithReadDB: %v", err)
		}
		if _, err := OpenSQLCoordinationStoreWithReadDB(ctx, writeDB, readDB, dialect, "nx6-t", key, nil, ps); !errors.Is(err, ErrTaskResult) {
			t.Fatalf("expected ErrTaskResult for nil goals, got %v", err)
		}
		if _, err := OpenSQLCoordinationStoreWithReadDB(ctx, writeDB, readDB, dialect, "nx6-t", key, gs, nil); !errors.Is(err, ErrTaskResult) {
			t.Fatalf("expected ErrTaskResult for nil attempts, got %v", err)
		}
		cs, err := OpenSQLCoordinationStoreWithReadDB(ctx, writeDB, readDB, dialect, "nx6-t", key, gs, ps)
		if err != nil {
			t.Fatalf("OpenSQLCoordinationStoreWithReadDB: %v", err)
		}
		as, err := OpenSQLAccordV3StoreWithReadDB(ctx, writeDB, readDB, dialect, "nx6-a", key)
		if err != nil {
			t.Fatalf("OpenSQLAccordV3StoreWithReadDB: %v", err)
		}

		// Exercise SetReadDB toggling on all 5 stores.
		ps.SetReadDB(nil)
		ps.SetReadDB(readDB)
		gs.SetReadDB(nil)
		gs.SetReadDB(readDB)
		cs.SetReadDB(nil)
		cs.SetReadDB(readDB)
		as.SetReadDB(nil)
		as.SetReadDB(readDB)

		// Verify readDB == nil fallback vs readDB != nil lock-free behavior on Store.
		c, _, _, _ := makeNX6TestContract(t, "fallback-"+string(dialect))
		id := c.ID()
		if err := st.Create(c); err != nil {
			t.Fatal(err)
		}

		// 1) With readDB active: View uses readOnlyTx, zero LockAcquisitions, zero DirSyncOps.
		before := st.Stats()
		mBefore := backing.metrics()
		if _, err := st.View(id); err != nil {
			t.Fatalf("View with readDB: %v", err)
		}
		after := st.Stats()
		mAfter := backing.metrics()
		if after.LockAcquisitions != before.LockAcquisitions {
			t.Fatalf("expected 0 lock acquisitions with readDB, before=%d after=%d", before.LockAcquisitions, after.LockAcquisitions)
		}
		if after.DirSyncOps != 0 {
			t.Fatalf("expected 0 DirSyncOps on SQL store, got %d", after.DirSyncOps)
		}
		if mAfter.readOnlyTxs != mBefore.readOnlyTxs+1 {
			t.Fatalf("expected +1 readOnlyTx, before=%d after=%d", mBefore.readOnlyTxs, mAfter.readOnlyTxs)
		}

		// 2) AEAD tamper detection MUST still fail closed on lock-free readDB path!
		origVer, origPayload, ok := backing.rawRow("nx6-c", id)
		if !ok {
			t.Fatal("missing raw row")
		}
		tampered := bytes.Clone(origPayload)
		tampered[len(tampered)-1] ^= 0xff
		backing.setRawRow("nx6-c", id, origVer, tampered)
		if _, err := st.View(id); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("tampered ciphertext on readDB got %v, want ErrCorruptStore", err)
		}
		backing.setRawRow("nx6-c", id, origVer, origPayload)

		// 3) Disable readDB via SetReadDB(nil) -> View MUST fall back to locked tx!
		st.SetReadDB(nil)
		beforeFallback := st.Stats()
		mBeforeFallback := backing.metrics()
		if _, err := st.View(id); err != nil {
			t.Fatalf("View with readDB=nil: %v", err)
		}
		afterFallback := st.Stats()
		mAfterFallback := backing.metrics()
		if afterFallback.LockAcquisitions != beforeFallback.LockAcquisitions+1 {
			t.Fatalf("expected +1 LockAcquisitions when readDB==nil, before=%d after=%d", beforeFallback.LockAcquisitions, afterFallback.LockAcquisitions)
		}
		if mAfterFallback.readOnlyTxs != mBeforeFallback.readOnlyTxs {
			t.Fatalf("unexpected readOnlyTx when readDB==nil: before=%d after=%d", mBeforeFallback.readOnlyTxs, mAfterFallback.readOnlyTxs)
		}
		if dialect == SQLDialectSQLite && mAfterFallback.sqliteWriteLocks != mBeforeFallback.sqliteWriteLocks+1 {
			t.Fatalf("expected +1 SQLite write lock when readDB==nil, before=%d after=%d", mBeforeFallback.sqliteWriteLocks, mAfterFallback.sqliteWriteLocks)
		}
		if dialect == SQLDialectPostgres && mAfterFallback.advisoryLocks != mBeforeFallback.advisoryLocks+1 {
			t.Fatalf("expected +1 PG advisory lock when readDB==nil, before=%d after=%d", mBeforeFallback.advisoryLocks, mAfterFallback.advisoryLocks)
		}

		// 4) childSQLiteTx MUST NOT reuse a readOnly parent transaction.
		st.SetReadDB(readDB)
		if err := st.withReadOnly(id, func(tx checkpointTx) error {
			if child, ok := childSQLiteTx(tx, ps.store); ok || child != nil {
				return errors.New("childSQLiteTx unexpectedly reused read-only transaction")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		// 5) sqlWriteRaw rejects empty data fail-closed.
		if err := st.withLocked(id, func(tx checkpointTx) error {
			return tx.writeRaw(id, nil)
		}); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("empty writeRaw got %v, want ErrCorruptStore", err)
		}

		// Suppress unused warning on io import if needed.
		_ = io.EOF
	})
}

func TestSQLBatchReadSnapshotAndLocalSharedLock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	key := randomTestKey(t)

	t.Run("LocalSharedLockAndReadOnlyTx", func(t *testing.T) {
		t.Parallel()
		st, err := OpenStore(filepath.Join(t.TempDir(), "local-ro"), key)
		if err != nil {
			t.Fatal(err)
		}
		c, _, _, _ := makeNX6TestContract(t, "local-ro-1")
		id := c.ID()
		if err := st.Create(c); err != nil {
			t.Fatal(err)
		}

		// Local store withReadOnlySnapshot returns (false, nil) and validates IDs.
		if used, err := st.withReadOnlySnapshot([]string{"not-a-hex-id"}, func(map[string]rawCheckpoint) error { return nil }); used || err == nil {
			t.Fatalf("expected invalid id error on local withReadOnlySnapshot, got used=%v err=%v", used, err)
		}
		if used, err := st.withReadOnlySnapshot([]string{id}, func(map[string]rawCheckpoint) error { return errors.New("unexpected") }); used || err != nil {
			t.Fatalf("local withReadOnlySnapshot got used=%v err=%v, want (false, nil)", used, err)
		}

		// Read-only local tx rejects writeRaw fail-closed, runs afterCommit only on nil err, updates lock metrics.
		before := st.Stats()
		cbRan := false
		if err := st.withReadOnly(id, func(tx checkpointTx) error {
			tx.onCommit(func() { cbRan = true })
			if err := tx.writeRaw(id, []byte("forbidden")); !errors.Is(err, errReadOnlyLocalTx) {
				return fmt.Errorf("writeRaw got %v, want errReadOnlyLocalTx", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		after := st.Stats()
		if !cbRan {
			t.Fatal("expected afterCommit callback to run on successful local withReadOnly")
		}
		if after.CheckpointWrites != before.CheckpointWrites {
			t.Fatalf("read-only tx incremented CheckpointWrites: before=%d after=%d", before.CheckpointWrites, after.CheckpointWrites)
		}
		if after.LockAcquisitions != before.LockAcquisitions+1 {
			t.Fatalf("expected +1 LockAcquisitions on local withReadOnly, before=%d after=%d", before.LockAcquisitions, after.LockAcquisitions)
		}

		// Failed withReadOnly callback must NOT run afterCommit.
		cbOnErr := false
		sentinel := errors.New("ro fail")
		if err := st.withReadOnly(id, func(tx checkpointTx) error {
			tx.onCommit(func() { cbOnErr = true })
			return sentinel
		}); !errors.Is(err, sentinel) {
			t.Fatalf("got %v, want %v", err, sentinel)
		}
		if cbOnErr {
			t.Fatal("afterCommit ran despite failed local withReadOnly")
		}

		// Two separate Store handles concurrently acquire LOCK_SH without blocking each other.
		st2, err := OpenStore(st.dir, key)
		if err != nil {
			t.Fatal(err)
		}
		r1Entered := make(chan struct{})
		r2Entered := make(chan struct{})
		releaseReaders := make(chan struct{})
		errCh := make(chan error, 2)
		go func() {
			errCh <- st.withReadOnly(id, func(tx checkpointTx) error {
				close(r1Entered)
				<-releaseReaders
				return nil
			})
		}()
		<-r1Entered
		go func() {
			errCh <- st2.withReadOnly(id, func(tx checkpointTx) error {
				close(r2Entered)
				<-releaseReaders
				return nil
			})
		}()
		select {
		case <-r2Entered:
		case <-time.After(5 * time.Second):
			close(releaseReaders)
			t.Fatal("concurrent LOCK_SH readers blocked each other across local Store handles")
		}
		close(releaseReaders)
		for i := 0; i < 2; i++ {
			if err := <-errCh; err != nil {
				t.Fatal(err)
			}
		}

		// Active LOCK_EX (withLocked) blocks LOCK_SH (withReadOnly) until released.
		exHeld := make(chan struct{})
		releaseEx := make(chan struct{})
		shEntered := make(chan struct{})
		exErr := make(chan error, 1)
		shErr := make(chan error, 1)
		go func() {
			exErr <- st.withLocked(id, func(tx checkpointTx) error {
				close(exHeld)
				<-releaseEx
				return nil
			})
		}()
		<-exHeld
		go func() {
			shErr <- st2.withReadOnly(id, func(tx checkpointTx) error {
				close(shEntered)
				return nil
			})
		}()
		select {
		case <-shEntered:
			close(releaseEx)
			t.Fatal("LOCK_SH bypassed active LOCK_EX")
		case <-time.After(40 * time.Millisecond):
		}
		close(releaseEx)
		select {
		case <-shEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("LOCK_SH did not resume after LOCK_EX release")
		}
		if err := <-exErr; err != nil {
			t.Fatal(err)
		}
		if err := <-shErr; err != nil {
			t.Fatal(err)
		}
	})

	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		t.Parallel()
		writeDB, backing := newTestSQLDB(t, dialect)
		if dialect == SQLDialectSQLite {
			writeDB.SetMaxOpenConns(1)
		}
		readDB := openPeerSQLDB(t, backing)
		readDB.SetMaxOpenConns(8)

		st, err := OpenSQLStoreWithReadDB(ctx, writeDB, nil, dialect, "batch-ns", key)
		if err != nil {
			t.Fatal(err)
		}

		// Populate 505 encrypted checkpoints directly so we span 2 chunks (>500) without 505 3072-bit Paillier keygens.
		const totalExisting = 505
		ids := make([]string, 0, totalExisting+15)
		for i := 0; i < totalExisting; i++ {
			id := Hash(fmt.Sprintf("batch-%s-%d", dialect, i))
			if err := st.withLocked(id, func(tx checkpointTx) error {
				return st.writeWith(tx, id, map[string]int{"idx": i})
			}); err != nil {
				t.Fatalf("writeWith %d: %v", i, err)
			}
			ids = append(ids, id)
		}
		// Add missing IDs and duplicates to verify dedup and missing-row handling.
		missingID := Hash("missing-batch-id")
		ids = append(ids, missingID, ids[0], ids[10], ids[500])

		// With readDB == nil, withReadOnlySnapshot must return (false, nil).
		if used, err := st.withReadOnlySnapshot(ids, func(map[string]rawCheckpoint) error { return errors.New("unexpected") }); used || err != nil {
			t.Fatalf("readDB==nil withReadOnlySnapshot got used=%v err=%v, want (false, nil)", used, err)
		}

		// Enable readDB.
		st.SetReadDB(readDB)

		// Empty ids returns (true, nil) with nil map and zero readOnlyTxs.
		m0 := backing.metrics()
		usedEmpty, err := st.withReadOnlySnapshot(nil, func(rows map[string]rawCheckpoint) error {
			if rows != nil {
				return fmt.Errorf("expected nil rows for empty ids, got %v", rows)
			}
			return nil
		})
		if !usedEmpty || err != nil {
			t.Fatalf("empty withReadOnlySnapshot got used=%v err=%v", usedEmpty, err)
		}
		if backing.metrics().readOnlyTxs != m0.readOnlyTxs {
			t.Fatal("empty withReadOnlySnapshot opened readOnlyTx")
		}

		// Batch snapshot across 506 unique IDs -> 1 BeginTx(ReadOnly:true) and 2 chunk queries (500 + 6).
		mBefore := backing.metrics()
		statsBefore := st.Stats()
		used, err := st.withReadOnlySnapshot(ids, func(rows map[string]rawCheckpoint) error {
			if len(rows) != totalExisting {
				return fmt.Errorf("got %d rows, want %d", len(rows), totalExisting)
			}
			if _, ok := rows[missingID]; ok {
				return errors.New("unexpected missingID in batch rows")
			}
			for i := 0; i < totalExisting; i++ {
				id := ids[i]
				raw, ok := rows[id]
				if !ok {
					return fmt.Errorf("missing row %d (%s)", i, id)
				}
				plain, meta, err := st.decryptRawCheckpoint(id, raw)
				if err != nil {
					return fmt.Errorf("decryptRawCheckpoint %d: %w", i, err)
				}
				if !meta.exists || meta.version != 1 || len(plain) == 0 {
					return fmt.Errorf("bad decrypted meta=%+v plainLen=%d", meta, len(plain))
				}
			}
			return nil
		})
		if !used || err != nil {
			t.Fatalf("withReadOnlySnapshot failed: used=%v err=%v", used, err)
		}
		mAfter := backing.metrics()
		statsAfter := st.Stats()

		if mAfter.readOnlyTxs != mBefore.readOnlyTxs+1 {
			t.Fatalf("expected exactly 1 readOnlyTx, delta=%d", mAfter.readOnlyTxs-mBefore.readOnlyTxs)
		}
		if mAfter.readOnlyQueries != mBefore.readOnlyQueries+2 {
			t.Fatalf("expected 2 chunked readOnlyQueries (500+6), delta=%d", mAfter.readOnlyQueries-mBefore.readOnlyQueries)
		}
		if mAfter.sqliteWriteLocks != mBefore.sqliteWriteLocks || mAfter.advisoryLocks != mBefore.advisoryLocks {
			t.Fatalf("batch read acquired write/advisory locks: before=%+v after=%+v", mBefore, mAfter)
		}
		if statsAfter.LockAcquisitions != statsBefore.LockAcquisitions {
			t.Fatalf("batch read incremented LockAcquisitions: before=%d after=%d", statsBefore.LockAcquisitions, statsAfter.LockAcquisitions)
		}
		if statsAfter.CheckpointReads != statsBefore.CheckpointReads+totalExisting || statsAfter.AuthDecryptOps != statsBefore.AuthDecryptOps+totalExisting {
			t.Fatalf("decryptRawCheckpoint counters mismatch: before=%+v after=%+v", statsBefore, statsAfter)
		}
		if mAfter.nonTxQueries != 0 {
			t.Fatalf("non-tx queries=%d want 0", mAfter.nonTxQueries)
		}

		// Fail-closed checks: bad header -> ErrStoreVersion, tamper -> ErrCorruptStore, version <= 0 -> ErrCorruptStore.
		origVer, origPayload, ok := backing.rawRow("batch-ns", ids[0])
		if !ok {
			t.Fatal("missing row 0")
		}
		badHdr := bytes.Clone(origPayload)
		badHdr[0] ^= 0xff
		if _, _, err := st.decryptRawCheckpoint(ids[0], rawCheckpoint{data: badHdr, meta: checkpointMeta{exists: true, version: origVer}}); !errors.Is(err, ErrStoreVersion) {
			t.Fatalf("bad header got %v, want ErrStoreVersion", err)
		}
		tampered := bytes.Clone(origPayload)
		tampered[len(tampered)-1] ^= 0xff
		if _, _, err := st.decryptRawCheckpoint(ids[0], rawCheckpoint{data: tampered, meta: checkpointMeta{exists: true, version: origVer}}); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("tamper got %v, want ErrCorruptStore", err)
		}
		backing.setRawRow("batch-ns", ids[0], 0, origPayload)
		if used, err := st.withReadOnlySnapshot([]string{ids[0]}, func(map[string]rawCheckpoint) error { return nil }); !used || !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("zero version batch read got used=%v err=%v, want (true, ErrCorruptStore)", used, err)
		}
	})

	// Also verify nx6PGStrictConn strictly serves and validates batch IN(...) queries over >500 items.
	t.Run("StrictPostgresBatch", func(t *testing.T) {
		t.Parallel()
		strict, writePG, readPG := newNX6PGStrictDB(t)
		stPG, err := OpenSQLStoreWithReadDB(ctx, writePG, readPG, SQLDialectPostgres, "strict-batch", key)
		if err != nil {
			t.Fatal(err)
		}
		pgIDs := make([]string, 0, 503)
		for i := 0; i < 502; i++ {
			id := Hash(fmt.Sprintf("strict-batch-%d", i))
			if err := stPG.withLocked(id, func(tx checkpointTx) error {
				return stPG.writeWith(tx, id, map[string]int{"idx": i})
			}); err != nil {
				t.Fatal(err)
			}
			pgIDs = append(pgIDs, id)
		}
		pgMissing := Hash("strict-batch-missing")
		pgIDs = append(pgIDs, pgMissing, pgIDs[0])

		sBefore := strict.readOnlyTxs.Load()
		selBefore := strict.readOnlySels.Load()
		lockBefore := strict.rowLocks.Load()
		usedPG, err := stPG.withReadOnlySnapshot(pgIDs, func(rows map[string]rawCheckpoint) error {
			if len(rows) != 502 {
				return fmt.Errorf("strict pg batch got %d rows, want 502", len(rows))
			}
			for i := 0; i < 502; i++ {
				if _, _, err := stPG.decryptRawCheckpoint(pgIDs[i], rows[pgIDs[i]]); err != nil {
					return err
				}
			}
			return nil
		})
		if !usedPG || err != nil {
			t.Fatalf("strict PG batch failed: used=%v err=%v", usedPG, err)
		}
		if strict.readOnlyTxs.Load() != sBefore+1 || strict.readOnlySels.Load() != selBefore+2 {
			t.Fatalf("strict PG batch metrics: txs delta=%d sels delta=%d, want 1 and 2",
				strict.readOnlyTxs.Load()-sBefore, strict.readOnlySels.Load()-selBefore)
		}
		if strict.rowLocks.Load() != lockBefore || strict.nonTxOps.Load() != 0 {
			t.Fatalf("strict PG batch acquired locks or non-tx ops: locks=%d->%d nonTx=%d",
				lockBefore, strict.rowLocks.Load(), strict.nonTxOps.Load())
		}
	})
}
