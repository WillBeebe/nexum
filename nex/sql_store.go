package nex

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

var errReadOnlySQLTx = errors.New("nex: write attempted inside read-only SQL transaction")

// SQLDialect identifies the SQL engine backing an encrypted checkpoint store.
type SQLDialect string

const (
	SQLDialectPostgres SQLDialect = "postgres"
	SQLDialectSQLite   SQLDialect = "sqlite"
)

var pgSchemaInitLockKey = func() int64 {
	sum := sha256.Sum256([]byte(storeHeader + "/sql/schema-init"))
	return int64(binary.BigEndian.Uint64(sum[:8]))
}()

func pgAdvisoryLockKey(namespace, id string) int64 {
	sum := sha256.Sum256([]byte(storeHeader + "/sql/lock/" + namespace + "/" + id))
	return int64(binary.BigEndian.Uint64(sum[:8]))
}

func validateSQLDialect(dialect SQLDialect) error {
	switch dialect {
	case SQLDialectPostgres, SQLDialectSQLite:
		return nil
	default:
		return fmt.Errorf("nex: unsupported SQL dialect %q", dialect)
	}
}

func validateSQLNamespace(namespace string) error {
	if len(namespace) == 0 || len(namespace) > 128 || !utf8.ValidString(namespace) || strings.TrimSpace(namespace) != namespace {
		return errors.New("nex: SQL namespace must be 1-128 valid UTF-8 bytes without surrounding whitespace, '/', or control characters")
	}
	for _, r := range namespace {
		if r == '/' || unicode.IsControl(r) {
			return errors.New("nex: SQL namespace must be 1-128 valid UTF-8 bytes without surrounding whitespace, '/', or control characters")
		}
	}
	return nil
}

// OpenSQLStore opens an AES-256-GCM authenticated contract checkpoint store
// backed by a database/sql handle. Checkpoints are encrypted before leaving the
// process with AAD bound to both namespace and record ID. Use distinct
// namespaces when sharing one database across store types or tenants.
func OpenSQLStore(ctx context.Context, db *sql.DB, dialect SQLDialect, namespace string, key []byte) (*Store, error) {
	return OpenSQLStoreWithReadDB(ctx, db, nil, dialect, namespace, key)
}

// OpenSQLStoreWithReadDB opens an AES-256-GCM authenticated contract checkpoint
// store backed by primary write handle db and optional read-only pool readDB.
// When readDB is non-nil (for example, a SQLite WAL read pool with mode=ro and
// MaxOpenConns > 1, or a PostgreSQL read-only / replica pool), read-only
// checkpoint loads execute inside BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
// on readDB without acquiring the SQLite writer mutex or issuing write locks.
// Passing nil for readDB preserves exact single-handle behavior.
func OpenSQLStoreWithReadDB(ctx context.Context, db, readDB *sql.DB, dialect SQLDialect, namespace string, key []byte) (*Store, error) {
	if ctx == nil {
		return nil, errors.New("nex: context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if db == nil {
		return nil, errors.New("nex: SQL database handle is required")
	}
	if err := validateSQLDialect(dialect); err != nil {
		return nil, err
	}
	if err := validateSQLNamespace(namespace); err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("nex: storage key must be 32 random bytes")
	}
	keyCopy := append([]byte(nil), key...)
	block, err := aes.NewCipher(keyCopy)
	clear(keyCopy)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if err := initSQLSchema(ctx, db, dialect, namespace); err != nil {
		return nil, err
	}
	st := &Store{aead: aead}
	sb := &sqlCheckpointBackend{
		db:        db,
		dialect:   dialect,
		namespace: namespace,
		store:     st,
	}
	sb.readDB.Store(readDB)
	st.backend = sb
	return st, nil
}

// SetReadDB configures an optional lock-free read-only SQL pool on an
// SQL-backed Store (such as a SQLite WAL reader pool or PostgreSQL read-only
// pool). Passing nil disables the read pool and routes read-only loads back
// through the primary write handle. Calling SetReadDB on a nil or local
// filesystem Store is a safe no-op.
func (s *Store) SetReadDB(readDB *sql.DB) {
	if s == nil {
		return
	}
	if sb, ok := s.backend.(*sqlCheckpointBackend); ok {
		sb.readDB.Store(readDB)
	}
}

// OpenSQLProtocolV3Store opens an encrypted V3-marked SQL-backed ProtocolV3Store.
// Use a namespace distinct from Contract, Goal, Coordination, and Accord stores.
func OpenSQLProtocolV3Store(ctx context.Context, db *sql.DB, dialect SQLDialect, namespace string, key []byte) (*ProtocolV3Store, error) {
	return OpenSQLProtocolV3StoreWithReadDB(ctx, db, nil, dialect, namespace, key)
}

// OpenSQLProtocolV3StoreWithReadDB opens an encrypted V3-marked SQL-backed
// ProtocolV3Store with an optional read-only SQL pool readDB. Passing nil for
// readDB behaves identically to OpenSQLProtocolV3Store.
func OpenSQLProtocolV3StoreWithReadDB(ctx context.Context, db, readDB *sql.DB, dialect SQLDialect, namespace string, key []byte) (*ProtocolV3Store, error) {
	s, err := OpenSQLStoreWithReadDB(ctx, db, readDB, dialect, namespace, key)
	if err != nil {
		return nil, err
	}
	if err := ensureStoreProfileMarker(s, "", WireStoreKindProtocolV3); err != nil {
		return nil, err
	}
	return &ProtocolV3Store{store: s}, nil
}

// SetReadDB configures an optional lock-free read-only SQL pool on an
// SQL-backed ProtocolV3Store. Passing nil disables the read pool.
func (s *ProtocolV3Store) SetReadDB(readDB *sql.DB) {
	if s == nil || s.store == nil {
		return
	}
	s.store.SetReadDB(readDB)
}

// OpenSQLGoalStore opens an encrypted SQL-backed GoalStore. Use a namespace
// distinct from Contract, Protocol, Coordination, and Accord stores.
func OpenSQLGoalStore(ctx context.Context, db *sql.DB, dialect SQLDialect, namespace string, key []byte) (*GoalStore, error) {
	return OpenSQLGoalStoreWithReadDB(ctx, db, nil, dialect, namespace, key)
}

// OpenSQLGoalStoreWithReadDB opens an encrypted SQL-backed GoalStore with an
// optional read-only SQL pool readDB. Passing nil for readDB behaves identically
// to OpenSQLGoalStore.
func OpenSQLGoalStoreWithReadDB(ctx context.Context, db, readDB *sql.DB, dialect SQLDialect, namespace string, key []byte) (*GoalStore, error) {
	s, err := OpenSQLStoreWithReadDB(ctx, db, readDB, dialect, namespace, key)
	if err != nil {
		return nil, err
	}
	return &GoalStore{store: s}, nil
}

// SetReadDB configures an optional lock-free read-only SQL pool on an
// SQL-backed GoalStore. Passing nil disables the read pool.
func (s *GoalStore) SetReadDB(readDB *sql.DB) {
	if s == nil || s.store == nil {
		return
	}
	s.store.SetReadDB(readDB)
}

// OpenSQLCoordinationStore opens an encrypted SQL-backed CoordinationStore.
// Use a namespace distinct from goals, attempts, and other stores.
func OpenSQLCoordinationStore(ctx context.Context, db *sql.DB, dialect SQLDialect, namespace string, key []byte, goals *GoalStore, attempts *ProtocolV3Store) (*CoordinationStore, error) {
	return OpenSQLCoordinationStoreWithReadDB(ctx, db, nil, dialect, namespace, key, goals, attempts)
}

// OpenSQLCoordinationStoreWithReadDB opens an encrypted SQL-backed
// CoordinationStore with an optional read-only SQL pool readDB for coordination
// checkpoints. Passing nil for readDB behaves identically to
// OpenSQLCoordinationStore.
func OpenSQLCoordinationStoreWithReadDB(ctx context.Context, db, readDB *sql.DB, dialect SQLDialect, namespace string, key []byte, goals *GoalStore, attempts *ProtocolV3Store) (*CoordinationStore, error) {
	if goals == nil || attempts == nil {
		return nil, ErrTaskResult
	}
	s, err := OpenSQLStoreWithReadDB(ctx, db, readDB, dialect, namespace, key)
	if err != nil {
		return nil, err
	}
	return &CoordinationStore{
		store:    s,
		goals:    goals,
		attempts: attempts,
	}, nil
}

// SetReadDB configures an optional lock-free read-only SQL pool on an
// SQL-backed CoordinationStore's underlying checkpoint store. Passing nil
// disables the read pool.
func (s *CoordinationStore) SetReadDB(readDB *sql.DB) {
	if s == nil || s.store == nil {
		return
	}
	s.store.SetReadDB(readDB)
}

// OpenSQLAccordV3Store opens an encrypted V3-marked SQL-backed AccordV3Store.
// Use a namespace distinct from Contract, Protocol, Goal, and Coordination stores.
func OpenSQLAccordV3Store(ctx context.Context, db *sql.DB, dialect SQLDialect, namespace string, key []byte) (*AccordV3Store, error) {
	return OpenSQLAccordV3StoreWithReadDB(ctx, db, nil, dialect, namespace, key)
}

// OpenSQLAccordV3StoreWithReadDB opens an encrypted V3-marked SQL-backed
// AccordV3Store with an optional read-only SQL pool readDB. Passing nil for
// readDB behaves identically to OpenSQLAccordV3Store.
func OpenSQLAccordV3StoreWithReadDB(ctx context.Context, db, readDB *sql.DB, dialect SQLDialect, namespace string, key []byte) (*AccordV3Store, error) {
	s, err := OpenSQLStoreWithReadDB(ctx, db, readDB, dialect, namespace, key)
	if err != nil {
		return nil, err
	}
	if err := ensureStoreProfileMarker(s, "", WireStoreKindAccordV3); err != nil {
		return nil, err
	}
	return &AccordV3Store{store: s}, nil
}

// SetReadDB configures an optional lock-free read-only SQL pool on an
// SQL-backed AccordV3Store. Passing nil disables the read pool.
func (s *AccordV3Store) SetReadDB(readDB *sql.DB) {
	if s == nil || s.store == nil {
		return
	}
	s.store.SetReadDB(readDB)
}

func initSQLSchema(ctx context.Context, db *sql.DB, dialect SQLDialect, namespace string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	switch dialect {
	case SQLDialectPostgres:
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", pgSchemaInitLockKey); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS nex_checkpoints (
			namespace TEXT NOT NULL,
			id TEXT NOT NULL,
			version BIGINT NOT NULL,
			payload BYTEA NOT NULL,
			PRIMARY KEY (namespace, id)
		)`); err != nil {
			return err
		}
	case SQLDialectSQLite:
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS nex_checkpoints (
			namespace TEXT NOT NULL,
			id TEXT NOT NULL,
			version BIGINT NOT NULL,
			payload BLOB NOT NULL,
			PRIMARY KEY (namespace, id)
		)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS nex_checkpoint_locks (
			namespace TEXT PRIMARY KEY,
			version BIGINT NOT NULL
		)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO nex_checkpoint_locks (namespace, version) VALUES (?, 0) ON CONFLICT(namespace) DO NOTHING`, namespace); err != nil {
			return err
		}
	default:
		return validateSQLDialect(dialect)
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

type sqlCheckpointBackend struct {
	db        *sql.DB
	readDB    atomic.Pointer[sql.DB]
	dialect   SQLDialect
	namespace string
	store     *Store
	mu        sync.Mutex
}

func (b *sqlCheckpointBackend) readExecutor() sqlQueryExecutor {
	if rdb := b.readDB.Load(); rdb != nil {
		return rdb
	}
	return b.db
}

func (b *sqlCheckpointBackend) aad(id string) []byte {
	return []byte(storeHeader + "/sql/" + b.namespace + "/" + id)
}

func (b *sqlCheckpointBackend) appendAAD(dst []byte, id string) []byte {
	dst = append(dst, storeHeader...)
	dst = append(dst, "/sql/"...)
	dst = append(dst, b.namespace...)
	dst = append(dst, '/')
	return append(dst, id...)
}

func (b *sqlCheckpointBackend) syncDir() error {
	return nil
}

func (b *sqlCheckpointBackend) directTx() checkpointTx {
	return &sqlDirectTx{backend: b}
}

func (b *sqlCheckpointBackend) withLock(id string, fn func(checkpointTx) error) error {
	if err := validateSQLDialect(b.dialect); err != nil {
		return err
	}
	ctx := context.Background()
	waitStart := time.Now()
	if b.dialect == SQLDialectSQLite {
		b.mu.Lock()
		defer b.mu.Unlock()
	}

	sqlTx, err := b.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = sqlTx.Rollback()
		}
	}()

	switch b.dialect {
	case SQLDialectPostgres:
		if _, err := sqlTx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", pgAdvisoryLockKey(b.namespace, id)); err != nil {
			return err
		}
	case SQLDialectSQLite:
		res, err := sqlTx.ExecContext(ctx, "UPDATE nex_checkpoint_locks SET version = version + 1 WHERE namespace = ?", b.namespace)
		if err != nil {
			return err
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if rows == 0 {
			return errors.New("nex: SQLite checkpoint lock row missing for namespace")
		}
	default:
		return validateSQLDialect(b.dialect)
	}

	b.store.lockWaitNanos.Add(time.Since(waitStart).Nanoseconds())
	b.store.lockAcquisitions.Add(1)

	stx := &sqlCheckpointTx{backend: b, tx: sqlTx}
	if err := fn(stx); err != nil {
		return err
	}
	if err := sqlTx.Commit(); err != nil {
		if stx.wrote {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		return err
	}
	committed = true
	for _, cb := range stx.afterCommit {
		cb()
	}
	return nil
}

// withReadOnly runs a read-only checkpoint snapshot on readDB when configured,
// bypassing SQLite's writer mutex and write-lock table as well as PostgreSQL
// exclusive advisory locks. When readDB is nil, it falls back to withLock for
// full backward compatibility with single-handle callers.
func (b *sqlCheckpointBackend) withReadOnly(id string, fn func(checkpointTx) error) error {
	rdb := b.readDB.Load()
	if rdb == nil {
		return b.withLock(id, fn)
	}
	if err := validateSQLDialect(b.dialect); err != nil {
		return err
	}
	ctx := context.Background()
	sqlTx, err := rdb.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = sqlTx.Rollback()
		}
	}()

	stx := &sqlCheckpointTx{backend: b, tx: sqlTx, readOnly: true}
	if err := fn(stx); err != nil {
		return err
	}
	if err := sqlTx.Commit(); err != nil {
		return err
	}
	committed = true
	for _, cb := range stx.afterCommit {
		cb()
	}
	return nil
}

const sqlBatchReadChunkSize = 500

// withReadOnlyBatch reads all existing checkpoints in ids inside a single
// ReadOnly snapshot transaction on readDB in chunks of at most 500 IDs.
// When readDB is nil, it returns (false, nil) so callers fall back cleanly.
func (b *sqlCheckpointBackend) withReadOnlyBatch(ids []string, fn func(map[string]rawCheckpoint) error) (bool, error) {
	rdb := b.readDB.Load()
	if rdb == nil {
		return false, nil
	}
	if err := validateSQLDialect(b.dialect); err != nil {
		return true, err
	}
	if fn == nil {
		return true, errors.New("nex: snapshot callback is required")
	}
	if len(ids) == 0 {
		return true, fn(nil)
	}

	uniqueIDs := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		uniqueIDs = append(uniqueIDs, id)
	}

	ctx := context.Background()
	sqlTx, err := rdb.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return true, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = sqlTx.Rollback()
		}
	}()

	rows := make(map[string]rawCheckpoint, len(uniqueIDs))
	for start := 0; start < len(uniqueIDs); start += sqlBatchReadChunkSize {
		end := start + sqlBatchReadChunkSize
		if end > len(uniqueIDs) {
			end = len(uniqueIDs)
		}
		if err := sqlReadRawBatch(ctx, b, sqlTx, uniqueIDs[start:end], rows); err != nil {
			return true, err
		}
	}
	if err := fn(rows); err != nil {
		return true, err
	}
	if err := sqlTx.Commit(); err != nil {
		return true, err
	}
	committed = true
	return true, nil
}

type sqlQueryExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type sqlCheckpointTx struct {
	backend     *sqlCheckpointBackend
	tx          *sql.Tx
	parent      *sqlCheckpointTx
	readOnly    bool
	wrote       bool
	afterCommit []func()
}

func (tx *sqlCheckpointTx) onCommit(fn func()) {
	if fn == nil {
		return
	}
	if tx.parent != nil {
		tx.parent.onCommit(fn)
		return
	}
	tx.afterCommit = append(tx.afterCommit, fn)
}

func (tx *sqlCheckpointTx) exists(id string) (bool, error) {
	return sqlExists(tx.backend, tx.tx, id)
}

func (tx *sqlCheckpointTx) stat(id string) (checkpointMeta, error) {
	return sqlStat(tx.backend, tx.tx, id)
}

func (tx *sqlCheckpointTx) readRaw(id string) ([]byte, checkpointMeta, error) {
	return sqlReadRaw(tx.backend, tx.tx, id)
}

func (tx *sqlCheckpointTx) visitRaw(id string, fn func(data []byte, meta checkpointMeta) error) error {
	return sqlVisitRaw(tx.backend, tx.tx, id, fn)
}

func (tx *sqlCheckpointTx) writeRaw(id string, data []byte) error {
	if tx.readOnly {
		return errReadOnlySQLTx
	}
	if err := sqlWriteRaw(tx.backend, tx.tx, id, data); err != nil {
		return err
	}
	tx.wrote = true
	if tx.parent != nil {
		tx.parent.wrote = true
	}
	return nil
}

type sqlDirectTx struct {
	backend *sqlCheckpointBackend
}

func (tx *sqlDirectTx) exists(id string) (bool, error) {
	return sqlExists(tx.backend, tx.backend.readExecutor(), id)
}

func (tx *sqlDirectTx) stat(id string) (checkpointMeta, error) {
	return sqlStat(tx.backend, tx.backend.readExecutor(), id)
}

func (tx *sqlDirectTx) readRaw(id string) ([]byte, checkpointMeta, error) {
	return sqlReadRaw(tx.backend, tx.backend.readExecutor(), id)
}

func (tx *sqlDirectTx) visitRaw(id string, fn func(data []byte, meta checkpointMeta) error) error {
	return sqlVisitRaw(tx.backend, tx.backend.readExecutor(), id, fn)
}

func (tx *sqlDirectTx) writeRaw(id string, data []byte) error {
	return sqlWriteRaw(tx.backend, tx.backend.db, id, data)
}

func (tx *sqlDirectTx) onCommit(fn func()) {
	if fn != nil {
		fn()
	}
}

func sqlExists(b *sqlCheckpointBackend, exec sqlQueryExecutor, id string) (bool, error) {
	var query string
	switch b.dialect {
	case SQLDialectPostgres:
		query = "SELECT 1 FROM nex_checkpoints WHERE namespace = $1 AND id = $2"
	case SQLDialectSQLite:
		query = "SELECT 1 FROM nex_checkpoints WHERE namespace = ? AND id = ?"
	default:
		return false, validateSQLDialect(b.dialect)
	}
	var one int
	err := exec.QueryRowContext(context.Background(), query, b.namespace, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func sqlStat(b *sqlCheckpointBackend, exec sqlQueryExecutor, id string) (checkpointMeta, error) {
	var query string
	switch b.dialect {
	case SQLDialectPostgres:
		query = "SELECT version FROM nex_checkpoints WHERE namespace = $1 AND id = $2"
	case SQLDialectSQLite:
		query = "SELECT version FROM nex_checkpoints WHERE namespace = ? AND id = ?"
	default:
		return checkpointMeta{}, validateSQLDialect(b.dialect)
	}
	var version int64
	err := exec.QueryRowContext(context.Background(), query, b.namespace, id).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return checkpointMeta{}, nil
	}
	if err != nil {
		return checkpointMeta{}, err
	}
	if version <= 0 {
		return checkpointMeta{}, ErrCorruptStore
	}
	return checkpointMeta{exists: true, version: version}, nil
}

func sqlReadRaw(b *sqlCheckpointBackend, exec sqlQueryExecutor, id string) ([]byte, checkpointMeta, error) {
	var query string
	switch b.dialect {
	case SQLDialectPostgres:
		query = "SELECT version, payload FROM nex_checkpoints WHERE namespace = $1 AND id = $2"
	case SQLDialectSQLite:
		query = "SELECT version, payload FROM nex_checkpoints WHERE namespace = ? AND id = ?"
	default:
		return nil, checkpointMeta{}, validateSQLDialect(b.dialect)
	}
	var version int64
	var payload []byte
	err := exec.QueryRowContext(context.Background(), query, b.namespace, id).Scan(&version, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, checkpointMeta{}, ErrNotFound
	}
	if err != nil {
		return nil, checkpointMeta{}, err
	}
	if version <= 0 {
		return nil, checkpointMeta{}, ErrCorruptStore
	}
	// database/sql.convertAssignRows already clones driver []byte when scanning
	// into *[]byte; returning payload directly avoids a redundant second copy.
	return payload, checkpointMeta{exists: true, version: version}, nil
}

// sqlVisitRaw scans the ciphertext payload into sql.RawBytes (zero copy in
// database/sql) and invokes fn while rows remains open. Callers MUST NOT retain
// data after fn returns.
func sqlVisitRaw(b *sqlCheckpointBackend, exec sqlQueryExecutor, id string, fn func([]byte, checkpointMeta) error) error {
	var query string
	switch b.dialect {
	case SQLDialectPostgres:
		query = "SELECT version, payload FROM nex_checkpoints WHERE namespace = $1 AND id = $2"
	case SQLDialectSQLite:
		query = "SELECT version, payload FROM nex_checkpoints WHERE namespace = ? AND id = ?"
	default:
		return validateSQLDialect(b.dialect)
	}
	rows, err := exec.QueryContext(context.Background(), query, b.namespace, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return ErrNotFound
	}
	var version int64
	var payload sql.RawBytes
	if err := rows.Scan(&version, &payload); err != nil {
		return err
	}
	if version <= 0 {
		return ErrCorruptStore
	}
	return fn(payload, checkpointMeta{exists: true, version: version})
}

func sqlReadRawBatch(ctx context.Context, b *sqlCheckpointBackend, exec sqlQueryExecutor, ids []string, out map[string]rawCheckpoint) error {
	if len(ids) == 0 {
		return nil
	}
	if err := validateSQLDialect(b.dialect); err != nil {
		return err
	}
	args := make([]any, 0, 1+len(ids))
	args = append(args, b.namespace)
	var qb strings.Builder
	switch b.dialect {
	case SQLDialectPostgres:
		qb.Grow(72 + len(ids)*5)
		qb.WriteString("SELECT id, version, payload FROM nex_checkpoints WHERE namespace = $1 AND id IN (")
	case SQLDialectSQLite:
		qb.Grow(72 + len(ids)*3)
		qb.WriteString("SELECT id, version, payload FROM nex_checkpoints WHERE namespace = ? AND id IN (")
	default:
		return validateSQLDialect(b.dialect)
	}
	for i, id := range ids {
		if i > 0 {
			qb.WriteString(", ")
		}
		if b.dialect == SQLDialectPostgres {
			fmt.Fprintf(&qb, "$%d", i+2)
		} else {
			qb.WriteByte('?')
		}
		args = append(args, id)
	}
	qb.WriteByte(')')
	rows, err := exec.QueryContext(ctx, qb.String(), args...)
	if err != nil {
		return err
	}
	defer rows.Close()

	chunkState := make(map[string]bool, len(ids))
	for _, id := range ids {
		chunkState[id] = false
	}
	for rows.Next() {
		var (
			id      string
			version int64
			payload sql.RawBytes
		)
		if err := rows.Scan(&id, &version, &payload); err != nil {
			return err
		}
		seen, expected := chunkState[id]
		if version <= 0 || !expected || seen {
			return ErrCorruptStore
		}
		chunkState[id] = true
		out[id] = rawCheckpoint{
			data: bytes.Clone(payload),
			meta: checkpointMeta{exists: true, version: version},
		}
	}
	return rows.Err()
}

func sqlWriteRaw(b *sqlCheckpointBackend, exec sqlQueryExecutor, id string, data []byte) error {
	if len(data) == 0 {
		return ErrCorruptStore
	}
	var query string
	switch b.dialect {
	case SQLDialectPostgres:
		query = `INSERT INTO nex_checkpoints (namespace, id, version, payload)
			VALUES ($1, $2, 1, $3)
			ON CONFLICT (namespace, id) DO UPDATE
			SET version = nex_checkpoints.version + 1, payload = EXCLUDED.payload`
	case SQLDialectSQLite:
		query = `INSERT INTO nex_checkpoints (namespace, id, version, payload)
			VALUES (?, ?, 1, ?)
			ON CONFLICT (namespace, id) DO UPDATE
			SET version = nex_checkpoints.version + 1, payload = excluded.payload`
	default:
		return validateSQLDialect(b.dialect)
	}
	if _, err := exec.ExecContext(context.Background(), query, b.namespace, id, data); err != nil {
		return err
	}
	b.store.checkpointWrites.Add(1)
	return nil
}

// childSQLiteTx reuses an active SQLite write transaction when CoordinationStore
// invokes ProtocolStore on the exact same *sql.DB, avoiding SQLite single-writer
// deadlocks while preserving database-wide transactional serialization.
func childSQLiteTx(parentTx checkpointTx, target *Store) (*sqlCheckpointTx, bool) {
	if target == nil {
		return nil, false
	}
	parentSQL, ok := parentTx.(*sqlCheckpointTx)
	if !ok || parentSQL == nil || parentSQL.tx == nil || parentSQL.backend == nil || parentSQL.readOnly {
		return nil, false
	}
	targetBackend, ok := target.backend.(*sqlCheckpointBackend)
	if !ok || targetBackend == nil {
		return nil, false
	}
	if parentSQL.backend.dialect != SQLDialectSQLite || targetBackend.dialect != SQLDialectSQLite {
		return nil, false
	}
	if parentSQL.backend.db != targetBackend.db {
		return nil, false
	}
	return &sqlCheckpointTx{backend: targetBackend, tx: parentSQL.tx, parent: parentSQL}, true
}
