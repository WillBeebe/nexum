package adapter

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
)

type SQLDialect string

const (
	DialectPostgres SQLDialect = "postgres"
	DialectSQLite   SQLDialect = "sqlite"
)

const sqlSchemaAdvisoryLock int64 = 784392612

// SQLCoordinator is a distributed fencing authority backed by a shared SQL
// lease table (nex_fence_leases). On PostgreSQL, AuthorizeTx acquires FOR SHARE
// inside the caller's destination transaction while StopAndFence acquires
// FOR UPDATE, ensuring all in-flight destination mutations complete before
// StopAndFence returns and preventing stale hosts from committing afterward.
type SQLCoordinator struct {
	db       *sql.DB
	readDB   atomic.Pointer[sql.DB]
	dialect  SQLDialect
	scope    string
	aead     cipher.AEAD
	sqliteMu sync.Mutex
	cfgMu    sync.RWMutex
	sealer   EpochSealer
}

var _ FenceCoordinator = (*SQLCoordinator)(nil)
var _ HandoffReady = (*SQLCoordinator)(nil)

type sqlLeaseRow struct {
	version        int
	state          string
	generation     uint64
	ownerID        string
	tokenSHA256    []byte
	sealedToken    []byte
	admission      string
	checkpointSet  bool
	checkpointGen  uint64
	checkpointHead string
	fenceProof     bool
}

// OpenSQLCoordinator initializes or opens the nex_fence_leases row for scope.
// key must be 32 random bytes and AEAD-seals the active token at rest.
func OpenSQLCoordinator(ctx context.Context, db *sql.DB, dialect SQLDialect, scope string, key []byte) (*SQLCoordinator, error) {
	return OpenSQLCoordinatorWithReadDB(ctx, db, nil, dialect, scope, key)
}

// OpenSQLCoordinatorWithReadDB initializes or opens the nex_fence_leases row
// for scope on db and configures an optional lock-free read-only SQL pool
// readDB (such as a SQLite WAL reader pool or PostgreSQL read-only / replica
// pool) for Current, Historical, Admission, and ReadyForHandoff queries.
// Passing nil for readDB preserves exact single-handle behavior.
func OpenSQLCoordinatorWithReadDB(ctx context.Context, db, readDB *sql.DB, dialect SQLDialect, scope string, key []byte) (*SQLCoordinator, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if db == nil {
		return nil, ErrItem
	}
	if dialect != DialectPostgres && dialect != DialectSQLite {
		return nil, ErrItem
	}
	if err := validateID(scope); err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, ErrStorageKey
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
	c := &SQLCoordinator{
		db:      db,
		dialect: dialect,
		scope:   scope,
		aead:    aead,
	}
	c.readDB.Store(readDB)
	if err := c.initSchemaAndRow(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// SetReadDB configures an optional lock-free read-only SQL pool used by
// Current, Historical, Admission, and ReadyForHandoff. Passing nil disables
// the read pool and routes read-only queries back through the primary handle.
func (c *SQLCoordinator) SetReadDB(readDB *sql.DB) {
	if c == nil {
		return
	}
	c.readDB.Store(readDB)
}

func (c *SQLCoordinator) currentReadDB() *sql.DB {
	if c == nil {
		return nil
	}
	return c.readDB.Load()
}

func (c *SQLCoordinator) selectRowReadOnlyTx(ctx context.Context, rdb *sql.DB) (sqlLeaseRow, error) {
	tx, err := rdb.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return sqlLeaseRow{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	row, err := c.selectRowTx(ctx, tx, "")
	if err != nil {
		return sqlLeaseRow{}, err
	}
	if err := tx.Commit(); err != nil {
		return sqlLeaseRow{}, err
	}
	committed = true
	return row, nil
}

func (c *SQLCoordinator) selectRowForRead(ctx context.Context) (sqlLeaseRow, error) {
	if c.dialect != DialectPostgres && c.dialect != DialectSQLite {
		return sqlLeaseRow{}, ErrItem
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if rdb := c.currentReadDB(); rdb != nil {
		return c.selectRowReadOnlyTx(ctx, rdb)
	}
	if c.dialect == DialectSQLite {
		c.sqliteMu.Lock()
		defer c.sqliteMu.Unlock()
	}
	return c.selectRowDB(ctx)
}

func (c *SQLCoordinator) Scope() string {
	if c == nil {
		return ""
	}
	return c.scope
}

// SetEpochSealer configures an optional destination epoch sealer invoked by
// StopAndFence and ConfirmFenceProof.
func (c *SQLCoordinator) SetEpochSealer(sealer EpochSealer) {
	if c == nil {
		return
	}
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	c.sealer = sealer
}

func (c *SQLCoordinator) currentSealer() EpochSealer {
	if c == nil {
		return nil
	}
	c.cfgMu.RLock()
	defer c.cfgMu.RUnlock()
	return c.sealer
}

func (c *SQLCoordinator) Current() (Fence, error) {
	if c == nil || c.db == nil {
		return Fence{}, ErrFenced
	}
	row, err := c.selectRowForRead(context.Background())
	if errors.Is(err, sql.ErrNoRows) {
		return Fence{}, ErrFenced
	}
	if err != nil {
		return Fence{}, err
	}
	if err := c.validateRow(row); err != nil {
		return Fence{}, err
	}
	if row.state != coordStateActive || row.generation == 0 || row.ownerID == "" {
		return Fence{}, ErrFenced
	}
	return c.fenceFromRow(row)
}

func (c *SQLCoordinator) Historical() (Fence, error) {
	if c == nil || c.db == nil {
		return Fence{}, ErrFenced
	}
	row, err := c.selectRowForRead(context.Background())
	if errors.Is(err, sql.ErrNoRows) {
		return Fence{}, ErrFenced
	}
	if err != nil {
		return Fence{}, err
	}
	if err := c.validateRow(row); err != nil {
		return Fence{}, err
	}
	if row.state != coordStateFencedProven && row.state != coordStateFencedUnproven {
		return Fence{}, ErrFenced
	}
	if row.generation == 0 {
		return Fence{}, ErrFenced
	}
	return c.fenceFromRow(row)
}

func (c *SQLCoordinator) Admission() string {
	if c == nil || c.db == nil {
		return coordAdmissionStopped
	}
	row, err := c.selectRowForRead(context.Background())
	if err != nil {
		return coordAdmissionStopped
	}
	if c.validateRow(row) != nil {
		return coordAdmissionStopped
	}
	if row.state == coordStateActive && row.admission == coordAdmissionOpen {
		return coordAdmissionOpen
	}
	return coordAdmissionStopped
}

func (c *SQLCoordinator) Issue(owner string) (Fence, error) {
	if err := validateID(owner); err != nil {
		return Fence{}, err
	}
	var out Fence
	err := c.withWriteTx(context.Background(), ErrActivation, func(tx *sql.Tx, row sqlLeaseRow) error {
		if row.generation >= 1 {
			if row.state == coordStateActive {
				return ErrConcurrentOwner
			}
			return ErrActivation
		}
		if row.state != coordStateUnissued {
			return ErrActivation
		}
		next, fence, err := c.mintRow(0, owner)
		if err != nil {
			return err
		}
		if err := c.writeRowTx(context.Background(), tx, next); err != nil {
			return err
		}
		out = fence
		return nil
	})
	return out, err
}

func (c *SQLCoordinator) RecordCheckpoint(head string) error {
	if head == "" || strings.TrimSpace(head) == "" {
		return ErrActivation
	}
	return c.withWriteTx(context.Background(), ErrFenced, func(tx *sql.Tx, row sqlLeaseRow) error {
		if row.state != coordStateActive || row.generation == 0 {
			return ErrFenced
		}
		row.checkpointSet = true
		row.checkpointGen = row.generation
		row.checkpointHead = head
		return c.writeRowTx(context.Background(), tx, row)
	})
}

func (c *SQLCoordinator) StopAdmission() error {
	return c.withWriteTx(context.Background(), ErrFenced, func(tx *sql.Tx, row sqlLeaseRow) error {
		if row.state == coordStateUnissued || row.generation == 0 {
			return ErrFenced
		}
		if row.admission == coordAdmissionStopped {
			return nil
		}
		row.admission = coordAdmissionStopped
		return c.writeRowTx(context.Background(), tx, row)
	})
}

func (c *SQLCoordinator) Resume() error {
	return c.withWriteTx(context.Background(), ErrFenced, func(tx *sql.Tx, row sqlLeaseRow) error {
		if row.state != coordStateActive || row.generation == 0 {
			return ErrFenced
		}
		if row.admission != coordAdmissionStopped {
			return ErrActivation
		}
		row.admission = coordAdmissionOpen
		return c.writeRowTx(context.Background(), tx, row)
	})
}

func (c *SQLCoordinator) StopAndFence(owner string) (Fence, error) {
	return c.StopAndFenceContext(context.Background(), owner)
}

func (c *SQLCoordinator) StopAndFenceContext(ctx context.Context, owner string) (Fence, error) {
	if c == nil || c.db == nil {
		return Fence{}, ErrFenced
	}
	if err := validateID(owner); err != nil {
		return Fence{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sealer := c.currentSealer()
	if sealer == nil {
		var out Fence
		err := c.withWriteTx(ctx, ErrFenced, func(tx *sql.Tx, row sqlLeaseRow) error {
			if row.state != coordStateActive || row.generation == 0 || row.ownerID != owner {
				return ErrFenced
			}
			fence, err := c.fenceFromRow(row)
			if err != nil {
				return err
			}
			row.admission = coordAdmissionStopped
			row.state = coordStateFencedProven
			row.fenceProof = true
			if err := c.writeRowTx(ctx, tx, row); err != nil {
				return err
			}
			out = fence
			return nil
		})
		return out, err
	}

	var (
		fencedGen uint64
		out       Fence
	)
	err := c.withWriteTx(ctx, ErrFenced, func(tx *sql.Tx, row sqlLeaseRow) error {
		if row.state != coordStateActive || row.generation == 0 || row.ownerID != owner {
			return ErrFenced
		}
		fence, err := c.fenceFromRow(row)
		if err != nil {
			return err
		}
		row.admission = coordAdmissionStopped
		row.state = coordStateFencedUnproven
		row.fenceProof = false
		if err := c.writeRowTx(ctx, tx, row); err != nil {
			return err
		}
		fencedGen = row.generation
		out = fence
		return nil
	})
	if err != nil {
		return Fence{}, err
	}
	if err := sealer.SealFenceEpoch(ctx, c.scope, fencedGen); err != nil {
		return Fence{}, err
	}
	err = c.withWriteTx(ctx, ErrFenced, func(tx *sql.Tx, row sqlLeaseRow) error {
		if row.generation != fencedGen || row.ownerID != owner {
			return ErrFenced
		}
		if row.state == coordStateFencedProven && row.fenceProof {
			return nil
		}
		if row.state != coordStateFencedUnproven {
			return ErrFenced
		}
		row.state = coordStateFencedProven
		row.fenceProof = true
		return c.writeRowTx(ctx, tx, row)
	})
	if err != nil {
		return Fence{}, err
	}
	return out, nil
}

// ConfirmFenceProof completes epoch sealing for an unproven fenced generation
// so Activate can proceed once destinations have sealed the old generation.
func (c *SQLCoordinator) ConfirmFenceProof(owner string) error {
	return c.ConfirmFenceProofContext(context.Background(), owner)
}

func (c *SQLCoordinator) ConfirmFenceProofContext(ctx context.Context, owner string) error {
	if c == nil || c.db == nil {
		return ErrActivation
	}
	if err := validateID(owner); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var (
		gen           uint64
		alreadyProven bool
	)
	err := c.withWriteTx(ctx, ErrActivation, func(_ *sql.Tx, row sqlLeaseRow) error {
		if row.generation == 0 || row.ownerID != owner || row.admission != coordAdmissionStopped {
			return ErrActivation
		}
		if row.state == coordStateFencedProven && row.fenceProof {
			alreadyProven = true
			return nil
		}
		if row.state != coordStateFencedUnproven {
			return ErrActivation
		}
		gen = row.generation
		return nil
	})
	if err != nil || alreadyProven {
		return err
	}
	if sealer := c.currentSealer(); sealer != nil {
		if err := sealer.SealFenceEpoch(ctx, c.scope, gen); err != nil {
			return err
		}
	}
	return c.withWriteTx(ctx, ErrActivation, func(tx *sql.Tx, row sqlLeaseRow) error {
		if row.generation != gen || row.ownerID != owner || row.admission != coordAdmissionStopped {
			return ErrActivation
		}
		if row.state == coordStateFencedProven && row.fenceProof {
			return nil
		}
		if row.state != coordStateFencedUnproven {
			return ErrActivation
		}
		row.state = coordStateFencedProven
		row.fenceProof = true
		return c.writeRowTx(ctx, tx, row)
	})
}

func (c *SQLCoordinator) DisableFenceProof() error {
	return c.withWriteTx(context.Background(), ErrActivation, func(tx *sql.Tx, row sqlLeaseRow) error {
		row.fenceProof = false
		if row.state == coordStateFencedProven {
			row.state = coordStateFencedUnproven
		}
		if row.tokenSHA256 == nil {
			row.tokenSHA256 = []byte{}
		}
		return c.writeRowTx(context.Background(), tx, row)
	})
}

func (c *SQLCoordinator) Activate(newOwner, observedHead string) (Fence, error) {
	if err := validateID(newOwner); err != nil {
		return Fence{}, err
	}
	if observedHead == "" {
		return Fence{}, ErrActivation
	}
	var out Fence
	err := c.withWriteTx(context.Background(), ErrActivation, func(tx *sql.Tx, row sqlLeaseRow) error {
		if row.generation == 0 || row.state == coordStateUnissued {
			return ErrActivation
		}
		if row.state != coordStateFencedProven || !row.fenceProof || row.admission != coordAdmissionStopped {
			return ErrActivation
		}
		if !row.checkpointSet || row.checkpointHead == "" || row.checkpointGen != row.generation || observedHead != row.checkpointHead {
			return ErrActivation
		}
		next, fence, err := c.mintRow(row.generation, newOwner)
		if err != nil {
			return err
		}
		if err := c.writeRowTx(context.Background(), tx, next); err != nil {
			return err
		}
		out = fence
		return nil
	})
	return out, err
}

func (c *SQLCoordinator) checkAdmit(row sqlLeaseRow, fence Fence) error {
	if err := c.validateRow(row); err != nil {
		return err
	}
	if row.state != coordStateActive || row.generation == 0 || len(row.tokenSHA256) != 32 {
		return ErrFenced
	}
	sum := sha256.Sum256(fence.Token)
	if fence.Generation != row.generation || fence.Owner != row.ownerID || len(fence.Token) != 32 || subtle.ConstantTimeCompare(sum[:], row.tokenSHA256) != 1 {
		return ErrFenced
	}
	if row.admission != coordAdmissionOpen {
		return ErrAdmissionStopped
	}
	return nil
}

// AuthorizeTx checks fence authority inside the caller's SQL transaction tx.
// On PostgreSQL it locks the scope's lease row FOR SHARE, causing concurrent
// StopAndFence calls (which lock FOR UPDATE) to wait until tx commits or rolls
// back, and rejecting any tx after StopAndFence commits. On SQLite it upgrades
// tx to an immediate write lock on the lease row before checking fence state so
// multi-connection / multi-process SQLite WAL callers achieve the same
// linearizability against StopAndFence without mid-transaction lock-upgrade races.
func (c *SQLCoordinator) AuthorizeTx(ctx context.Context, tx *sql.Tx, fence Fence, fn func(*sql.Tx) error) error {
	if c == nil || tx == nil || fn == nil {
		return ErrItem
	}
	if c.dialect != DialectPostgres && c.dialect != DialectSQLite {
		return ErrItem
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if c.dialect == DialectSQLite {
		if _, err := tx.ExecContext(ctx, `UPDATE nex_fence_leases SET version = version WHERE scope = ?`, c.scope); err != nil {
			return err
		}
	}
	row, err := c.selectRowTx(ctx, tx, "FOR SHARE")
	if errors.Is(err, sql.ErrNoRows) {
		return ErrFenced
	}
	if err != nil {
		return err
	}
	if err := c.checkAdmit(row, fence); err != nil {
		return err
	}
	return fn(tx)
}

func (c *SQLCoordinator) Authorize(fence Fence, fn func() error) error {
	if c == nil || c.db == nil || fn == nil {
		return ErrItem
	}
	if c.dialect != DialectPostgres && c.dialect != DialectSQLite {
		return ErrItem
	}
	ctx := context.Background()
	if c.dialect == DialectSQLite {
		c.sqliteMu.Lock()
		defer c.sqliteMu.Unlock()
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := c.AuthorizeTx(ctx, tx, fence, func(_ *sql.Tx) error {
		return fn()
	}); err != nil {
		return err
	}
	return tx.Commit()
}

// ReadyForHandoff reports whether this coordinator is fenced with proof,
// stopped for admission, and holding a non-empty checkpoint head for the
// fenced generation.
func (c *SQLCoordinator) ReadyForHandoff() error {
	if c == nil || c.db == nil {
		return ErrActivation
	}
	row, err := c.selectRowForRead(context.Background())
	if errors.Is(err, sql.ErrNoRows) {
		return ErrActivation
	}
	if err != nil {
		return err
	}
	if err := c.validateRow(row); err != nil {
		return err
	}
	if row.state != coordStateFencedProven || !row.fenceProof || row.admission != coordAdmissionStopped {
		return ErrActivation
	}
	if !row.checkpointSet || row.checkpointHead == "" || row.checkpointGen != row.generation {
		return ErrActivation
	}
	return nil
}
