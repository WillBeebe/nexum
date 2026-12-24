package adapter

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/WillBeebe/nexum/v3/adapter/internal/adaptercore"
)

type SQLDialect string

const (
	DialectPostgres SQLDialect = "postgres"
	DialectSQLite   SQLDialect = "sqlite"
)

const sqlSchemaAdvisoryLock int64 = 784392612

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

func (r sqlLeaseRow) toLeaseState() (adaptercore.LeaseState, bool) {
	st, ok1 := boundUTF8(r.state, 32)
	ow, ok2 := boundUTF8(r.ownerID, 256)
	ad, ok3 := boundUTF8(r.admission, 32)
	if !ok1 || !ok2 || !ok3 {
		return adaptercore.LeaseState{}, false
	}
	return adaptercore.LeaseState{
		State: st, Generation: r.generation, OwnerId: ow, Admission: ad,
		CheckpointSet: r.checkpointSet, CheckpointGen: r.checkpointGen,
		CheckpointHeadNonblank: strings.TrimSpace(r.checkpointHead) != "",
		FenceProof:             r.fenceProof, HasToken: len(r.tokenSHA256) == 32,
	}, true
}

func (r *sqlLeaseRow) applyLeaseState(st adaptercore.LeaseState) {
	r.state = st.State
	r.generation = st.Generation
	r.ownerID = st.OwnerId
	r.admission = st.Admission
	r.fenceProof = st.FenceProof
	r.checkpointSet = st.CheckpointSet
	r.checkpointGen = st.CheckpointGen
	if !st.CheckpointSet {
		r.checkpointHead = ""
	}
}

func OpenSQLCoordinator(ctx context.Context, db *sql.DB, dialect SQLDialect, scope string, key []byte) (*SQLCoordinator, error) {
	return OpenSQLCoordinatorWithReadDB(ctx, db, nil, dialect, scope, key)
}

func OpenSQLCoordinatorWithReadDB(ctx context.Context, db, readDB *sql.DB, dialect SQLDialect, scope string, key []byte) (*SQLCoordinator, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if db == nil || (dialect != DialectPostgres && dialect != DialectSQLite) {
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
	c := &SQLCoordinator{db: db, dialect: dialect, scope: scope, aead: aead}
	c.readDB.Store(readDB)
	if err := c.initSchemaAndRow(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *SQLCoordinator) SetReadDB(readDB *sql.DB) {
	if c != nil {
		c.readDB.Store(readDB)
	}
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

func (c *SQLCoordinator) readValidatedForRead(missingErr error) (sqlLeaseRow, adaptercore.LeaseState, error) {
	if c == nil || c.db == nil {
		return sqlLeaseRow{}, adaptercore.LeaseState{}, missingErr
	}
	row, err := c.selectRowForRead(context.Background())
	if errors.Is(err, sql.ErrNoRows) {
		return sqlLeaseRow{}, adaptercore.LeaseState{}, missingErr
	}
	if err != nil {
		return sqlLeaseRow{}, adaptercore.LeaseState{}, err
	}
	if err := c.validateRow(row); err != nil {
		return sqlLeaseRow{}, adaptercore.LeaseState{}, err
	}
	st, ok := row.toLeaseState()
	if !ok {
		return sqlLeaseRow{}, adaptercore.LeaseState{}, ErrCorrupt
	}
	return row, st, nil
}

func (c *SQLCoordinator) Current() (Fence, error) {
	row, st, err := c.readValidatedForRead(ErrFenced)
	if err != nil {
		return Fence{}, err
	}
	res, fErr := adaptercore.TryLeaseCheckCurrent(st)
	if fErr != nil || !res.Ok {
		return Fence{}, ErrFenced
	}
	return c.fenceFromRow(row)
}

func (c *SQLCoordinator) Historical() (Fence, error) {
	row, st, err := c.readValidatedForRead(ErrFenced)
	if err != nil {
		return Fence{}, err
	}
	res, fErr := adaptercore.TryLeaseCheckHistorical(st)
	if fErr != nil || !res.Ok {
		return Fence{}, ErrFenced
	}
	return c.fenceFromRow(row)
}

func (c *SQLCoordinator) Admission() string {
	_, st, err := c.readValidatedForRead(ErrFenced)
	if err != nil {
		return coordAdmissionStopped
	}
	mode, fErr := adaptercore.TryLeaseEffectiveAdmission(st)
	if fErr != nil {
		return coordAdmissionStopped
	}
	return mode
}

func (c *SQLCoordinator) Issue(owner string) (Fence, error) {
	ow, ok := boundUTF8(owner, 256)
	if !ok || validateID(owner) != nil {
		return Fence{}, ErrItem
	}
	var out Fence
	err := c.withWriteTx(context.Background(), ErrActivation, func(tx *sql.Tx, row sqlLeaseRow) error {
		st, ok := row.toLeaseState()
		if !ok {
			return ErrActivation
		}
		res, fErr := adaptercore.TryLeaseStepIssue(st, ow, uint64(math.MaxInt64))
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrActivation)
		}
		next, fence, err := c.mintRow(row.generation, owner)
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
	if strings.TrimSpace(head) == "" {
		return ErrActivation
	}
	return c.withWriteTx(context.Background(), ErrFenced, func(tx *sql.Tx, row sqlLeaseRow) error {
		st, ok := row.toLeaseState()
		if !ok {
			return ErrFenced
		}
		res, fErr := adaptercore.TryLeaseStepRecordCheckpoint(st, true)
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrFenced)
		}
		row.applyLeaseState(res.Val)
		row.checkpointHead = head
		return c.writeRowTx(context.Background(), tx, row)
	})
}

func (c *SQLCoordinator) StopAdmission() error {
	return c.withWriteTx(context.Background(), ErrFenced, func(tx *sql.Tx, row sqlLeaseRow) error {
		st, ok := row.toLeaseState()
		if !ok {
			return ErrFenced
		}
		res, fErr := adaptercore.TryLeaseStepStopAdmission(st)
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrFenced)
		}
		if !res.Val.F1 {
			return nil
		}
		row.applyLeaseState(res.Val.F0)
		return c.writeRowTx(context.Background(), tx, row)
	})
}

func (c *SQLCoordinator) Resume() error {
	return c.withWriteTx(context.Background(), ErrFenced, func(tx *sql.Tx, row sqlLeaseRow) error {
		st, ok := row.toLeaseState()
		if !ok {
			return ErrFenced
		}
		res, fErr := adaptercore.TryLeaseStepResume(st)
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrActivation)
		}
		row.applyLeaseState(res.Val)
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
	ow, ok := boundUTF8(owner, 256)
	if !ok || validateID(owner) != nil {
		return Fence{}, ErrItem
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sealer := c.currentSealer()
	var fencedGen uint64
	var out Fence
	err := c.withWriteTx(ctx, ErrFenced, func(tx *sql.Tx, row sqlLeaseRow) error {
		st, ok := row.toLeaseState()
		if !ok {
			return ErrFenced
		}
		res, fErr := adaptercore.TryLeaseStepStopAndFence(st, ow, sealer != nil)
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrFenced)
		}
		fence, err := c.fenceFromRow(row)
		if err != nil {
			return err
		}
		row.applyLeaseState(res.Val)
		if err := c.writeRowTx(ctx, tx, row); err != nil {
			return err
		}
		fencedGen = row.generation
		out = fence
		return nil
	})
	if err != nil || sealer == nil {
		return out, err
	}
	if err := sealer.SealFenceEpoch(ctx, c.scope, fencedGen); err != nil {
		return Fence{}, err
	}
	err = c.withWriteTx(ctx, ErrFenced, func(tx *sql.Tx, row sqlLeaseRow) error {
		st, ok := row.toLeaseState()
		if !ok {
			return ErrFenced
		}
		res, fErr := adaptercore.TryLeaseStepConfirmFenceCheck(st, ow, true, fencedGen, false, "ErrFenced")
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrFenced)
		}
		if res.Val.F1 {
			return nil
		}
		row.applyLeaseState(res.Val.F0)
		return c.writeRowTx(ctx, tx, row)
	})
	if err != nil {
		return Fence{}, err
	}
	return out, nil
}

func (c *SQLCoordinator) ConfirmFenceProof(owner string) error {
	return c.ConfirmFenceProofContext(context.Background(), owner)
}

func (c *SQLCoordinator) ConfirmFenceProofContext(ctx context.Context, owner string) error {
	if c == nil || c.db == nil {
		return ErrActivation
	}
	ow, ok := boundUTF8(owner, 256)
	if !ok || validateID(owner) != nil {
		return ErrItem
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var gen uint64
	var alreadyProven bool
	err := c.withWriteTx(ctx, ErrActivation, func(_ *sql.Tx, row sqlLeaseRow) error {
		st, ok := row.toLeaseState()
		if !ok {
			return ErrActivation
		}
		res, fErr := adaptercore.TryLeaseStepConfirmFenceCheck(st, ow, false, 0, true, "ErrActivation")
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrActivation)
		}
		alreadyProven = res.Val.F1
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
		st, ok := row.toLeaseState()
		if !ok {
			return ErrActivation
		}
		res, fErr := adaptercore.TryLeaseStepConfirmFenceCheck(st, ow, true, gen, true, "ErrActivation")
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrActivation)
		}
		if res.Val.F1 {
			return nil
		}
		row.applyLeaseState(res.Val.F0)
		return c.writeRowTx(ctx, tx, row)
	})
}

func (c *SQLCoordinator) DisableFenceProof() error {
	return c.withWriteTx(context.Background(), ErrActivation, func(tx *sql.Tx, row sqlLeaseRow) error {
		st, ok := row.toLeaseState()
		if !ok {
			return ErrActivation
		}
		next, fErr := adaptercore.TryLeaseStepDisableFenceProof(st)
		if fErr != nil {
			return ErrActivation
		}
		row.applyLeaseState(next)
		if row.tokenSHA256 == nil {
			row.tokenSHA256 = []byte{}
		}
		return c.writeRowTx(context.Background(), tx, row)
	})
}

func (c *SQLCoordinator) Activate(newOwner, observedHead string) (Fence, error) {
	ow, ok := boundUTF8(newOwner, 256)
	if !ok || validateID(newOwner) != nil {
		return Fence{}, ErrItem
	}
	if observedHead == "" {
		return Fence{}, ErrActivation
	}
	var out Fence
	err := c.withWriteTx(context.Background(), ErrActivation, func(tx *sql.Tx, row sqlLeaseRow) error {
		st, ok := row.toLeaseState()
		if !ok {
			return ErrActivation
		}
		res, fErr := adaptercore.TryLeaseStepActivate(st, ow, true, observedHead == row.checkpointHead, uint64(math.MaxInt64))
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrActivation)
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
	st, ok := row.toLeaseState()
	ow, ok2 := boundUTF8(fence.Owner, 256)
	if !ok || !ok2 {
		return ErrFenced
	}
	sum := sha256.Sum256(fence.Token)
	tokenMatch := len(row.tokenSHA256) == 32 && len(fence.Token) == 32 && subtle.ConstantTimeCompare(sum[:], row.tokenSHA256) == 1
	res, fErr := adaptercore.TryLeaseCheckAdmit(st, fence.Generation, ow, tokenMatch)
	if fErr != nil || !res.Ok {
		return mapAdapterErr(res.Err, ErrFenced)
	}
	return nil
}

func (c *SQLCoordinator) AuthorizeTx(ctx context.Context, tx *sql.Tx, fence Fence, fn func(*sql.Tx) error) error {
	if c == nil || tx == nil || fn == nil || (c.dialect != DialectPostgres && c.dialect != DialectSQLite) {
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
	if c == nil || c.db == nil || fn == nil || (c.dialect != DialectPostgres && c.dialect != DialectSQLite) {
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
	if err := c.AuthorizeTx(ctx, tx, fence, func(_ *sql.Tx) error { return fn() }); err != nil {
		return err
	}
	return tx.Commit()
}

func (c *SQLCoordinator) ReadyForHandoff() error {
	_, st, err := c.readValidatedForRead(ErrActivation)
	if err != nil {
		return err
	}
	res, fErr := adaptercore.TryLeaseReadyForHandoff(st)
	if fErr != nil || !res.Ok {
		return ErrActivation
	}
	return nil
}
