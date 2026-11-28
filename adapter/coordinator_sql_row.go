package adapter

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
)

func (c *SQLCoordinator) initSchemaAndRow(ctx context.Context) error {
	if c.dialect == DialectSQLite {
		c.sqliteMu.Lock()
		defer c.sqliteMu.Unlock()
	}
	genesisSealed, err := c.sealToken(0, "", nil)
	if err != nil {
		return err
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if c.dialect == DialectPostgres {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, sqlSchemaAdvisoryLock); err != nil {
			return err
		}
		const pgDDL = `CREATE TABLE IF NOT EXISTS nex_fence_leases (
			scope TEXT PRIMARY KEY,
			version INTEGER NOT NULL,
			state TEXT NOT NULL,
			generation BIGINT NOT NULL,
			owner_id TEXT NOT NULL,
			token_sha256 BYTEA NOT NULL,
			sealed_token BYTEA NOT NULL,
			admission TEXT NOT NULL,
			checkpoint_set BOOLEAN NOT NULL,
			checkpoint_gen BIGINT NOT NULL,
			checkpoint_head TEXT NOT NULL,
			fence_proof BOOLEAN NOT NULL
		)`
		if _, err := tx.ExecContext(ctx, pgDDL); err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO nex_fence_leases (scope, version, state, generation, owner_id, token_sha256, sealed_token, admission, checkpoint_set, checkpoint_gen, checkpoint_head, fence_proof)
			 VALUES ($1, $2, $3, 0, '', $4, $5, $6, FALSE, 0, '', FALSE)
			 ON CONFLICT (scope) DO NOTHING`,
			c.scope, Version, coordStateUnissued, []byte{}, genesisSealed, coordAdmissionStopped,
		); err != nil {
			return err
		}
	} else {
		const sqliteDDL = `CREATE TABLE IF NOT EXISTS nex_fence_leases (
			scope TEXT PRIMARY KEY,
			version INTEGER NOT NULL,
			state TEXT NOT NULL,
			generation INTEGER NOT NULL,
			owner_id TEXT NOT NULL,
			token_sha256 BLOB NOT NULL,
			sealed_token BLOB NOT NULL,
			admission TEXT NOT NULL,
			checkpoint_set INTEGER NOT NULL,
			checkpoint_gen INTEGER NOT NULL,
			checkpoint_head TEXT NOT NULL,
			fence_proof INTEGER NOT NULL
		)`
		if _, err := tx.ExecContext(ctx, sqliteDDL); err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO nex_fence_leases (scope, version, state, generation, owner_id, token_sha256, sealed_token, admission, checkpoint_set, checkpoint_gen, checkpoint_head, fence_proof)
			 VALUES (?, ?, ?, 0, '', ?, ?, ?, 0, 0, '', 0)
			 ON CONFLICT (scope) DO NOTHING`,
			c.scope, Version, coordStateUnissued, []byte{}, genesisSealed, coordAdmissionStopped,
		); err != nil {
			return err
		}
	}

	row, err := c.selectRowTx(ctx, tx, "")
	if err != nil {
		return err
	}
	if err := c.validateRow(row); err != nil {
		return err
	}
	return tx.Commit()
}

func (c *SQLCoordinator) tokenAAD(generation uint64, ownerID string) []byte {
	return []byte(fmt.Sprintf("%s/sql-fence/v1/%s/%d/%s", vaultHeader, c.scope, generation, ownerID))
}

func (c *SQLCoordinator) sealToken(generation uint64, ownerID string, token []byte) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, ErrCorrupt
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte(vaultHeader), nonce...)
	out = c.aead.Seal(out, nonce, token, c.tokenAAD(generation, ownerID))
	return out, nil
}

func (c *SQLCoordinator) openToken(row sqlLeaseRow) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, ErrCorrupt
	}
	n := c.aead.NonceSize()
	if len(row.sealedToken) < len(vaultHeader)+n+c.aead.Overhead() {
		return nil, ErrCorrupt
	}
	if string(row.sealedToken[:len(vaultHeader)]) != vaultHeader {
		return nil, ErrVersion
	}
	nonce := row.sealedToken[len(vaultHeader) : len(vaultHeader)+n]
	ct := row.sealedToken[len(vaultHeader)+n:]
	plain, err := c.aead.Open(nil, nonce, ct, c.tokenAAD(row.generation, row.ownerID))
	if err != nil {
		return nil, ErrCorrupt
	}
	if row.generation == 0 {
		if len(plain) != 0 || len(row.tokenSHA256) != 0 {
			clear(plain)
			return nil, ErrCorrupt
		}
		return plain, nil
	}
	if len(plain) != 32 || len(row.tokenSHA256) != 32 {
		clear(plain)
		return nil, ErrCorrupt
	}
	sum := sha256.Sum256(plain)
	if subtle.ConstantTimeCompare(sum[:], row.tokenSHA256) != 1 {
		clear(plain)
		return nil, ErrCorrupt
	}
	return plain, nil
}

func (c *SQLCoordinator) validateRow(row sqlLeaseRow) error {
	if row.version != Version {
		return ErrVersion
	}
	switch row.admission {
	case coordAdmissionOpen, coordAdmissionStopped:
	default:
		return ErrCorrupt
	}
	switch row.state {
	case coordStateUnissued:
		if row.generation != 0 || row.ownerID != "" || len(row.tokenSHA256) != 0 || len(row.sealedToken) == 0 || row.fenceProof || row.admission != coordAdmissionStopped || row.checkpointSet {
			return ErrCorrupt
		}
	case coordStateActive:
		if row.generation == 0 || validateID(row.ownerID) != nil || len(row.tokenSHA256) != 32 || len(row.sealedToken) == 0 || row.fenceProof {
			return ErrCorrupt
		}
	case coordStateFencedUnproven:
		if row.generation == 0 || validateID(row.ownerID) != nil || len(row.tokenSHA256) != 32 || len(row.sealedToken) == 0 || row.fenceProof || row.admission != coordAdmissionStopped {
			return ErrCorrupt
		}
	case coordStateFencedProven:
		if row.generation == 0 || validateID(row.ownerID) != nil || len(row.tokenSHA256) != 32 || len(row.sealedToken) == 0 || !row.fenceProof || row.admission != coordAdmissionStopped {
			return ErrCorrupt
		}
	default:
		return ErrCorrupt
	}
	if row.checkpointSet {
		if row.checkpointHead == "" || strings.TrimSpace(row.checkpointHead) == "" || row.checkpointGen != row.generation {
			return ErrCorrupt
		}
	}
	plain, err := c.openToken(row)
	if err != nil {
		return err
	}
	clear(plain)
	return nil
}

type sqlRowScanner interface {
	Scan(dest ...any) error
}

func (c *SQLCoordinator) scanRow(s sqlRowScanner) (sqlLeaseRow, error) {
	var (
		row      sqlLeaseRow
		gen      int64
		cpGen    int64
		cpSetInt int
		proofInt int
	)
	if c.dialect == DialectPostgres {
		err := s.Scan(
			&row.version,
			&row.state,
			&gen,
			&row.ownerID,
			&row.tokenSHA256,
			&row.sealedToken,
			&row.admission,
			&row.checkpointSet,
			&cpGen,
			&row.checkpointHead,
			&row.fenceProof,
		)
		if err != nil {
			return sqlLeaseRow{}, err
		}
	} else {
		err := s.Scan(
			&row.version,
			&row.state,
			&gen,
			&row.ownerID,
			&row.tokenSHA256,
			&row.sealedToken,
			&row.admission,
			&cpSetInt,
			&cpGen,
			&row.checkpointHead,
			&proofInt,
		)
		if err != nil {
			return sqlLeaseRow{}, err
		}
		row.checkpointSet = cpSetInt != 0
		row.fenceProof = proofInt != 0
	}
	if gen < 0 || cpGen < 0 {
		return sqlLeaseRow{}, ErrCorrupt
	}
	row.generation = uint64(gen)
	row.checkpointGen = uint64(cpGen)
	return row, nil
}

func (c *SQLCoordinator) selectRowTx(ctx context.Context, tx *sql.Tx, pgLockClause string) (sqlLeaseRow, error) {
	const cols = `SELECT version, state, generation, owner_id, token_sha256, sealed_token, admission, checkpoint_set, checkpoint_gen, checkpoint_head, fence_proof FROM nex_fence_leases WHERE scope = `
	if c.dialect == DialectPostgres {
		q := cols + `$1`
		if pgLockClause != "" {
			q += " " + pgLockClause
		}
		return c.scanRow(tx.QueryRowContext(ctx, q, c.scope))
	}
	return c.scanRow(tx.QueryRowContext(ctx, cols+`?`, c.scope))
}

func (c *SQLCoordinator) selectRowDB(ctx context.Context) (sqlLeaseRow, error) {
	const cols = `SELECT version, state, generation, owner_id, token_sha256, sealed_token, admission, checkpoint_set, checkpoint_gen, checkpoint_head, fence_proof FROM nex_fence_leases WHERE scope = `
	if c.dialect == DialectPostgres {
		return c.scanRow(c.db.QueryRowContext(ctx, cols+`$1`, c.scope))
	}
	return c.scanRow(c.db.QueryRowContext(ctx, cols+`?`, c.scope))
}

func (c *SQLCoordinator) writeRowTx(ctx context.Context, tx *sql.Tx, row sqlLeaseRow) error {
	row.version = Version
	if row.generation > uint64(math.MaxInt64) || row.checkpointGen > uint64(math.MaxInt64) {
		return ErrGenerationOverflow
	}
	if err := c.validateRow(row); err != nil {
		return err
	}
	if c.dialect == DialectPostgres {
		res, err := tx.ExecContext(
			ctx,
			`UPDATE nex_fence_leases
			 SET version = $1, state = $2, generation = $3, owner_id = $4, token_sha256 = $5, sealed_token = $6, admission = $7, checkpoint_set = $8, checkpoint_gen = $9, checkpoint_head = $10, fence_proof = $11
			 WHERE scope = $12`,
			row.version,
			row.state,
			int64(row.generation),
			row.ownerID,
			row.tokenSHA256,
			row.sealedToken,
			row.admission,
			row.checkpointSet,
			int64(row.checkpointGen),
			row.checkpointHead,
			row.fenceProof,
			c.scope,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrFenced
		}
		return nil
	}
	cpInt := 0
	if row.checkpointSet {
		cpInt = 1
	}
	proofInt := 0
	if row.fenceProof {
		proofInt = 1
	}
	res, err := tx.ExecContext(
		ctx,
		`UPDATE nex_fence_leases
		 SET version = ?, state = ?, generation = ?, owner_id = ?, token_sha256 = ?, sealed_token = ?, admission = ?, checkpoint_set = ?, checkpoint_gen = ?, checkpoint_head = ?, fence_proof = ?
		 WHERE scope = ?`,
		row.version,
		row.state,
		int64(row.generation),
		row.ownerID,
		row.tokenSHA256,
		row.sealedToken,
		row.admission,
		cpInt,
		int64(row.checkpointGen),
		row.checkpointHead,
		proofInt,
		c.scope,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrFenced
	}
	return nil
}

func (c *SQLCoordinator) withWriteTx(ctx context.Context, missingErr error, fn func(tx *sql.Tx, row sqlLeaseRow) error) error {
	if c == nil || c.db == nil {
		return missingErr
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if c.dialect == DialectSQLite {
		c.sqliteMu.Lock()
		defer c.sqliteMu.Unlock()
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if c.dialect == DialectSQLite {
		// Upgrade deferred SQLite transaction to an immediate write lock before
		// reading so concurrent writers serialize cleanly instead of hitting
		// mid-transaction lock-upgrade failure.
		if _, err := tx.ExecContext(ctx, `UPDATE nex_fence_leases SET version = version WHERE scope = ?`, c.scope); err != nil {
			return err
		}
	}
	row, err := c.selectRowTx(ctx, tx, "FOR UPDATE")
	if errors.Is(err, sql.ErrNoRows) {
		return missingErr
	}
	if err != nil {
		return err
	}
	if err := c.validateRow(row); err != nil {
		return err
	}
	if err := fn(tx, row); err != nil {
		return err
	}
	return tx.Commit()
}

func (c *SQLCoordinator) mintRow(prevGen uint64, owner string) (sqlLeaseRow, Fence, error) {
	if prevGen >= uint64(math.MaxInt64) {
		return sqlLeaseRow{}, Fence{}, ErrGenerationOverflow
	}
	nextGen := prevGen + 1
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return sqlLeaseRow{}, Fence{}, err
	}
	sum := sha256.Sum256(token)
	sealed, err := c.sealToken(nextGen, owner, token)
	if err != nil {
		return sqlLeaseRow{}, Fence{}, err
	}
	row := sqlLeaseRow{
		version:     Version,
		state:       coordStateActive,
		generation:  nextGen,
		ownerID:     owner,
		tokenSHA256: append([]byte(nil), sum[:]...),
		sealedToken: sealed,
		admission:   coordAdmissionOpen,
	}
	fence := Fence{
		Version:    Version,
		Generation: nextGen,
		Owner:      owner,
		Token:      token,
	}
	return row, fence, nil
}

func (c *SQLCoordinator) fenceFromRow(row sqlLeaseRow) (Fence, error) {
	token, err := c.openToken(row)
	if err != nil {
		return Fence{}, err
	}
	return Fence{
		Version:    Version,
		Generation: row.generation,
		Owner:      row.ownerID,
		Token:      token,
	}, nil
}
