package adapter

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"

	"github.com/WillBeebe/nexum/v3/adapter/internal/adaptercore"
	"github.com/WillBeebe/nexum/v3/adapter/internal/adapterw5"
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
	var nonceLen, overhead int64
	var hdrMatch bool
	if c != nil && c.aead != nil {
		nonceLen = int64(c.aead.NonceSize())
		overhead = int64(c.aead.Overhead())
		if len(row.sealedToken) >= len(vaultHeader) {
			hdrMatch = string(row.sealedToken[:len(vaultHeader)]) == vaultHeader
		}
	}
	if err := w5(ErrCorrupt).unit(adapterw5.TrySqlSealedTokenPrecheck(
		c == nil || c.aead == nil, int64(len(row.sealedToken)),
		int64(len(vaultHeader)), nonceLen, overhead, hdrMatch,
	)); err != nil {
		return nil, err
	}
	n := int(nonceLen)
	nonce := row.sealedToken[len(vaultHeader) : len(vaultHeader)+n]
	ct := row.sealedToken[len(vaultHeader)+n:]
	plain, err := c.aead.Open(nil, nonce, ct, c.tokenAAD(row.generation, row.ownerID))
	if err != nil {
		return nil, ErrCorrupt
	}
	var hashMatch bool
	if row.generation != 0 && len(plain) == 32 && len(row.tokenSHA256) == 32 {
		sum := sha256.Sum256(plain)
		hashMatch = subtle.ConstantTimeCompare(sum[:], row.tokenSHA256) == 1
	}
	if err := w5(ErrCorrupt).unit(adapterw5.TrySqlOpenedTokenCheck(row.generation, int64(len(plain)), int64(len(row.tokenSHA256)), hashMatch)); err != nil {
		clear(plain)
		return nil, err
	}
	return plain, nil
}

func (c *SQLCoordinator) validateRow(row sqlLeaseRow) error {
	st, ok := row.toLeaseState()
	if !ok {
		return ErrCorrupt
	}
	res, fErr := adaptercore.TryLeaseValidateRecord(
		int64(row.version), st, 0, int64(len(row.tokenSHA256)), true, len(row.sealedToken) > 0, false,
	)
	if fErr != nil {
		return ErrCorrupt
	}
	if !res.Ok {
		return mapAdapterErr(res.Err, ErrCorrupt)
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
	bRes, fErr := adapterw5.TrySqlRowScanValidate(gen, cpGen)
	bounds, err := unwrapW5(bRes, fErr, ErrCorrupt)
	if err != nil {
		return sqlLeaseRow{}, err
	}
	row.generation = bounds.F0
	row.checkpointGen = bounds.F1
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

func checkSQLRowsAffected(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	return w5(ErrFenced).unit(adapterw5.TrySqlRowAffectedCheck(n))
}

func (c *SQLCoordinator) writeRowTx(ctx context.Context, tx *sql.Tx, row sqlLeaseRow) error {
	row.version = Version
	bRes, fErr := adapterw5.TrySqlRowWriteBounds(row.generation, row.checkpointGen)
	bounds, err := unwrapW5(bRes, fErr, ErrGenerationOverflow)
	if err != nil {
		return err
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
			bounds.F0,
			row.ownerID,
			row.tokenSHA256,
			row.sealedToken,
			row.admission,
			row.checkpointSet,
			bounds.F1,
			row.checkpointHead,
			row.fenceProof,
			c.scope,
		)
		if err != nil {
			return err
		}
		return checkSQLRowsAffected(res)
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
		bounds.F0,
		row.ownerID,
		row.tokenSHA256,
		row.sealedToken,
		row.admission,
		cpInt,
		bounds.F1,
		row.checkpointHead,
		proofInt,
		c.scope,
	)
	if err != nil {
		return err
	}
	return checkSQLRowsAffected(res)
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
	gRes, fErr := adapterw5.TrySqlMintNextGen(prevGen)
	nextGen, err := unwrapW5(gRes, fErr, ErrGenerationOverflow)
	if err != nil {
		return sqlLeaseRow{}, Fence{}, err
	}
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
