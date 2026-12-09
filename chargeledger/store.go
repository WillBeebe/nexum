package chargeledger

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/WillBeebe/nexum/v3/internal/nexum"
)

// SQLDialect selects SQL placeholder and DDL syntax for OpenSQLHost.
type SQLDialect string

const (
	DialectSQLite   SQLDialect = "sqlite"
	DialectPostgres SQLDialect = "postgres"
)

type hostConfig struct {
	dialect     SQLDialect
	ownsDB      bool
	skipPragmas bool
}

// HostOption customizes OpenSQLHost.
type HostOption func(*hostConfig)

// WithDialect selects the SQL dialect for OpenSQLHost (default: DialectSQLite).
func WithDialect(d SQLDialect) HostOption {
	return func(c *hostConfig) {
		if d != "" {
			c.dialect = d
		}
	}
}

// WithCloseDB controls whether Host.Close closes the injected *sql.DB.
// OpenSQLHost defaults to false (caller owns db); OpenMemoryHost defaults to true.
func WithCloseDB(closeOnHostClose bool) HostOption {
	return func(c *hostConfig) { c.ownsDB = closeOnHostClose }
}

// WithSkipPragmas skips SQLite PRAGMA initialization (useful for pre-configured pools).
func WithSkipPragmas(skip bool) HostOption {
	return func(c *hostConfig) { c.skipPragmas = skip }
}

// Host owns a durable, single-writer reference ledger backed by an injected
// *sql.DB (SQLite, PostgreSQL, or in-memory stdlib driver). It never stores
// signing keys.
type Host struct {
	mu               sync.Mutex
	db               *sql.DB
	dialect          SQLDialect
	ownsDB           bool
	memDSN           string
	genesis          Genesis
	genesisHash      Hash
	fail             func(string) error
	verifiedGenesis  []byte
	verifiedStateRaw []byte
	verifiedPrefix   [][32]byte
	verifiedBatches  []Batch
	verifiedParent   Hash
	verifiedState    *State
}

// OpenSQLHost opens or reopens a plaintext chargeledger host on a caller-supplied
// *sql.DB with zero external driver dependencies. The genesis is pinned at
// creation and verified by replay on every open and transaction.
func OpenSQLHost(db *sql.DB, g Genesis, opts ...HostOption) (*Host, error) {
	if db == nil {
		return nil, fmt.Errorf("charge: nil sql.DB")
	}
	if _, err := NewState(g); err != nil {
		return nil, err
	}
	cfg := hostConfig{dialect: DialectSQLite}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.dialect != DialectSQLite && cfg.dialect != DialectPostgres {
		return nil, fmt.Errorf("charge: unsupported sql dialect %q", cfg.dialect)
	}
	// Own caller slices; mutation after Open must not change ledger policy.
	encoded, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}
	var owned Genesis
	if err = json.Unmarshal(encoded, &owned); err != nil {
		return nil, err
	}
	g = owned

	h := &Host{
		db:          db,
		dialect:     cfg.dialect,
		ownsDB:      cfg.ownsDB,
		genesis:     g,
		genesisHash: g.Hash(),
	}

	var initStmts []string
	switch cfg.dialect {
	case DialectSQLite:
		if !cfg.skipPragmas {
			initStmts = append(initStmts,
				"PRAGMA busy_timeout=5000",
				"PRAGMA journal_mode=WAL",
				"PRAGMA synchronous=FULL",
			)
		}
		initStmts = append(initStmts,
			`CREATE TABLE IF NOT EXISTS charge_meta (id INTEGER PRIMARY KEY CHECK(id=1), genesis BLOB NOT NULL, state BLOB NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS charge_batches (height INTEGER PRIMARY KEY, body BLOB NOT NULL)`,
		)
	case DialectPostgres:
		initStmts = append(initStmts,
			`CREATE TABLE IF NOT EXISTS charge_meta (id INTEGER PRIMARY KEY CHECK(id=1), genesis BYTEA NOT NULL, state BYTEA NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS charge_batches (height BIGINT PRIMARY KEY, body BYTEA NOT NULL)`,
		)
	}
	for _, q := range initStmts {
		if _, err = db.Exec(q); err != nil {
			return nil, err
		}
	}

	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var existing []byte
	err = tx.QueryRow("SELECT genesis FROM charge_meta WHERE id=1").Scan(&existing)
	if errors.Is(err, sql.ErrNoRows) {
		s, err := NewState(g)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(s)
		if err != nil {
			return nil, err
		}
		if _, err = tx.Exec(h.insertMetaSQL(), encoded, raw); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if _, _, err = h.read(context.Background()); err != nil {
		return nil, err
	}
	return h, nil
}

// OpenMemoryHost opens an ephemeral in-memory chargeledger Host backed by a
// pure-stdlib transactional database/sql/driver with zero external dependencies.
func OpenMemoryHost(g Genesis) (*Host, error) {
	dsn := fmt.Sprintf("mem:%d", memDriverSeq.Add(1))
	registerMemDB(dsn)
	db, err := sql.Open(memDriverName, dsn)
	if err != nil {
		unregisterMemDB(dsn)
		return nil, err
	}
	db.SetMaxOpenConns(1)
	h, err := OpenSQLHost(db, g, WithDialect(DialectSQLite), WithCloseDB(true))
	if err != nil {
		_ = db.Close()
		unregisterMemDB(dsn)
		return nil, err
	}
	h.memDSN = dsn
	return h, nil
}

func (h *Host) insertMetaSQL() string {
	if h.dialect == DialectPostgres {
		return "INSERT INTO charge_meta(id,genesis,state) VALUES(1,$1,$2)"
	}
	return "INSERT INTO charge_meta(id,genesis,state) VALUES(1,?,?)"
}

func (h *Host) insertBatchSQL() string {
	if h.dialect == DialectPostgres {
		return "INSERT INTO charge_batches(height,body) VALUES($1,$2)"
	}
	return "INSERT INTO charge_batches(height,body) VALUES(?,?)"
}

func (h *Host) updateStateSQL() string {
	if h.dialect == DialectPostgres {
		return "UPDATE charge_meta SET state=$1 WHERE id=1"
	}
	return "UPDATE charge_meta SET state=? WHERE id=1"
}

func (h *Host) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	var err error
	if h.ownsDB && h.db != nil {
		err = h.db.Close()
	}
	if h.memDSN != "" {
		unregisterMemDB(h.memDSN)
		h.memDSN = ""
	}
	return err
}

func (h *Host) load(ctx context.Context, tx *sql.Tx) (History, *State, error) {
	var genesis, state []byte
	if err := tx.QueryRowContext(ctx, "SELECT genesis,state FROM charge_meta WHERE id=1").Scan(&genesis, &state); err != nil {
		return History{}, nil, err
	}
	var history History
	if err := json.Unmarshal(genesis, &history.Genesis); err != nil {
		return history, nil, ErrHistory
	}
	if history.Genesis.Hash() != h.genesisHash {
		return history, nil, ErrHistory
	}
	rows, err := tx.QueryContext(ctx, "SELECT height,body FROM charge_batches ORDER BY height")
	if err != nil {
		return history, nil, err
	}
	var prefixHashes [][32]byte
	var prevPrefix [32]byte
	genesisMatches := h.verifiedState != nil && bytes.Equal(genesis, h.verifiedGenesis)
	prefixMatched := 0
	for rows.Next() {
		var height uint64
		var body []byte
		if err = rows.Scan(&height, &body); err != nil {
			rows.Close()
			return history, nil, err
		}
		idx := len(history.Batches)
		if height != uint64(idx+1) {
			rows.Close()
			return history, nil, ErrHistory
		}
		hsum := sha256.New()
		hsum.Write(prevPrefix[:])
		var hb [12]byte
		binary.BigEndian.PutUint64(hb[:8], height)
		binary.BigEndian.PutUint32(hb[8:], uint32(len(body)))
		hsum.Write(hb[:])
		hsum.Write(body)
		copy(prevPrefix[:], hsum.Sum(nil))
		prefixHashes = append(prefixHashes, prevPrefix)

		if genesisMatches && prefixMatched == idx && idx < len(h.verifiedPrefix) && prevPrefix == h.verifiedPrefix[idx] {
			history.Batches = append(history.Batches, h.verifiedBatches[idx])
			prefixMatched++
			continue
		}
		var b Batch
		if json.Unmarshal(body, &b) != nil || b.Header.Height != height {
			rows.Close()
			return history, nil, ErrHistory
		}
		history.Batches = append(history.Batches, b)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return history, nil, err
	}
	canExtend := genesisMatches && prefixMatched == len(h.verifiedPrefix)
	if canExtend && len(history.Batches) == len(h.verifiedPrefix) && bytes.Equal(state, h.verifiedStateRaw) {
		return history, h.verifiedState.clone(), nil
	}
	var s *State
	if canExtend {
		s = h.verifiedState.clone()
		parent := h.verifiedParent
		for _, b := range history.Batches[len(h.verifiedPrefix):] {
			s, err = verifyBatch(history.Genesis, s, parent, b)
			if err != nil {
				return history, nil, err
			}
			parent = batchHash(b)
		}
	} else {
		s, err = VerifyHistory(history, h.genesisHash)
		if err != nil {
			return history, nil, err
		}
	}
	if err = s.ValidateCharges(); err != nil {
		return history, nil, fmt.Errorf("%w: replayed charges: %v", ErrHistory, err)
	}
	if err = s.conservation(history.Genesis); err != nil {
		return history, nil, fmt.Errorf("%w: replayed accounting: %v", ErrHistory, err)
	}
	var cached State
	if json.Unmarshal(state, &cached) != nil {
		return history, nil, ErrHistory
	}
	// Replay is authoritative. A corrupt cache is rejected before its
	// quantities can be hashed or treated as zero usage.
	if err = cached.ValidateCharges(); err != nil {
		return history, nil, fmt.Errorf("%w: cached charges: %v", ErrHistory, err)
	}
	if !equalState(s, &cached) {
		return history, nil, ErrHistory
	}
	h.verifiedGenesis = append([]byte(nil), genesis...)
	h.verifiedStateRaw = append([]byte(nil), state...)
	h.verifiedPrefix = prefixHashes
	h.verifiedBatches = append([]Batch(nil), history.Batches...)
	h.verifiedParent = h.genesisHash
	if len(history.Batches) > 0 {
		h.verifiedParent = batchHash(history.Batches[len(history.Batches)-1])
	}
	h.verifiedState = s.clone()
	return history, s, nil
}
func (h *Host) read(ctx context.Context) (History, *State, error) {
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return History{}, nil, err
	}
	defer tx.Rollback()
	history, s, err := h.load(ctx, tx)
	if err != nil {
		return history, nil, err
	}
	return history, s, tx.Commit()
}
func (h *Host) Snapshot(ctx context.Context) (*State, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, s, err := h.read(ctx)
	return s, err
}
func (h *Host) Export(ctx context.Context) (History, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	history, _, err := h.read(ctx)
	if err != nil {
		return History{}, err
	}
	return cloneHistory(history), nil
}

func cloneHistory(h History) History {
	out := History{
		Genesis: Genesis{
			Version:     h.Genesis.Version,
			NetworkID:   h.Genesis.NetworkID,
			Resources:   append([]Resource(nil), h.Genesis.Resources...),
			Grants:      append([]BudgetGrant(nil), h.Genesis.Grants...),
			MaxLive:     h.Genesis.MaxLive,
			MaxCommands: h.Genesis.MaxCommands,
			Difficulty:  h.Genesis.Difficulty,
		},
		Batches: make([]Batch, len(h.Batches)),
	}
	for i, b := range h.Batches {
		cmds := make([][]byte, len(b.Commands))
		for j, c := range b.Commands {
			cmds[j] = append([]byte(nil), c...)
		}
		out.Batches[i] = Batch{
			Header:   b.Header,
			Seal:     b.Seal,
			Commands: cmds,
			Receipts: append([]Receipt(nil), b.Receipts...),
		}
	}
	return out
}

// Submit returns only durable committed results. Exact retries do not advance
// height. Call Advance to make progress when idle, including after invalid
// submissions; invalid proposals must not partially commit their expirations.
func (h *Host) Submit(ctx context.Context, c nexum.ChargeCommand) (Result, error) {
	results, err := h.Commit(ctx, []nexum.ChargeCommand{c})
	if err != nil {
		return Result{}, err
	}
	return results[0], nil
}
func (h *Host) Advance(ctx context.Context) error { _, err := h.Commit(ctx, nil); return err }

// Commit atomically applies a successful command list and all due expirations.
// Mixed cached/new lists are rejected; retry commands individually to obtain
// cached results. Duplicate operations within a new batch are invalid.
func (h *Host) Commit(ctx context.Context, commands []nexum.ChargeCommand) ([]Result, error) {
	if len(commands) > int(h.genesis.MaxCommands) {
		return nil, ErrCapacity
	}
	wires := make([][]byte, len(commands))
	for i, c := range commands {
		b, err := c.MarshalBinary()
		if err != nil {
			return nil, err
		}
		wires[i] = b
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	history, s, err := h.load(ctx, tx)
	if err != nil {
		return nil, err
	}
	// Authenticate before lookup, using the immutable wire snapshot.
	for _, wire := range wires {
		c, err := nexum.DecodeChargeCommand(wire)
		if err != nil {
			return nil, err
		}
		if c.NetworkID != h.genesis.NetworkID {
			return nil, nexum.ErrChargeTerms
		}
		// A capture may depend on an authorization earlier in this batch.
		if _, ok := s.Charges[id(c.ChargeID)]; !ok && c.Action != nexum.ChargeAuthorize {
			continue
		}
		r, ok, err := s.cached(c)
		if err != nil {
			return nil, err
		}
		if ok {
			if len(wires) != 1 {
				return nil, ErrRequest
			}
			result, err := resultAt(history, r)
			if err != nil {
				return nil, err
			}
			return []Result{result}, nil
		}
	}
	parent := h.genesisHash
	if len(history.Batches) > 0 {
		parent = batchHash(history.Batches[len(history.Batches)-1])
	}
	batch, next, err := build(h.genesis, s, parent, wires)
	if err != nil {
		return nil, err
	}
	if _, err = verifyBatch(h.genesis, s, parent, batch); err != nil {
		return nil, err
	}
	if h.fail != nil {
		if err = h.fail("before-write"); err != nil {
			return nil, err
		}
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return nil, err
	}
	state, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, h.insertBatchSQL(), next.Height, body); err != nil {
		return nil, err
	}
	if h.fail != nil {
		if err = h.fail("after-batch-write"); err != nil {
			return nil, err
		}
	}
	if _, err = tx.ExecContext(ctx, h.updateStateSQL(), state); err != nil {
		return nil, err
	}
	if h.fail != nil {
		if err = h.fail("before-commit"); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if h.fail != nil {
		if err = h.fail("after-commit"); err != nil {
			return nil, err
		}
	}
	history.Batches = append(history.Batches, batch)
	results := make([]Result, 0, len(wires))
	for _, wire := range wires {
		c, err := nexum.DecodeChargeCommand(wire)
		if err != nil {
			return nil, err
		}
		r, ok, err := next.cached(c)
		if err != nil || !ok {
			return nil, ErrHistory
		}
		result, err := resultAt(history, r)
		if err != nil {
			return nil, err
		}
		results = append(results, result)
	}
	return results, nil
}

// ---------------------------------------------------------------------------
// Zero-dependency pure-Go in-memory database/sql/driver for OpenMemoryHost.
// ---------------------------------------------------------------------------

const memDriverName = "nexum_chargeledger_mem"

var (
	memDriverMu       sync.Mutex
	memDriverRegistry = map[string]*memLedgerDB{}
	memDriverSeq      atomic.Int64
)

func init() {
	sql.Register(memDriverName, &memLedgerDriver{})
}

func registerMemDB(dsn string) *memLedgerDB {
	memDriverMu.Lock()
	defer memDriverMu.Unlock()
	if db, ok := memDriverRegistry[dsn]; ok {
		return db
	}
	db := &memLedgerDB{batches: map[uint64][]byte{}}
	memDriverRegistry[dsn] = db
	return db
}

func unregisterMemDB(dsn string) {
	memDriverMu.Lock()
	delete(memDriverRegistry, dsn)
	memDriverMu.Unlock()
}

type memLedgerSnapshot struct {
	metaPresent bool
	genesis     []byte
	state       []byte
	batches     map[uint64][]byte
}

func (s memLedgerSnapshot) clone() memLedgerSnapshot {
	out := memLedgerSnapshot{
		metaPresent: s.metaPresent,
		genesis:     append([]byte(nil), s.genesis...),
		state:       append([]byte(nil), s.state...),
		batches:     make(map[uint64][]byte, len(s.batches)),
	}
	for k, v := range s.batches {
		out.batches[k] = append([]byte(nil), v...)
	}
	return out
}

type memLedgerDB struct {
	writeMu     sync.Mutex
	dataMu      sync.Mutex
	metaPresent bool
	genesis     []byte
	state       []byte
	batches     map[uint64][]byte
	onCommit    func(memLedgerSnapshot) error
}

func (d *memLedgerDB) snapshot() memLedgerSnapshot {
	d.dataMu.Lock()
	defer d.dataMu.Unlock()
	return memLedgerSnapshot{
		metaPresent: d.metaPresent,
		genesis:     d.genesis,
		state:       d.state,
		batches:     d.batches,
	}.clone()
}

func (d *memLedgerDB) applyCommit(snap memLedgerSnapshot) error {
	if d.onCommit != nil {
		if err := d.onCommit(snap.clone()); err != nil {
			return err
		}
	}
	d.dataMu.Lock()
	d.metaPresent = snap.metaPresent
	d.genesis = append([]byte(nil), snap.genesis...)
	d.state = append([]byte(nil), snap.state...)
	d.batches = make(map[uint64][]byte, len(snap.batches))
	for k, v := range snap.batches {
		d.batches[k] = append([]byte(nil), v...)
	}
	d.dataMu.Unlock()
	return nil
}

type memLedgerDriver struct{}

func (d *memLedgerDriver) Open(dsn string) (driver.Conn, error) {
	memDriverMu.Lock()
	backing, ok := memDriverRegistry[dsn]
	memDriverMu.Unlock()
	if !ok {
		return nil, fmt.Errorf("charge: unknown memory ledger dsn %q", dsn)
	}
	return &memLedgerConn{db: backing}, nil
}

type memLedgerConn struct {
	db *memLedgerDB
	tx *memLedgerTx
}

func (c *memLedgerConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("charge: Prepare unsupported")
}

func (c *memLedgerConn) Close() error {
	if c.tx != nil {
		_ = c.tx.Rollback()
	}
	return nil
}

func (c *memLedgerConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *memLedgerConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if c.tx != nil {
		return nil, errors.New("charge: nested transaction")
	}
	if !opts.ReadOnly {
		c.db.writeMu.Lock()
	}
	tx := &memLedgerTx{
		conn:     c,
		readOnly: opts.ReadOnly,
		snap:     c.db.snapshot(),
	}
	c.tx = tx
	return tx, nil
}

func (c *memLedgerConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	q := strings.TrimSpace(query)
	upper := strings.ToUpper(q)
	if strings.HasPrefix(upper, "PRAGMA ") || strings.HasPrefix(upper, "CREATE TABLE ") {
		return driver.RowsAffected(0), nil
	}
	if c.tx != nil {
		if c.tx.readOnly {
			return nil, errors.New("charge: write inside read-only transaction")
		}
		return execOnSnap(&c.tx.snap, upper, args)
	}
	c.db.writeMu.Lock()
	defer c.db.writeMu.Unlock()
	snap := c.db.snapshot()
	res, err := execOnSnap(&snap, upper, args)
	if err != nil {
		return nil, err
	}
	if err := c.db.applyCommit(snap); err != nil {
		return nil, err
	}
	return res, nil
}

func (c *memLedgerConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	upper := strings.ToUpper(strings.TrimSpace(query))
	var snap memLedgerSnapshot
	if c.tx != nil {
		snap = c.tx.snap
	} else {
		snap = c.db.snapshot()
	}
	switch {
	case strings.HasPrefix(upper, "SELECT GENESIS FROM CHARGE_META"):
		if !snap.metaPresent {
			return &memLedgerRows{cols: []string{"genesis"}}, nil
		}
		return &memLedgerRows{
			cols: []string{"genesis"},
			rows: [][]driver.Value{{append([]byte(nil), snap.genesis...)}},
		}, nil
	case strings.HasPrefix(upper, "SELECT GENESIS,STATE FROM CHARGE_META"):
		if !snap.metaPresent {
			return &memLedgerRows{cols: []string{"genesis", "state"}}, nil
		}
		return &memLedgerRows{
			cols: []string{"genesis", "state"},
			rows: [][]driver.Value{{append([]byte(nil), snap.genesis...), append([]byte(nil), snap.state...)}},
		}, nil
	case strings.HasPrefix(upper, "SELECT HEIGHT,BODY FROM CHARGE_BATCHES"):
		heights := make([]uint64, 0, len(snap.batches))
		for h := range snap.batches {
			heights = append(heights, h)
		}
		sort.Slice(heights, func(i, j int) bool { return heights[i] < heights[j] })
		rows := make([][]driver.Value, 0, len(heights))
		for _, h := range heights {
			rows = append(rows, []driver.Value{int64(h), append([]byte(nil), snap.batches[h]...)})
		}
		return &memLedgerRows{cols: []string{"height", "body"}, rows: rows}, nil
	default:
		return nil, fmt.Errorf("charge: unsupported query %q", query)
	}
}

func execOnSnap(snap *memLedgerSnapshot, upper string, args []driver.NamedValue) (driver.Result, error) {
	switch {
	case strings.HasPrefix(upper, "INSERT INTO CHARGE_META"):
		if len(args) != 2 {
			return nil, fmt.Errorf("charge: insert meta expects 2 args, got %d", len(args))
		}
		if snap.metaPresent {
			return nil, errors.New("charge: duplicate meta row")
		}
		gen, ok1 := asBytes(args[0].Value)
		st, ok2 := asBytes(args[1].Value)
		if !ok1 || !ok2 {
			return nil, errors.New("charge: meta args must be bytes")
		}
		snap.metaPresent = true
		snap.genesis = gen
		snap.state = st
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(upper, "INSERT INTO CHARGE_BATCHES"):
		if len(args) != 2 {
			return nil, fmt.Errorf("charge: insert batch expects 2 args, got %d", len(args))
		}
		h, ok1 := asUint64(args[0].Value)
		body, ok2 := asBytes(args[1].Value)
		if !ok1 || !ok2 {
			return nil, errors.New("charge: batch args invalid")
		}
		if _, exists := snap.batches[h]; exists {
			return nil, fmt.Errorf("charge: duplicate batch height %d", h)
		}
		snap.batches[h] = body
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(upper, "UPDATE CHARGE_META SET STATE"):
		if len(args) != 1 {
			return nil, fmt.Errorf("charge: update state expects 1 arg, got %d", len(args))
		}
		if !snap.metaPresent {
			return driver.RowsAffected(0), nil
		}
		st, ok := asBytes(args[0].Value)
		if !ok {
			return nil, errors.New("charge: state arg must be bytes")
		}
		snap.state = st
		return driver.RowsAffected(1), nil
	default:
		return nil, fmt.Errorf("charge: unsupported exec %q", upper)
	}
}

func asBytes(v any) ([]byte, bool) {
	switch x := v.(type) {
	case []byte:
		return append([]byte(nil), x...), true
	case string:
		return []byte(x), true
	default:
		return nil, false
	}
}

func asUint64(v any) (uint64, bool) {
	switch x := v.(type) {
	case int64:
		if x < 0 {
			return 0, false
		}
		return uint64(x), true
	case uint64:
		return x, true
	default:
		return 0, false
	}
}

type memLedgerTx struct {
	conn     *memLedgerConn
	readOnly bool
	snap     memLedgerSnapshot
	done     bool
}

func (t *memLedgerTx) Commit() error {
	if t.done {
		return errors.New("charge: tx already closed")
	}
	t.done = true
	t.conn.tx = nil
	if t.readOnly {
		return nil
	}
	defer t.conn.db.writeMu.Unlock()
	return t.conn.db.applyCommit(t.snap)
}

func (t *memLedgerTx) Rollback() error {
	if t.done {
		return nil
	}
	t.done = true
	t.conn.tx = nil
	if !t.readOnly {
		t.conn.db.writeMu.Unlock()
	}
	return nil
}

type memLedgerRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *memLedgerRows) Columns() []string { return r.cols }
func (r *memLedgerRows) Close() error      { return nil }
func (r *memLedgerRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}
