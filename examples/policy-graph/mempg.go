package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
)

// Self-contained stdlib database/sql/driver simulating shared PostgreSQL
// nex_checkpoints with blocking pg_advisory_xact_lock and atomic transactions.

var (
	memPGRegistryMu sync.Mutex
	memPGRegistry   = make(map[string]*memPGCluster)
	memPGSeq        atomic.Int64
)

func init() {
	sql.Register(memPGDriverName, &memPGDriver{})
}

type memPGRowKey struct {
	namespace string
	id        string
}

type memPGRow struct {
	version int64
	payload []byte
}

type memPGCluster struct {
	dsn string

	dataMu        sync.Mutex
	schemaCreated bool
	rows          map[memPGRowKey]memPGRow

	lockMu    sync.Mutex
	locks     map[int64]chan struct{}
	lockOwner map[int64]*memPGTx
}

func newMemPGCluster() *memPGCluster {
	dsn := fmt.Sprintf("mem-pg-%d", memPGSeq.Add(1))
	c := &memPGCluster{
		dsn:       dsn,
		rows:      make(map[memPGRowKey]memPGRow),
		locks:     make(map[int64]chan struct{}),
		lockOwner: make(map[int64]*memPGTx),
	}
	memPGRegistryMu.Lock()
	memPGRegistry[dsn] = c
	memPGRegistryMu.Unlock()
	return c
}

func (c *memPGCluster) cleanup() {
	memPGRegistryMu.Lock()
	delete(memPGRegistry, c.dsn)
	memPGRegistryMu.Unlock()
}

func (c *memPGCluster) namespaceRowCounts() map[string]int {
	c.dataMu.Lock()
	defer c.dataMu.Unlock()
	counts := make(map[string]int)
	for k := range c.rows {
		counts[k.namespace]++
	}
	return counts
}

func (c *memPGCluster) acquireAdvisoryLock(ctx context.Context, tx *memPGTx, key int64) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.lockMu.Lock()
		waitCh, held := c.locks[key]
		if !held {
			ch := make(chan struct{})
			c.locks[key] = ch
			c.lockOwner[key] = tx
			tx.locks[key] = ch
			c.lockMu.Unlock()
			return nil
		}
		if c.lockOwner[key] == tx {
			c.lockMu.Unlock()
			return nil
		}
		c.lockMu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (c *memPGCluster) releaseTxLocks(tx *memPGTx) {
	c.lockMu.Lock()
	defer c.lockMu.Unlock()
	for key, ch := range tx.locks {
		if c.lockOwner[key] == tx {
			delete(c.locks, key)
			delete(c.lockOwner, key)
			close(ch)
		}
	}
	tx.locks = nil
}

type memPGDriver struct{}

func (d *memPGDriver) Open(dsn string) (driver.Conn, error) {
	memPGRegistryMu.Lock()
	cluster := memPGRegistry[dsn]
	memPGRegistryMu.Unlock()
	if cluster == nil {
		return nil, fmt.Errorf("policy_graph_mem_pg: unknown DSN %q", dsn)
	}
	return &memPGConn{cluster: cluster}, nil
}

type memPGConn struct {
	cluster *memPGCluster
	tx      *memPGTx
}

func (c *memPGConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("policy_graph_mem_pg: use ExecContext/QueryContext")
}

func (c *memPGConn) Close() error {
	if c.tx != nil {
		_ = c.tx.Rollback()
	}
	return nil
}

func (c *memPGConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *memPGConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.tx != nil {
		return nil, errors.New("policy_graph_mem_pg: nested transaction on same connection")
	}
	tx := &memPGTx{
		conn:       c,
		locks:      make(map[int64]chan struct{}),
		stagedRows: make(map[memPGRowKey]memPGRow),
	}
	c.tx = tx
	return tx, nil
}

type memPGTx struct {
	conn                *memPGConn
	locks               map[int64]chan struct{}
	stagedSchemaCreated bool
	stagedRows          map[memPGRowKey]memPGRow
	done                bool
}

func (tx *memPGTx) Commit() error {
	if tx.done {
		return errors.New("policy_graph_mem_pg: transaction already finished")
	}
	tx.done = true
	cl := tx.conn.cluster
	defer func() {
		cl.releaseTxLocks(tx)
		tx.conn.tx = nil
	}()
	cl.dataMu.Lock()
	if tx.stagedSchemaCreated {
		cl.schemaCreated = true
	}
	for k, row := range tx.stagedRows {
		cl.rows[k] = memPGRow{version: row.version, payload: bytes.Clone(row.payload)}
	}
	cl.dataMu.Unlock()
	return nil
}

func (tx *memPGTx) Rollback() error {
	if tx.done {
		return nil
	}
	tx.done = true
	tx.conn.cluster.releaseTxLocks(tx)
	tx.conn.tx = nil
	return nil
}

func normSQL(q string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(q)), " ")
}

func (c *memPGConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.tx == nil {
		return nil, errors.New("policy_graph_mem_pg: write/lock requires active transaction")
	}
	norm := normSQL(query)
	switch {
	case strings.HasPrefix(norm, "SELECT pg_advisory_xact_lock("):
		if len(args) != 1 {
			return nil, errors.New("policy_graph_mem_pg: pg_advisory_xact_lock expects 1 arg")
		}
		key, ok := args[0].Value.(int64)
		if !ok {
			return nil, fmt.Errorf("policy_graph_mem_pg: lock key type %T", args[0].Value)
		}
		if err := c.cluster.acquireAdvisoryLock(ctx, c.tx, key); err != nil {
			return nil, err
		}
		return driver.RowsAffected(0), nil

	case strings.HasPrefix(norm, "CREATE TABLE IF NOT EXISTS nex_checkpoints"):
		c.tx.stagedSchemaCreated = true
		return driver.RowsAffected(0), nil

	case strings.HasPrefix(norm, "INSERT INTO nex_checkpoints"):
		if len(args) != 3 {
			return nil, errors.New("policy_graph_mem_pg: upsert expects 3 args")
		}
		ns, ok1 := args[0].Value.(string)
		id, ok2 := args[1].Value.(string)
		payload, ok3 := args[2].Value.([]byte)
		if !ok1 || !ok2 || !ok3 {
			return nil, errors.New("policy_graph_mem_pg: invalid upsert arg types")
		}
		c.cluster.dataMu.Lock()
		if !c.cluster.schemaCreated && !c.tx.stagedSchemaCreated {
			c.cluster.dataMu.Unlock()
			return nil, errors.New("policy_graph_mem_pg: nex_checkpoints table does not exist")
		}
		key := memPGRowKey{namespace: ns, id: id}
		cur, exists := c.cluster.rows[key]
		c.cluster.dataMu.Unlock()
		if staged, ok := c.tx.stagedRows[key]; ok {
			cur, exists = staged, true
		}
		nextVer := int64(1)
		if exists {
			nextVer = cur.version + 1
		}
		c.tx.stagedRows[key] = memPGRow{version: nextVer, payload: bytes.Clone(payload)}
		return driver.RowsAffected(1), nil

	default:
		return nil, fmt.Errorf("policy_graph_mem_pg: unsupported Exec %q", norm)
	}
}

func (c *memPGConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(args) != 2 {
		return nil, errors.New("policy_graph_mem_pg: query expects 2 args")
	}
	ns, ok1 := args[0].Value.(string)
	id, ok2 := args[1].Value.(string)
	if !ok1 || !ok2 {
		return nil, errors.New("policy_graph_mem_pg: query args must be strings")
	}
	norm := normSQL(query)
	key := memPGRowKey{namespace: ns, id: id}
	c.cluster.dataMu.Lock()
	if !c.cluster.schemaCreated && (c.tx == nil || !c.tx.stagedSchemaCreated) {
		c.cluster.dataMu.Unlock()
		return nil, errors.New("policy_graph_mem_pg: nex_checkpoints table does not exist")
	}
	if strings.HasPrefix(norm, "SELECT 1 FROM nex_checkpoints WHERE") && strings.Contains(norm, "id <>") {
		found := false
		for k := range c.cluster.rows {
			if k.namespace == ns && k.id != id {
				found = true
				break
			}
		}
		c.cluster.dataMu.Unlock()
		if !found && c.tx != nil {
			for k := range c.tx.stagedRows {
				if k.namespace == ns && k.id != id {
					found = true
					break
				}
			}
		}
		if !found {
			return &memPGRows{cols: []string{"one"}}, nil
		}
		return &memPGRows{cols: []string{"one"}, data: [][]driver.Value{{int64(1)}}}, nil
	}
	row, exists := c.cluster.rows[key]
	c.cluster.dataMu.Unlock()
	if c.tx != nil {
		if staged, ok := c.tx.stagedRows[key]; ok {
			row, exists = staged, true
		}
	}

	switch {
	case strings.HasPrefix(norm, "SELECT 1 FROM nex_checkpoints WHERE"):
		if !exists {
			return &memPGRows{cols: []string{"one"}}, nil
		}
		return &memPGRows{cols: []string{"one"}, data: [][]driver.Value{{int64(1)}}}, nil
	case strings.HasPrefix(norm, "SELECT version FROM nex_checkpoints WHERE"):
		if !exists {
			return &memPGRows{cols: []string{"version"}}, nil
		}
		return &memPGRows{cols: []string{"version"}, data: [][]driver.Value{{row.version}}}, nil
	case strings.HasPrefix(norm, "SELECT version, payload FROM nex_checkpoints WHERE"):
		if !exists {
			return &memPGRows{cols: []string{"version", "payload"}}, nil
		}
		return &memPGRows{cols: []string{"version", "payload"}, data: [][]driver.Value{{row.version, bytes.Clone(row.payload)}}}, nil
	default:
		return nil, fmt.Errorf("policy_graph_mem_pg: unsupported Query %q", norm)
	}
}

type memPGRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *memPGRows) Columns() []string { return r.cols }
func (r *memPGRows) Close() error      { return nil }
func (r *memPGRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}
