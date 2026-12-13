package nex

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/internal/nexum"
)

var (
	ErrNotFound          = errors.New("nex: contract not found")
	ErrExists            = errors.New("nex: contract already stored")
	ErrOperationConflict = errors.New("nex: operation ID already committed with different content")
	ErrCorruptStore      = errors.New("nex: invalid or unauthenticated contract checkpoint")
	ErrStoreVersion      = errors.New("nex: unsupported store version")
	errReadOnlyLocalTx   = errors.New("nex: write attempted inside read-only transaction")
	// ErrCommitUncertain means replacement occurred but durability confirmation
	// failed. Retry the EXACT signed operation; do not invent a new operation ID.
	ErrCommitUncertain = errors.New("nex: commit outcome uncertain; retry the same signed operation")
)

const storeHeader = "NEXSTORE1"
const maxCheckpoint = 16 << 20
const maxPooledGCMScratch = 1 << 20

var (
	errInvalidContractID = errors.New("nex: invalid contract ID")

	// gcmScratchPool reuses transient AEAD decrypt/seal and local read scratch
	// buffers up to maxPooledGCMScratch bytes. Every released buffer is cleared
	// (or poisoned with gcmScratchPoisonByte in tests) before returning to the
	// pool so decrypted plaintext never leaks across calls or aliases callers.
	gcmScratchPool = sync.Pool{
		New: func() any {
			b := make([]byte, 0, 4096)
			return &b
		},
	}

	// gcmScratchPoisonByte is zero in production (scrubbing released scratch
	// buffers with zero bytes). Tests may set a non-zero sentinel byte (e.g.
	// 0xA5) to prove poison-on-release and zero caller aliasing.
	gcmScratchPoisonByte atomic.Uint32
)

func getGCMScratch(minCap int) *[]byte {
	if minCap > maxPooledGCMScratch {
		b := make([]byte, 0, minCap)
		return &b
	}
	bp := gcmScratchPool.Get().(*[]byte)
	if cap(*bp) < minCap {
		*bp = make([]byte, 0, minCap)
	} else {
		*bp = (*bp)[:0]
	}
	return bp
}

func putGCMScratch(bp *[]byte, usedLen int) {
	if bp == nil {
		return
	}
	b := *bp
	if usedLen < 0 {
		usedLen = 0
	}
	if usedLen > cap(b) {
		usedLen = cap(b)
	}
	if p := byte(gcmScratchPoisonByte.Load()); p != 0 {
		full := b[:cap(b)]
		for i := range full {
			full[i] = p
		}
	} else if usedLen > 0 {
		clear(b[:usedLen])
	}
	if cap(b) > maxPooledGCMScratch {
		*bp = nil
		return
	}
	*bp = b[:0]
	gcmScratchPool.Put(bp)
}

// Operation binds a caller-generated, stable ID to one complete command.
// Sign the whole Operation with Sign(identity, "operation", operation).
// Persist it and its signature in the sending application's outbox before send.
type Operation struct {
	ID      string
	Command Command
}

// Result is the original successful operation result, including its receipt head.
// A retry returns this result even when subsequent operations advanced the head.
type Result struct {
	ContractID, OperationID, Head string
	Status                        Status
}

// ContractState is a detached public view, without custody keys or blinding factors.
type ContractState struct {
	ID       string
	Terms    Terms
	Head     string
	Status   Status
	Agreed   bool
	Receipts []Receipt
}

type committedOperation struct {
	Operation Operation
	Signature []byte
	Result    Result
}

type storedContract struct {
	Version       int
	Terms         Terms
	Buyer, Seller Public
	Agreed        bool
	Checkpoint    nexum.PrivateCheckpoint
	Operations    map[string]committedOperation
}

// StoreStats records actual OS lock, encrypted-checkpoint I/O, AEAD authentication,
// replay/checkpoint validation, cache reuse, and directory durability sync work.
type StoreStats struct {
	LockAcquisitions    int64
	LockWaitNanos       int64
	CheckpointReads     int64
	AuthDecryptOps      int64
	ReplayValidationOps int64
	CacheHits           int64
	CacheMisses         int64
	CacheEntries        int64
	CacheBytes          int64
	CacheEvictions      int64
	CheckpointWrites    int64
	DirSyncOps          int64
	DirSyncNanos        int64
}

type checkpointMeta struct {
	exists   bool
	version  int64
	fileInfo os.FileInfo
}

func (m checkpointMeta) same(other checkpointMeta) bool {
	if !m.exists || !other.exists {
		return false
	}
	if m.fileInfo != nil || other.fileInfo != nil {
		if m.fileInfo == nil || other.fileInfo == nil {
			return false
		}
		return os.SameFile(m.fileInfo, other.fileInfo) &&
			m.fileInfo.ModTime().Equal(other.fileInfo.ModTime()) &&
			m.fileInfo.Size() == other.fileInfo.Size()
	}
	return m.version > 0 && m.version == other.version
}

func (m checkpointMeta) isNewerSQLThan(other checkpointMeta) bool {
	return m.exists && other.exists && m.fileInfo == nil && other.fileInfo == nil && m.version > other.version
}

type rawCheckpoint struct {
	data []byte
	meta checkpointMeta
}

type batchReadBackend interface {
	withReadOnlyBatch(ids []string, fn func(map[string]rawCheckpoint) error) (bool, error)
}

type checkpointTx interface {
	exists(id string) (bool, error)
	stat(id string) (checkpointMeta, error)
	readRaw(id string) ([]byte, checkpointMeta, error)
	writeRaw(id string, data []byte) error
	onCommit(fn func())
}

// rawVisitTx is an optional fast path implemented by local and SQL checkpoint
// transactions to expose raw ciphertext bytes transiently (e.g. via
// sql.RawBytes or a pooled read buffer) without cloning ciphertext before AEAD
// decryption. Callers MUST NOT retain data after fn returns.
type rawVisitTx interface {
	visitRaw(id string, fn func(data []byte, meta checkpointMeta) error) error
}

type aadAppender interface {
	appendAAD(dst []byte, id string) []byte
}

type checkpointBackend interface {
	aad(id string) []byte
	withLock(id string, fn func(checkpointTx) error) error
	withReadOnly(id string, fn func(checkpointTx) error) error
	directTx() checkpointTx
	syncDir() error
}

// Store persists encrypted contract checkpoints on a local filesystem or an
// encrypted SQL backend opened via OpenSQLStore. Local handles serialize each
// contract through an OS file lock; SQL handles serialize through database
// transactions and locks. Keep the 32-byte storage key in the application's
// key store, outside storage. Losing it loses access.
type Store struct {
	dir     string
	aead    cipher.AEAD
	backend checkpointBackend
	// Tests inject crashes/failures at actual persistence boundaries.
	commitHook func(string) error

	lockAcquisitions    atomic.Int64
	lockWaitNanos       atomic.Int64
	checkpointReads     atomic.Int64
	authDecryptOps      atomic.Int64
	replayValidationOps atomic.Int64
	cacheHits           atomic.Int64
	cacheMisses         atomic.Int64
	checkpointWrites    atomic.Int64
	dirSyncOps          atomic.Int64
	dirSyncNanos        atomic.Int64
}

// Stats returns a snapshot of actual lock, read, AEAD decrypt, validation, cache, and sync counts.
func (s *Store) Stats() StoreStats {
	if s == nil {
		return StoreStats{}
	}
	return StoreStats{
		LockAcquisitions:    s.lockAcquisitions.Load(),
		LockWaitNanos:       s.lockWaitNanos.Load(),
		CheckpointReads:     s.checkpointReads.Load(),
		AuthDecryptOps:      s.authDecryptOps.Load(),
		ReplayValidationOps: s.replayValidationOps.Load(),
		CacheHits:           s.cacheHits.Load(),
		CacheMisses:         s.cacheMisses.Load(),
		CheckpointWrites:    s.checkpointWrites.Load(),
		DirSyncOps:          s.dirSyncOps.Load(),
		DirSyncNanos:        s.dirSyncNanos.Load(),
	}
}

// OpenStore opens or creates one private directory (its parent must exist).
// The directory must be owned and controlled by the calling application.
func OpenStore(dir string, key []byte) (*Store, error) {
	if len(key) != 32 {
		return nil, errors.New("nex: storage key must be 32 random bytes")
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	err = os.Mkdir(absolute, 0700)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(absolute)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("nex: store directory must be private (0700), without a symlink")
	}
	// Persist directory creation before acknowledging any contracts within it.
	syncStart := time.Now()
	if err = syncDirectory(filepath.Dir(absolute)); err != nil {
		return nil, err
	}
	initSyncNanos := time.Since(syncStart).Nanoseconds()
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	st := &Store{dir: absolute, aead: aead}
	lb := &localCheckpointBackend{store: st}
	lb.dirDirty.Store(true)
	st.backend = lb
	st.dirSyncOps.Add(1)
	st.dirSyncNanos.Add(initSyncNanos)
	return st, nil
}

// Create stores a newly constructed, unused Contract. It copies the definition
// and checkpoint; subsequent mutations of the in-memory Contract do not affect it.
// Use Contract.ID to address the stored contract. Existing IDs are never replaced.
func (s *Store) Create(c *Contract) error {
	if c == nil || c.agreement == nil || c.Status() != StatusOpen || c.agreed ||
		len(c.agreement.Receipts) != 2 || c.agreement.Sealed == nil {
		return errors.New("nex: Create requires a new, unused contract")
	}
	return s.withLocked(c.ID(), func(tx checkpointTx) error {
		exists, err := tx.exists(c.ID())
		if err != nil {
			return err
		}
		if exists {
			return ErrExists
		}
		record := storedContract{Version: 1, Terms: c.definition, Buyer: c.buyer, Seller: c.seller, Checkpoint: c.agreement.PrivateCheckpoint(), Operations: map[string]committedOperation{}}
		if _, err := record.restore(c.ID()); err != nil {
			return err
		}
		return s.writeWith(tx, c.ID(), record)
	})
}

func (s *Store) View(id string) (ContractState, error) {
	var view ContractState
	err := s.withReadOnly(id, func(tx checkpointTx) error {
		record, c, err := s.readWith(tx, id)
		if err != nil {
			return err
		}
		// Confirm durability when recovering a replacement whose writer exited
		// before its final directory sync, including uncertain creation.
		if err = s.syncDirForRead(false); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		view = ContractState{ID: id, Terms: record.Terms, Head: c.Head(), Status: c.Status(), Agreed: c.agreed, Receipts: c.agreement.Receipts}
		return nil
	})
	return view, err
}

// Prepare captures the current head. Keep the returned Operation unchanged for
// every retry; calling Prepare again after success constructs different content.
func (s *Store) Prepare(id, operationID, action, evidence string) (Operation, error) {
	if err := validateOperationID(operationID); err != nil {
		return Operation{}, err
	}
	view, err := s.View(id)
	if err != nil {
		return Operation{}, err
	}
	return Operation{operationID, Command{id, view.Head, action, evidence}}, nil
}

// Apply authenticates first, then checks the durable successful-operation index.
// Failed commands are not cached. Contract state and the success result become
// durable together before returning success. No network/external effect is run.
func (s *Store) Apply(id string, op Operation, signature []byte, now time.Time) (Result, error) {
	var result Result
	if err := validateOperationID(op.ID); err != nil {
		return result, err
	}
	if len(op.Command.Evidence) > 64<<10 || len(op.Command.Action) > 32 || !utf8.ValidString(op.Command.Evidence) || !utf8.ValidString(op.Command.Action) {
		return result, errors.New("nex: operation too large")
	}
	err := s.withLocked(id, func(tx checkpointTx) error {
		record, c, err := s.readWith(tx, id)
		if err != nil {
			return err
		}
		if op.Command.Terms != id {
			return errors.New("nex: foreign operation")
		}
		if err = Verify(c.signer(op.Command.Action), "operation", op, signature); err != nil {
			return err
		}
		if prior, ok := record.Operations[op.ID]; ok {
			if prior.Operation != op {
				return ErrOperationConflict
			}
			// Also resolves a previous rename followed by an uncertain directory sync.
			if err = s.syncDir(); err != nil {
				return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
			}
			result = prior.Result
			return nil
		}
		if err = c.applyVerified(op.Command, signature, now); err != nil {
			return err
		}
		result = Result{id, op.ID, c.Head(), c.Status()}
		record.Agreed = c.agreed
		record.Checkpoint = c.agreement.PrivateCheckpoint()
		record.Operations[op.ID] = committedOperation{op, append([]byte(nil), signature...), result}
		return s.writeWith(tx, id, record)
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

func validateOperationID(id string) error {
	if len(id) < 1 || len(id) > 128 || strings.TrimSpace(id) != id || !utf8.ValidString(id) {
		return errors.New("nex: operation ID must contain 1–128 UTF-8 bytes without surrounding whitespace")
	}
	return nil
}

func validateStoreID(id string) error {
	if !protocolHash(id) {
		return errInvalidContractID
	}
	return nil
}

func (s *Store) path(id string) string { return filepath.Join(s.dir, id+".nex") }

func (s *Store) withLocked(id string, fn func(checkpointTx) error) error {
	if err := validateStoreID(id); err != nil {
		return err
	}
	return s.backend.withLock(id, fn)
}

func (s *Store) withReadOnly(id string, fn func(checkpointTx) error) error {
	if err := validateStoreID(id); err != nil {
		return err
	}
	return s.backend.withReadOnly(id, fn)
}

func (s *Store) withReadOnlySnapshot(ids []string, fn func(rows map[string]rawCheckpoint) error) (bool, error) {
	for _, id := range ids {
		if err := validateStoreID(id); err != nil {
			return false, err
		}
	}
	if s == nil {
		return false, nil
	}
	bb, ok := s.backend.(batchReadBackend)
	if !ok {
		return false, nil
	}
	return bb.withReadOnlyBatch(ids, fn)
}

func (s *Store) withLock(id string, fn func() error) error {
	return s.withLocked(id, func(checkpointTx) error { return fn() })
}

func (s *Store) appendAAD(dst []byte, id string) []byte {
	if aa, ok := s.backend.(aadAppender); ok {
		return aa.appendAAD(dst, id)
	}
	return append(dst, s.backend.aad(id)...)
}

func (s *Store) decryptRawCheckpoint(id string, raw rawCheckpoint) ([]byte, checkpointMeta, error) {
	data := raw.data
	s.checkpointReads.Add(1)
	n := s.aead.NonceSize()
	if len(data) > maxCheckpoint || len(data) < len(storeHeader)+n+s.aead.Overhead() {
		return nil, checkpointMeta{}, ErrCorruptStore
	}
	if string(data[:len(storeHeader)]) != storeHeader {
		return nil, checkpointMeta{}, ErrStoreVersion
	}
	nonce := data[len(storeHeader) : len(storeHeader)+n]
	var aadBuf [256]byte
	aad := s.appendAAD(aadBuf[:0], id)
	s.authDecryptOps.Add(1)
	plain, err := s.aead.Open(nil, nonce, data[len(storeHeader)+n:], aad)
	if err != nil {
		return nil, checkpointMeta{}, ErrCorruptStore
	}
	return plain, raw.meta, nil
}

// withDecryptedRawCheckpoint authenticates and decrypts raw into a pooled
// scratch buffer, passes plain to fn, and scrubs/releases the buffer before
// returning. Callers MUST NOT retain plain after fn returns.
func (s *Store) withDecryptedRawCheckpoint(id string, raw rawCheckpoint, fn func(plain []byte, meta checkpointMeta) error) error {
	data := raw.data
	s.checkpointReads.Add(1)
	n := s.aead.NonceSize()
	overhead := s.aead.Overhead()
	if len(data) > maxCheckpoint || len(data) < len(storeHeader)+n+overhead {
		return ErrCorruptStore
	}
	if string(data[:len(storeHeader)]) != storeHeader {
		return ErrStoreVersion
	}
	nonce := data[len(storeHeader) : len(storeHeader)+n]
	ciphertext := data[len(storeHeader)+n:]
	plainCap := len(ciphertext) - overhead
	bp := getGCMScratch(plainCap)
	var aadBuf [256]byte
	aad := s.appendAAD(aadBuf[:0], id)
	s.authDecryptOps.Add(1)
	plain, err := s.aead.Open((*bp)[:0], nonce, ciphertext, aad)
	if err != nil {
		putGCMScratch(bp, plainCap)
		return ErrCorruptStore
	}
	*bp = plain
	defer putGCMScratch(bp, len(plain))
	return fn(plain, raw.meta)
}

// withDecryptedCheckpoint reads and authenticates checkpoint id using zero-copy
// rawVisitTx when available and a pooled GCM decrypt scratch buffer. Callers
// MUST NOT retain plain after fn returns.
func (s *Store) withDecryptedCheckpoint(tx checkpointTx, id string, fn func(plain []byte, meta checkpointMeta) error) error {
	if vtx, ok := tx.(rawVisitTx); ok {
		return vtx.visitRaw(id, func(data []byte, meta checkpointMeta) error {
			return s.withDecryptedRawCheckpoint(id, rawCheckpoint{data: data, meta: meta}, fn)
		})
	}
	data, meta, err := tx.readRaw(id)
	if err != nil {
		return err
	}
	return s.withDecryptedRawCheckpoint(id, rawCheckpoint{data: data, meta: meta}, fn)
}

func (s *Store) readEncryptedWithMeta(tx checkpointTx, id string) ([]byte, checkpointMeta, error) {
	if vtx, ok := tx.(rawVisitTx); ok {
		var (
			plain []byte
			meta  checkpointMeta
		)
		err := vtx.visitRaw(id, func(data []byte, m checkpointMeta) error {
			p, dm, derr := s.decryptRawCheckpoint(id, rawCheckpoint{data: data, meta: m})
			if derr != nil {
				return derr
			}
			plain, meta = p, dm
			return nil
		})
		return plain, meta, err
	}
	data, meta, err := tx.readRaw(id)
	if err != nil {
		return nil, checkpointMeta{}, err
	}
	return s.decryptRawCheckpoint(id, rawCheckpoint{data: data, meta: meta})
}

func (s *Store) readEncrypted(id string) ([]byte, error) {
	plain, _, err := s.readEncryptedWithMeta(s.backend.directTx(), id)
	return plain, err
}

func (s *Store) readWith(tx checkpointTx, id string) (storedContract, *Contract, error) {
	var record storedContract
	if err := s.withDecryptedCheckpoint(tx, id, func(plain []byte, _ checkpointMeta) error {
		s.replayValidationOps.Add(1)
		if err := json.Unmarshal(plain, &record); err != nil {
			return ErrCorruptStore
		}
		return nil
	}); err != nil {
		return record, nil, err
	}
	if record.Version != 1 {
		return record, nil, ErrStoreVersion
	}
	c, err := record.restore(id)
	return record, c, err
}

func (s *Store) read(id string) (storedContract, *Contract, error) {
	return s.readWith(s.backend.directTx(), id)
}

func (r *storedContract) restore(id string) (*Contract, error) {
	if r.Version != 1 || r.Buyer.Validate() != nil || r.Seller.Validate() != nil ||
		bytes.Equal(r.Buyer.Signing, r.Seller.Signing) ||
		!utf8.ValidString(r.Terms.Kind) || strings.ContainsRune(r.Terms.Kind, 0) ||
		!json.Valid(r.Terms.Spec) ||
		Hash(r.Terms) != id || r.Terms.Buyer != r.Buyer.ID() || r.Terms.Seller != r.Seller.ID() || r.Operations == nil {
		return nil, ErrCorruptStore
	}
	a, err := nexum.RestorePrivate(r.Checkpoint)
	if err != nil {
		return nil, ErrCorruptStore
	}
	if a.ID != id || a.Kind != r.Terms.Kind || string(a.Buyer) != r.Terms.Buyer || string(a.Seller) != r.Terms.Seller ||
		a.Amount != r.Terms.Amount || !a.CreatedAt.Equal(r.Terms.Created) || !a.Deadline.Equal(r.Terms.Deadline) || a.Sealed == nil {
		return nil, ErrCorruptStore
	}
	c := &Contract{agreement: a, terms: id, buyer: r.Buyer, seller: r.Seller, agreed: r.Agreed, definition: r.Terms}
	c.rebuildConsent()
	// Every committed operation must account for exactly its contiguous receipts.
	// This checks the success index and consent/state against the checkpoint,
	// rather than trusting a deserialized flag or cached result independently.
	byHead := make(map[string]committedOperation, len(r.Operations))
	for key, entry := range r.Operations {
		if validateOperationID(key) != nil || entry.Operation.ID != key || entry.Operation.Command.Terms != id ||
			entry.Result.ContractID != id || entry.Result.OperationID != key ||
			Verify(c.signer(entry.Operation.Command.Action), "operation", entry.Operation, entry.Signature) != nil {
			return nil, ErrCorruptStore
		}
		if _, duplicate := byHead[entry.Operation.Command.Head]; duplicate {
			return nil, ErrCorruptStore
		}
		byHead[entry.Operation.Command.Head] = entry
	}
	if len(a.Receipts) < 2 || a.Receipts[0].Action != "open" || a.Receipts[1].Action != "deadline" {
		return nil, ErrCorruptStore
	}
	status, consent := StatusOpen, false
	used := 0
	for i := 2; i < len(a.Receipts); {
		entry, ok := byHead[a.Receipts[i-1].Hash]
		if !ok {
			return nil, ErrCorruptStore
		}
		receipt := a.Receipts[i]
		count := 1
		switch entry.Operation.Command.Action {
		case "lock":
			if status != StatusOpen || receipt.Action != "seal" || receipt.Actor != a.Buyer {
				return nil, ErrCorruptStore
			}
			status = StatusLocked
		case "agree":
			if status != StatusLocked || consent || receipt.Action != "evidence" || receipt.Actor != a.Seller ||
				receipt.Note != "signed-consent:"+Hash(entry.Signature) {
				return nil, ErrCorruptStore
			}
			consent = true
		case "settle":
			if status != StatusLocked || !consent || receipt.Action != "evidence" || receipt.Actor != a.Buyer ||
				receipt.Note != entry.Operation.Command.Evidence || i+1 >= len(a.Receipts) ||
				a.Receipts[i+1].Action != "accept" || a.Receipts[i+1].Actor != a.Seller {
				return nil, ErrCorruptStore
			}
			count = 2
			status = StatusAccepted
		case "reject":
			if status != StatusLocked || receipt.Action != "reject" || receipt.Actor != a.Seller {
				return nil, ErrCorruptStore
			}
			status = StatusRejected
		case "expire":
			if (status != StatusOpen && status != StatusLocked) || receipt.Action != "expire" || receipt.Actor != a.Buyer {
				return nil, ErrCorruptStore
			}
			status = StatusExpired
		default:
			return nil, ErrCorruptStore
		}
		if entry.Result.Head != a.Receipts[i+count-1].Hash || entry.Result.Status != status {
			return nil, ErrCorruptStore
		}
		used++
		i += count
	}
	if used != len(r.Operations) || status != a.Status || consent != r.Agreed {
		return nil, ErrCorruptStore
	}
	return c, nil
}

func (s *Store) hook(stage string) error {
	if s.commitHook != nil {
		return s.commitHook(stage)
	}
	return nil
}

func (s *Store) writeWith(tx checkpointTx, id string, record any) error {
	_, _, _, err := s.writeWithMeta(tx, id, record)
	return err
}

func (s *Store) writeWithMeta(tx checkpointTx, id string, record any) (checkpointMeta, [32]byte, int, error) {
	plain, err := json.Marshal(record)
	if err != nil {
		return checkpointMeta{}, [32]byte{}, 0, err
	}
	nonceSize := s.aead.NonceSize()
	var nonceBuf [32]byte
	nonce := nonceBuf[:nonceSize]
	if nonceSize > len(nonceBuf) {
		nonce = make([]byte, nonceSize)
	}
	if _, err = rand.Read(nonce); err != nil {
		return checkpointMeta{}, [32]byte{}, 0, err
	}
	needed := len(storeHeader) + nonceSize + len(plain) + s.aead.Overhead()
	if needed > maxCheckpoint {
		return checkpointMeta{}, [32]byte{}, 0, errors.New("nex: checkpoint size limit exceeded")
	}
	bp := getGCMScratch(needed)
	data := append((*bp)[:0], storeHeader...)
	data = append(data, nonce...)
	var aadBuf [256]byte
	aad := s.appendAAD(aadBuf[:0], id)
	data = s.aead.Seal(data, nonce, plain, aad)
	*bp = data
	defer putGCMScratch(bp, len(data))
	if len(data) > maxCheckpoint {
		return checkpointMeta{}, [32]byte{}, 0, errors.New("nex: checkpoint size limit exceeded")
	}
	if err := tx.writeRaw(id, data); err != nil {
		return checkpointMeta{}, [32]byte{}, 0, err
	}
	meta, err := tx.stat(id)
	if err != nil {
		return checkpointMeta{}, [32]byte{}, 0, err
	}
	return meta, sha256.Sum256(plain), len(plain), nil
}

func (s *Store) write(id string, record any) error {
	return s.writeWith(s.backend.directTx(), id, record)
}

func (s *Store) syncDir() error {
	return s.backend.syncDir()
}

// syncDirForRead confirms directory durability when the directory may hold an
// un-synced replacement (initial cold open, prior ErrCommitUncertain, or a
// cache-miss read potentially written by another OS process), while skipping
// redundant directory fsyncs on clean warm-cache in-process reads.
func (s *Store) syncDirForRead(fromCache bool) error {
	if _, ok := s.backend.(*sqlCheckpointBackend); ok {
		return nil
	}
	if lb, ok := s.backend.(*localCheckpointBackend); ok {
		if fromCache && !lb.dirDirty.Load() {
			return nil
		}
	}
	return s.backend.syncDir()
}

type localCheckpointBackend struct {
	store    *Store
	dirDirty atomic.Bool
}

func (b *localCheckpointBackend) aad(id string) []byte {
	return []byte(storeHeader + "/" + id)
}

func (b *localCheckpointBackend) appendAAD(dst []byte, id string) []byte {
	dst = append(dst, storeHeader...)
	dst = append(dst, '/')
	return append(dst, id...)
}

func (b *localCheckpointBackend) withLock(id string, fn func(checkpointTx) error) error {
	return b.withFileLock(id, false, fn)
}

func (b *localCheckpointBackend) withReadOnly(id string, fn func(checkpointTx) error) error {
	return b.withFileLock(id, true, fn)
}

func (b *localCheckpointBackend) withFileLock(id string, readOnly bool, fn func(checkpointTx) error) error {
	s := b.store
	f, err := os.OpenFile(filepath.Join(s.dir, id+".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close() // OS releases the lock on close and process death.
	waitStart := time.Now()
	if readOnly {
		err = lockStoreFileShared(f)
	} else {
		err = lockStoreFile(f)
	}
	if err != nil {
		return err
	}
	s.lockWaitNanos.Add(time.Since(waitStart).Nanoseconds())
	s.lockAcquisitions.Add(1)
	tx := &localCheckpointTx{store: s, readOnly: readOnly}
	if err := fn(tx); err != nil {
		return err
	}
	for _, cb := range tx.afterCommit {
		cb()
	}
	return nil
}

func (b *localCheckpointBackend) directTx() checkpointTx {
	return &localCheckpointTx{store: b.store, direct: true}
}

func (b *localCheckpointBackend) syncDir() error {
	s := b.store
	start := time.Now()
	err := syncDirectory(s.dir)
	s.dirSyncNanos.Add(time.Since(start).Nanoseconds())
	s.dirSyncOps.Add(1)
	if err == nil {
		b.dirDirty.Store(false)
	}
	return err
}

type localCheckpointTx struct {
	store       *Store
	direct      bool
	readOnly    bool
	afterCommit []func()
}

func (tx *localCheckpointTx) onCommit(fn func()) {
	if fn == nil {
		return
	}
	if tx.direct {
		fn()
		return
	}
	tx.afterCommit = append(tx.afterCommit, fn)
}

func (tx *localCheckpointTx) exists(id string) (bool, error) {
	if _, err := os.Lstat(tx.store.path(id)); err == nil {
		return true, nil
	} else if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else {
		return false, err
	}
}

func (tx *localCheckpointTx) stat(id string) (checkpointMeta, error) {
	info, err := os.Lstat(tx.store.path(id))
	if errors.Is(err, os.ErrNotExist) {
		return checkpointMeta{}, nil
	}
	if err != nil {
		return checkpointMeta{}, err
	}
	return checkpointMeta{exists: true, fileInfo: info}, nil
}

func (tx *localCheckpointTx) readRaw(id string) ([]byte, checkpointMeta, error) {
	p := tx.store.path(id)
	info, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, checkpointMeta{}, ErrNotFound
	}
	if err != nil {
		return nil, checkpointMeta{}, err
	}
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, checkpointMeta{}, ErrNotFound
	}
	if err != nil {
		return nil, checkpointMeta{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCheckpoint+1))
	if err != nil {
		return nil, checkpointMeta{}, err
	}
	return data, checkpointMeta{exists: true, fileInfo: info}, nil
}

func (tx *localCheckpointTx) visitRaw(id string, fn func(data []byte, meta checkpointMeta) error) error {
	p := tx.store.path(id)
	info, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	hint := 4096
	if sz := info.Size(); sz > 0 {
		if sz > maxCheckpoint+1 {
			hint = maxCheckpoint + 1
		} else {
			hint = int(sz) + 1
		}
	}
	bp := getGCMScratch(hint)
	buf := (*bp)[:0]
	for len(buf) < maxCheckpoint+1 {
		if len(buf) == cap(buf) {
			nextCap := cap(buf) * 2
			if nextCap < 512 {
				nextCap = 512
			}
			if nextCap > maxCheckpoint+1 {
				nextCap = maxCheckpoint + 1
			}
			grown := make([]byte, len(buf), nextCap)
			copy(grown, buf)
			clear(buf)
			buf = grown
		}
		n, rerr := f.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = f.Close()
			*bp = buf
			putGCMScratch(bp, len(buf))
			return rerr
		}
	}
	_ = f.Close()
	*bp = buf
	defer putGCMScratch(bp, len(buf))
	return fn(buf, checkpointMeta{exists: true, fileInfo: info})
}

func (tx *localCheckpointTx) writeRaw(id string, data []byte) error {
	if tx.readOnly {
		return errReadOnlyLocalTx
	}
	s := tx.store
	f, err := os.CreateTemp(s.dir, ".pending-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = s.hook("after-write"); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = s.hook("before-rename"); err != nil {
		return err
	}
	if lb, ok := s.backend.(*localCheckpointBackend); ok {
		lb.dirDirty.Store(true)
	}
	if err = os.Rename(name, s.path(id)); err != nil {
		return err
	}
	s.checkpointWrites.Add(1)
	if err = s.hook("after-rename"); err != nil {
		return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
	}
	if err = s.syncDir(); err != nil {
		return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
	}
	if err = s.hook("after-sync"); err != nil {
		return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
	}
	return nil
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
