package adapter

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"weak"

	"github.com/WillBeebe/nexum/v3/adapter/internal/adaptercore"
	"github.com/WillBeebe/nexum/v3/adapter/internal/adapterw5"
)

const vaultHeader = "NEXADAPT1"
const maxRecord = 16 << 20

const (
	// lockStateMagicU64 encodes "NXOBGEN1" as a big-endian uint64 so cross-process
	// Outbox coherence checks in outbox.lock require zero heap allocations.
	lockStateMagicU64 = uint64(0x4e584f4247454e31)
	lockStateSize     = 24 // 8-byte magic + 8-byte random nonce + 8-byte monotonic gen
)

type lockState struct {
	nonce uint64
	gen   uint64
	valid bool
}

type boxFileMeta struct {
	dev     uint64
	ino     uint64
	modSec  int64
	modNsec int32
	size    int64
	valid   bool
}

func metaFromFileInfo(info os.FileInfo) boxFileMeta {
	if info == nil {
		return boxFileMeta{}
	}
	mt := info.ModTime()
	m := boxFileMeta{
		modSec:  mt.Unix(),
		modNsec: int32(mt.Nanosecond()),
		size:    info.Size(),
		valid:   true,
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		m.dev = uint64(st.Dev)
		m.ino = uint64(st.Ino)
	}
	return m
}

var (
	dirEpochMu sync.Mutex
	dirEpochs  = map[string]weak.Pointer[atomic.Uint64]{}
)

func getDirEpoch(dir string) *atomic.Uint64 {
	dirEpochMu.Lock()
	defer dirEpochMu.Unlock()
	if wp, ok := dirEpochs[dir]; ok {
		if ep := wp.Value(); ep != nil {
			return ep
		}
	}
	ep := new(atomic.Uint64)
	wp := weak.Make(ep)
	dirEpochs[dir] = wp
	runtime.AddCleanup(ep, func(key string) {
		dirEpochMu.Lock()
		if cur, ok := dirEpochs[key]; ok && cur == wp {
			delete(dirEpochs, key)
		}
		dirEpochMu.Unlock()
	}, dir)
	return ep
}

type vault struct {
	dir        string
	aead       cipher.AEAD
	dirEpoch   *atomic.Uint64
	activeLock *os.File
	lockBuf    [lockStateSize]byte
	// onWrite, when set, observes durability stages and can fail a write.
	// Production opens leave it nil. Effect tests use it to stop before
	// dispatch or before a confirmation record becomes durable.
	// Stages: "before-sync", "after-sync", "after-rename".
	onWrite func(stage string) error
}

func openVault(dir string, key []byte) (*vault, error) {
	if err := w5(ErrStorageKey).unit(adapterw5.TryVaultCheckKeyLen(int64(len(key)))); err != nil {
		return nil, err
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
	if err = requirePrivateDir(info); err != nil {
		return nil, err
	}
	if err = syncDir(filepath.Dir(absolute)); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &vault{dir: absolute, aead: aead, dirEpoch: getDirEpoch(absolute)}, nil
}

func (v *vault) path(id string) string { return filepath.Join(v.dir, id+".box") }

func (v *vault) namedPath(filename string) string { return filepath.Join(v.dir, filename) }

func recordID(tenant, operationID string) string {
	mac := sha256.New()
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(tenant)))
	mac.Write(n[:])
	mac.Write([]byte(tenant))
	binary.BigEndian.PutUint32(n[:], uint32(len(operationID)))
	mac.Write(n[:])
	mac.Write([]byte(operationID))
	return hex.EncodeToString(mac.Sum(nil))
}

func validateID(id string) error {
	s, ok := boundUTF8(id, 256)
	if !ok {
		return ErrItem
	}
	res, err := adaptercore.TryValidateId(s)
	if err != nil {
		return ErrItem
	}
	if !res.Ok {
		return mapAdapterErr(res.Err, ErrItem)
	}
	return nil
}

func validateVaultFilename(filename string) error {
	s, ok := boundUTF8(filename, 256)
	if !ok {
		return ErrItem
	}
	res, err := adaptercore.TryValidateVaultFilename(s)
	if err != nil {
		return ErrItem
	}
	if !res.Ok {
		return mapAdapterErr(res.Err, ErrItem)
	}
	return nil
}

func (v *vault) write(id string, record any) error {
	return v.writeNamed(id+".box", vaultHeader+"/"+id, record)
}

func (v *vault) statMeta(id string) (boxFileMeta, error) {
	info, err := os.Lstat(v.path(id))
	if errors.Is(err, os.ErrNotExist) {
		return boxFileMeta{}, ErrNotFound
	}
	if err != nil {
		return boxFileMeta{}, err
	}
	return metaFromFileInfo(info), nil
}

func (v *vault) dirMeta() (boxFileMeta, error) {
	info, err := os.Lstat(v.dir)
	if err != nil {
		return boxFileMeta{}, err
	}
	return metaFromFileInfo(info), nil
}

func (v *vault) writeWithMeta(id string, record any) (boxFileMeta, error) {
	return v.writeNamedWithMeta(id+".box", vaultHeader+"/"+id, record)
}

func (v *vault) readWithMeta(id string, dest any) (boxFileMeta, error) {
	plain, meta, err := v.readNamedBytesWithMeta(id+".box", vaultHeader+"/"+id)
	if err != nil {
		return boxFileMeta{}, err
	}
	defer clear(plain)
	if json.Unmarshal(plain, dest) != nil {
		return boxFileMeta{}, ErrCorrupt
	}
	return meta, nil
}

func (v *vault) writeNamed(filename, aad string, record any) error {
	_, err := v.writeNamedWithMeta(filename, aad, record)
	return err
}

func (v *vault) writeNamedWithMeta(filename, aad string, record any) (boxFileMeta, error) {
	if err := validateVaultFilename(filename); err != nil {
		return boxFileMeta{}, ErrItem
	}
	if err := w5(ErrItem).unit(adapterw5.TryVaultCheckWriteEnvelope(aad != "", 0, maxRecord)); err != nil {
		return boxFileMeta{}, err
	}
	plain, err := json.Marshal(record)
	if err != nil {
		return boxFileMeta{}, err
	}
	defer clear(plain)
	nonce := make([]byte, v.aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return boxFileMeta{}, err
	}
	data := append([]byte(vaultHeader), nonce...)
	data = v.aead.Seal(data, nonce, plain, []byte(aad))
	if err := w5(errRecordTooLarge).unit(adapterw5.TryVaultCheckWriteEnvelope(true, int64(len(data)), maxRecord)); err != nil {
		return boxFileMeta{}, err
	}
	f, err := os.CreateTemp(v.dir, ".pending-")
	if err != nil {
		return boxFileMeta{}, err
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return boxFileMeta{}, err
	}
	// Every stage is checked. A failure before rename leaves the previous
	// record in place. A failure after rename means durability is uncertain;
	// callers must not treat the write as success.
	if err = v.stage("before-sync"); err != nil {
		return boxFileMeta{}, err
	}
	if err = f.Sync(); err != nil {
		return boxFileMeta{}, err
	}
	if err = v.stage("after-sync"); err != nil {
		return boxFileMeta{}, err
	}
	info, err := f.Stat()
	if err != nil {
		return boxFileMeta{}, err
	}
	meta := metaFromFileInfo(info)
	if err = f.Close(); err != nil {
		return boxFileMeta{}, err
	}
	if strings.HasSuffix(filename, ".box") {
		// Advance both in-process dirEpoch and cross-process outbox.lock generation
		// BEFORE os.Rename so even a crash or failure after rename invalidates all
		// sibling handle and sibling process caches (eliminating coarse-mtime races).
		if v.dirEpoch != nil {
			v.dirEpoch.Add(1)
		}
		if v.activeLock != nil {
			if _, err = v.bumpLockStateLocked(); err != nil {
				return boxFileMeta{}, err
			}
		}
	}
	if err = os.Rename(name, v.namedPath(filename)); err != nil {
		return boxFileMeta{}, err
	}
	if err = v.stage("after-rename"); err != nil {
		return boxFileMeta{}, err
	}
	if err = syncDir(v.dir); err != nil {
		return boxFileMeta{}, err
	}
	return meta, nil
}

func (v *vault) stage(name string) error {
	if v.onWrite == nil {
		return nil
	}
	return v.onWrite(name)
}

func (v *vault) read(id string, dest any) error {
	return v.readNamed(id+".box", vaultHeader+"/"+id, dest)
}

func (v *vault) readNamedBytes(filename, aad string) ([]byte, error) {
	plain, _, err := v.readNamedBytesWithMeta(filename, aad)
	return plain, err
}

func (v *vault) readNamedBytesWithMeta(filename, aad string) ([]byte, boxFileMeta, error) {
	if err := validateVaultFilename(filename); err != nil {
		return nil, boxFileMeta{}, ErrItem
	}
	if err := w5(ErrItem).unit(adapterw5.TryVaultCheckWriteEnvelope(aad != "", 0, maxRecord)); err != nil {
		return nil, boxFileMeta{}, err
	}
	f, err := os.Open(v.namedPath(filename))
	if errors.Is(err, os.ErrNotExist) {
		return nil, boxFileMeta{}, ErrNotFound
	}
	if err != nil {
		return nil, boxFileMeta{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, boxFileMeta{}, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if err != nil {
		return nil, boxFileMeta{}, err
	}
	n := v.aead.NonceSize()
	hdrMatch := len(data) >= len(vaultHeader) && string(data[:len(vaultHeader)]) == vaultHeader
	if err := w5(ErrCorrupt).unit(adapterw5.TryVaultCheckReadEnvelope(int64(len(data)), maxRecord, int64(len(vaultHeader)), int64(n), int64(v.aead.Overhead()), hdrMatch)); err != nil {
		return nil, boxFileMeta{}, err
	}
	plain, err := v.aead.Open(nil, data[len(vaultHeader):len(vaultHeader)+n], data[len(vaultHeader)+n:], []byte(aad))
	if err != nil {
		return nil, boxFileMeta{}, ErrCorrupt
	}
	return plain, metaFromFileInfo(info), nil
}

func (v *vault) readNamed(filename, aad string, dest any) error {
	plain, err := v.readNamedBytes(filename, aad)
	if err != nil {
		return err
	}
	defer clear(plain)
	if json.Unmarshal(plain, dest) != nil {
		return ErrCorrupt
	}
	return nil
}

func (v *vault) listIDs() ([]string, error) {
	entries, err := os.ReadDir(v.dir)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".box") {
			continue
		}
		ids = append(ids, strings.TrimSuffix(name, ".box"))
	}
	return ids, nil
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// CopyPrivateDir copies one flat directory of regular files.
// It rejects symlinks, nested directories, leftover partial files, and a
// destination that is group- or world-accessible. Lock files are not part of
// the copied state. A successful return is a verified file manifest, not a
// checkpoint and not a fence: activation still has to observe the recorded head.
// HandoffPrivateDir additionally requires a drained coordinator before the copy.
func CopyPrivateDir(src, dst string) error {
	srcAbs, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	dstAbs, err := filepath.Abs(dst)
	if err != nil {
		return err
	}
	if err := w5(ErrStorageDir).unit(adapterw5.TryVaultCheckCopyPaths(srcAbs == dstAbs, false, false, false, false, false)); err != nil {
		return err
	}
	srcInfo, err := os.Lstat(srcAbs)
	if err != nil {
		return err
	}
	if err = requirePrivateDir(srcInfo); err != nil {
		return err
	}
	srcReal, err := filepath.EvalSymlinks(srcAbs)
	if err != nil {
		return err
	}
	created := false
	dstInfo, err := os.Lstat(dstAbs)
	if err == nil {
		if err = requirePrivateDir(dstInfo); err != nil {
			return err
		}
		dstReal, rerr := filepath.EvalSymlinks(dstAbs)
		if rerr != nil {
			return rerr
		}
		sub1, serr := isSubpath(srcReal, dstReal)
		if serr != nil {
			return serr
		}
		sub2, serr := isSubpath(dstReal, srcReal)
		if serr != nil {
			return serr
		}
		dstEntries, rerr := os.ReadDir(dstAbs)
		if rerr != nil {
			return rerr
		}
		if err := w5(ErrStorageDir).unit(adapterw5.TryVaultCheckCopyPaths(false, os.SameFile(srcInfo, dstInfo), dstReal == srcReal, sub1, sub2, len(dstEntries) != 0)); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		if dstParentReal, rerr := filepath.EvalSymlinks(filepath.Dir(dstAbs)); rerr == nil {
			candDstReal := filepath.Join(dstParentReal, filepath.Base(dstAbs))
			sub1, serr := isSubpath(srcReal, candDstReal)
			if serr != nil {
				return serr
			}
			sub2, serr := isSubpath(candDstReal, srcReal)
			if serr != nil {
				return serr
			}
			if err := w5(ErrStorageDir).unit(adapterw5.TryVaultCheckCopyPaths(false, false, candDstReal == srcReal, sub1, sub2, false)); err != nil {
				return err
			}
		}
	}
	entries, err := os.ReadDir(srcAbs)
	if err != nil {
		return err
	}
	var toCopy []string
	for _, e := range entries {
		name, ok := boundUTF8(e.Name(), 512)
		if !ok {
			return ErrStorageDir
		}
		cRes, fErr := adapterw5.TryVaultClassifyCopyEntry(name, e.Type()&os.ModeSymlink != 0, e.IsDir(), e.Type().IsRegular())
		act, err := unwrapW5(cRes, fErr, ErrStorageDir)
		if err != nil {
			return err
		}
		if act == "copy" {
			toCopy = append(toCopy, name)
		}
	}
	if dstInfo == nil {
		if err = os.Mkdir(dstAbs, 0700); err != nil {
			return err
		}
		created = true
		dstInfo, err = os.Lstat(dstAbs)
		if err != nil {
			os.Remove(dstAbs)
			return err
		}
		if err = requirePrivateDir(dstInfo); err != nil {
			os.Remove(dstAbs)
			return err
		}
		if os.SameFile(srcInfo, dstInfo) {
			return ErrStorageDir
		}
	}
	var names []string
	want := map[string][32]byte{}
	fail := func(cause error) error {
		cleanupCopy(dstAbs, created, names)
		return cause
	}
	for _, name := range toCopy {
		info, err := os.Lstat(filepath.Join(srcAbs, name))
		if err != nil {
			return fail(err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fail(ErrStorageDir)
		}
		in, err := os.ReadFile(filepath.Join(srcAbs, name))
		if err != nil {
			return fail(err)
		}
		if err = writePrivateFile(dstAbs, name, in); err != nil {
			return fail(err)
		}
		names = append(names, name)
		want[name] = sha256.Sum256(in)
	}
	if err = verifyPrivateCopy(dstAbs, want); err != nil {
		return fail(err)
	}
	if err = syncDir(dstAbs); err != nil {
		return fail(err)
	}
	return nil
}

func isSubpath(parent, child string) (bool, error) {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false, nil
	}
	rStr, ok1 := boundUTF8(rel, 8192)
	sStr, ok2 := boundUTF8(string(filepath.Separator), 8)
	if !ok1 || !ok2 {
		return false, ErrStorageDir
	}
	sRes, fErr := adapterw5.TryVaultIsSubpath(rStr, sStr)
	return unwrapW5(sRes, fErr, ErrStorageDir)
}

func requirePrivateDir(info os.FileInfo) error {
	return w5(ErrStorageDir).unit(adapterw5.TryVaultRequirePrivateDir(
		info.Mode()&os.ModeSymlink != 0, info.IsDir(), info.Mode().Perm()&0077 != 0,
	))
}

func writePrivateFile(dir, name string, in []byte) error {
	tmp, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err = tmp.Write(in); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err = tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err = os.Chmod(tmpName, 0600); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err = os.Rename(tmpName, filepath.Join(dir, name)); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

func verifyPrivateCopy(dst string, want map[string][32]byte) error {
	entries, err := os.ReadDir(dst)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, e := range entries {
		name, ok := boundUTF8(e.Name(), 512)
		if !ok {
			return ErrStorageDir
		}
		if strings.HasSuffix(name, ".lock") {
			continue
		}
		sum, inWant := want[name]
		var hashMatch, permBad bool
		if inWant && e.Type()&os.ModeSymlink == 0 && e.Type().IsRegular() {
			in, err := os.ReadFile(filepath.Join(dst, name))
			if err != nil {
				return err
			}
			hashMatch = sha256.Sum256(in) == sum
			info, err := os.Lstat(filepath.Join(dst, name))
			if err != nil {
				return err
			}
			permBad = info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0
		}
		vRes, fErr := adapterw5.TryVaultClassifyVerifyEntry(
			name, e.Type()&os.ModeSymlink != 0, e.Type().IsRegular(), permBad, inWant, hashMatch,
		)
		act, err := unwrapW5(vRes, fErr, ErrStorageDir)
		if err != nil {
			return err
		}
		if act == "seen" {
			seen[name] = true
		}
	}
	if len(seen) != len(want) {
		return ErrStorageDir
	}
	return nil
}

func cleanupCopy(dst string, created bool, names []string) {
	for _, name := range names {
		os.Remove(filepath.Join(dst, name))
	}
	if created {
		os.Remove(dst)
	}
}

// directoryMu serializes handles in this process via reference-counted mutex
// entries so ephemeral or multi-tenant vault paths do not leak memory. macOS
// advisory locks are per process, so a second flock in the same process does
// not exclude another goroutine. The file lock still excludes other processes.
type dirLockEntry struct {
	mu   sync.Mutex
	refs int
}

var (
	directoryMu    sync.Mutex
	directoryLocks = map[string]*dirLockEntry{}
)

func acquireDirLock(lockPath string) *dirLockEntry {
	directoryMu.Lock()
	entry, ok := directoryLocks[lockPath]
	if !ok {
		entry = &dirLockEntry{}
		directoryLocks[lockPath] = entry
	}
	entry.refs++
	directoryMu.Unlock()
	entry.mu.Lock()
	return entry
}

func releaseDirLock(lockPath string, entry *dirLockEntry) {
	entry.mu.Unlock()
	directoryMu.Lock()
	entry.refs--
	if entry.refs == 0 && directoryLocks[lockPath] == entry {
		delete(directoryLocks, lockPath)
	}
	directoryMu.Unlock()
}

func directoryLockCount() int {
	directoryMu.Lock()
	defer directoryMu.Unlock()
	return len(directoryLocks)
}

func (v *vault) readLockStateLocked() (lockState, error) {
	if v.activeLock == nil {
		dec, fErr := adapterw5.TryVaultDecodeLockState(true, 0, lockStateSize, 0, lockStateMagicU64, 0, 0)
		if fErr != nil {
			return lockState{}, nil
		}
		return lockState{nonce: dec.F1, gen: dec.F2, valid: dec.F0}, nil
	}
	n, err := v.activeLock.ReadAt(v.lockBuf[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return lockState{}, err
	}
	var magic, nonce, gen uint64
	if n >= lockStateSize {
		magic = binary.BigEndian.Uint64(v.lockBuf[:8])
		nonce = binary.BigEndian.Uint64(v.lockBuf[8:16])
		gen = binary.BigEndian.Uint64(v.lockBuf[16:24])
	}
	dec, fErr := adapterw5.TryVaultDecodeLockState(false, int64(n), lockStateSize, magic, lockStateMagicU64, nonce, gen)
	if fErr != nil {
		return lockState{}, nil
	}
	return lockState{nonce: dec.F1, gen: dec.F2, valid: dec.F0}, nil
}

func (v *vault) writeLockStateLocked(st lockState) error {
	if v.activeLock == nil {
		return nil
	}
	binary.BigEndian.PutUint64(v.lockBuf[:8], lockStateMagicU64)
	binary.BigEndian.PutUint64(v.lockBuf[8:16], st.nonce)
	binary.BigEndian.PutUint64(v.lockBuf[16:24], st.gen)
	n, err := v.activeLock.WriteAt(v.lockBuf[:], 0)
	if err != nil {
		return err
	}
	if n != lockStateSize {
		return io.ErrShortWrite
	}
	return nil
}

func (v *vault) newLockStateLocked() (lockState, error) {
	if _, err := rand.Read(v.lockBuf[8:16]); err != nil {
		return lockState{}, err
	}
	st := lockState{
		nonce: binary.BigEndian.Uint64(v.lockBuf[8:16]),
		gen:   1,
		valid: true,
	}
	if err := v.writeLockStateLocked(st); err != nil {
		return lockState{}, err
	}
	return st, nil
}

func (v *vault) ensureLockStateLocked() (lockState, error) {
	if v.activeLock == nil {
		return lockState{}, nil
	}
	st, err := v.readLockStateLocked()
	if err != nil {
		return lockState{}, err
	}
	if st.valid {
		return st, nil
	}
	return v.newLockStateLocked()
}

func (v *vault) bumpLockStateLocked() (lockState, error) {
	if v.activeLock == nil {
		return lockState{}, nil
	}
	st, err := v.readLockStateLocked()
	if err != nil {
		return lockState{}, err
	}
	bump, fErr := adapterw5.TryVaultBumpLockState(st.valid, st.nonce, st.gen)
	if fErr != nil || bump.F0 {
		return v.newLockStateLocked()
	}
	st.nonce = bump.F1
	st.gen = bump.F2
	if err := v.writeLockStateLocked(st); err != nil {
		return lockState{}, err
	}
	return st, nil
}

func (v *vault) withLock(fn func() error) error {
	return v.withNamedLockTracked("outbox.lock", true, fn)
}

func (v *vault) withNamedLock(lockName string, fn func() error) error {
	return v.withNamedLockTracked(lockName, false, fn)
}

func (v *vault) withNamedLockTracked(lockName string, trackEpoch bool, fn func() error) error {
	lockPath := filepath.Join(v.dir, lockName)
	entry := acquireDirLock(lockPath)
	defer releaseDirLock(lockPath, entry)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = lockFile(f); err != nil {
		return err
	}
	if trackEpoch {
		v.activeLock = f
		defer func() { v.activeLock = nil }()
	}
	return fn()
}
