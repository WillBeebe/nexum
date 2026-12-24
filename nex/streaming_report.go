package nex

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/nex/internal/streamcore"
)

const (
	StreamingReportSignatureDomain  = "nexum/streaming-report/v3\x00"
	StreamingReportCheckpointDomain = "nexum/streaming-report/checkpoint/v3\x00"
	StreamingReportGenesisDomain    = "nexum/streaming-report/genesis/v3\x00"
	StreamingReportMerkleLeafDomain = "nexum/streaming-merkle-leaf/v3\x00"
	StreamingReportMerkleNodeDomain = "nexum/streaming-merkle-node/v3\x00"
	StreamingReportSealRootDomain   = "nexum/streaming-report/seal-root/v3\x00"
	StreamingReportSealSigDomain    = "nexum/streaming-report/seal-sig/v3\x00"

	maxStreamingChunkBytes  = 4 << 20 // 4 MiB per checkpoint chunk
	maxStreamingSummaryLen  = 4096
	maxStreamingCheckpoints = 1 << 16
)

var (
	ErrStreamingReport        = errors.New("nex: invalid streaming work report")
	ErrStreamingReportSealed  = errors.New("nex: streaming work report already sealed")
	ErrStreamingSeq           = errors.New("nex: invalid or non-monotonic checkpoint sequence")
	ErrStreamingPrevHash      = errors.New("nex: broken checkpoint prev_checkpoint_hash chain")
	ErrStreamingChunkDigest   = errors.New("nex: checkpoint chunk_sha256 mismatch")
	ErrStreamingSignature     = errors.New("nex: invalid streaming checkpoint signature")
	ErrStreamingSealIntegrity = errors.New("nex: invalid sealed root digest or post-seal mutation")
)

// WorkCheckpoint represents one incremental, worker-signed, hash-chained chunk
// of a StreamingWorkReport.
type WorkCheckpoint struct {
	TaskID             string `json:"task_id"`
	Generation         uint64 `json:"generation"`
	Seq                uint64 `json:"seq"`
	PrevCheckpointHash string `json:"prev_checkpoint_hash"`
	ChunkSHA256        string `json:"chunk_sha256"`
	ChunkBytes         []byte `json:"chunk_bytes"`
	Summary            string `json:"summary"`
	TimestampUTC       string `json:"timestamp_utc"`
	WorkerID           string `json:"worker_id"`
	Signature          []byte `json:"signature"`
}

// CheckpointHash returns the canonical hex SHA-256 commitment of this checkpoint
// (binding metadata, ChunkSHA256, ChunkLen, and Signature) used for PrevCheckpointHash
// chaining and Merkle seal leaves.
func (cp WorkCheckpoint) CheckpointHash() string {
	d := checkpointHashBytes(cp)
	return hex.EncodeToString(d[:])
}

func checkpointHashBytes(cp WorkCheckpoint) [32]byte {
	body, err := streamingCheckpointBodyBytes(cp)
	if err != nil {
		panic(fmt.Sprintf("nex: cannot encode checkpoint body: %v", err))
	}
	h := sha256.New()
	_, _ = h.Write([]byte(StreamingReportCheckpointDomain))
	_, _ = h.Write(body)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(cp.Signature)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func cloneWorkCheckpoint(cp WorkCheckpoint) WorkCheckpoint {
	out := cp
	out.ChunkBytes = slices.Clone(cp.ChunkBytes)
	out.Signature = slices.Clone(cp.Signature)
	return out
}

// StreamingWorkReport aggregates signed hash-chained WorkCheckpoint chunks
// and seals them with a Merkle/chain SealedRootDigest.
type StreamingWorkReport struct {
	TaskID           string           `json:"task_id"`
	Generation       uint64           `json:"generation"`
	WorkerID         string           `json:"worker_id"`
	Checkpoints      []WorkCheckpoint `json:"checkpoints"`
	Sealed           bool             `json:"sealed"`
	FinalSummary     string           `json:"final_summary,omitempty"`
	SealedRootDigest string           `json:"sealed_root_digest,omitempty"`
	SealSignature    []byte           `json:"seal_signature,omitempty"`
}

// NewStreamingWorkReport constructs an unsealed StreamingWorkReport bound to taskID,
// generation, and workerID.
func NewStreamingWorkReport(taskID string, generation uint64, workerID string) (*StreamingWorkReport, error) {
	if !validStreamingID(taskID) || !validStreamingID(workerID) {
		return nil, ErrStreamingReport
	}
	return &StreamingWorkReport{
		TaskID:     taskID,
		Generation: generation,
		WorkerID:   workerID,
	}, nil
}

// Clone returns a deep detached copy of r.
func (r *StreamingWorkReport) Clone() *StreamingWorkReport {
	if r == nil {
		return nil
	}
	out := *r
	out.SealSignature = slices.Clone(r.SealSignature)
	if r.Checkpoints != nil {
		out.Checkpoints = make([]WorkCheckpoint, len(r.Checkpoints))
		for i, cp := range r.Checkpoints {
			out.Checkpoints[i] = cloneWorkCheckpoint(cp)
		}
	}
	return &out
}

// AppendCheckpoint creates, hash-chains, and Ed25519-signs the next monotonic WorkCheckpoint
// under domain StreamingReportSignatureDomain ("nexum/streaming-report/v3\x00").
// Fails closed if the report is already sealed or if worker does not match WorkerID.
func (r *StreamingWorkReport) AppendCheckpoint(worker Identity, chunkBytes []byte, summary string, now time.Time) (WorkCheckpoint, error) {
	if r == nil {
		return WorkCheckpoint{}, ErrStreamingReport
	}
	pub, err := worker.Public()
	signerOK := err == nil && pub.Validate() == nil && len(worker.Signing) == ed25519.PrivateKeySize
	tsUTC := now.UTC()
	timeRegressed := false
	if n := len(r.Checkpoints); n > 0 && !now.IsZero() {
		prevTime, perr := parseStreamingTimestampUTC(r.Checkpoints[n-1].TimestampUTC)
		timeRegressed = perr != nil || tsUTC.Before(prevTime)
	}
	res, ferr := streamcore.TryCheckStreamingAppend(streamcore.StreamingAppendReq{
		Mode:          0,
		IsSealedAny:   r.Sealed || r.SealedRootDigest != "" || len(r.SealSignature) > 0 || r.FinalSummary != "",
		IdsValid:      validStreamingID(r.TaskID) && validStreamingID(r.WorkerID),
		CpCount:       int64(len(r.Checkpoints)),
		ChunkLen:      int64(len(chunkBytes)),
		SummaryValid:  len(summary) <= maxStreamingSummaryLen && validUTF8NoControl(summary),
		NowZero:       now.IsZero(),
		SignerValid:   signerOK,
		WorkerMatch:   signerOK && pub.ID() == r.WorkerID,
		TimeRegressed: timeRegressed,
	})
	if err := mapStreamCoreErr(res, ferr, ErrStreamingReport); err != nil {
		return WorkCheckpoint{}, err
	}
	seq := uint64(len(r.Checkpoints) + 1)
	prevHash := genesisCheckpointHash(r.TaskID, r.Generation, r.WorkerID)
	if seq > 1 {
		prevHash = r.Checkpoints[len(r.Checkpoints)-1].CheckpointHash()
	}
	chunkSum := sha256.Sum256(chunkBytes)
	cp := WorkCheckpoint{
		TaskID: r.TaskID, Generation: r.Generation, Seq: seq, PrevCheckpointHash: prevHash,
		ChunkSHA256: hex.EncodeToString(chunkSum[:]), ChunkBytes: slices.Clone(chunkBytes),
		Summary: summary, TimestampUTC: tsUTC.Format(time.RFC3339Nano), WorkerID: r.WorkerID,
	}
	msg, err := streamingCheckpointSigningBytes(cp)
	if err != nil {
		return WorkCheckpoint{}, err
	}
	cp.Signature = ed25519.Sign(worker.Signing, msg)
	r.Checkpoints = append(r.Checkpoints, cp)
	return cloneWorkCheckpoint(cp), nil
}

// Seal finalizes the StreamingWorkReport with finalSummary and computes SealedRootDigest
// over the domain-separated Merkle tree and hash chain tip of all recorded checkpoints.
func (r *StreamingWorkReport) Seal(finalSummary string) (string, error) {
	if r == nil {
		return "", ErrStreamingReport
	}
	res, ferr := streamcore.TryCheckStreamingAppend(streamcore.StreamingAppendReq{
		Mode:         1,
		IsSealedAny:  r.Sealed || r.SealedRootDigest != "" || len(r.SealSignature) > 0,
		IdsValid:     validStreamingID(r.TaskID) && validStreamingID(r.WorkerID),
		CpCount:      int64(len(r.Checkpoints)),
		SummaryValid: len(finalSummary) <= maxStreamingSummaryLen && validUTF8NoControl(finalSummary),
	})
	if err := mapStreamCoreErr(res, ferr, ErrStreamingReport); err != nil {
		return "", err
	}
	leaves := make([][32]byte, len(r.Checkpoints))
	for i, cp := range r.Checkpoints {
		leaves[i] = checkpointHashBytes(cp)
	}
	root := computeStreamingSealedRoot(r.TaskID, r.Generation, r.WorkerID, leaves, finalSummary)
	r.Sealed = true
	r.FinalSummary = finalSummary
	r.SealedRootDigest = root
	return root, nil
}

// SealSigned seals the report and additionally signs the SealedRootDigest with worker's Ed25519 key
// to prevent unauthorized re-sealing after checkpoint truncation.
func (r *StreamingWorkReport) SealSigned(worker Identity, finalSummary string) (string, error) {
	if r == nil {
		return "", ErrStreamingReport
	}
	pub, err := worker.Public()
	if err != nil || pub.Validate() != nil || len(worker.Signing) != ed25519.PrivateKeySize || pub.ID() != r.WorkerID {
		return "", ErrStreamingSignature
	}
	root, err := r.Seal(finalSummary)
	if err != nil {
		return "", err
	}
	msg, err := streamingSealSigningBytes(root, r.TaskID, r.Generation, r.WorkerID, uint64(len(r.Checkpoints)))
	if err != nil {
		return "", err
	}
	r.SealSignature = ed25519.Sign(worker.Signing, msg)
	return root, nil
}

// StreamingReportVerifier performs pure offline incremental verification of incoming
// WorkCheckpoint chunks and final SealedRootDigest verification.
type StreamingReportVerifier struct {
	workerPub Public
	taskID    string
	gen       uint64
	workerID  string
	nextSeq   uint64
	prevHash  string
	prevTime  time.Time
	leaves    [][32]byte
	sealed    bool
}

// NewStreamingReportVerifier creates an incremental verifier pinned to workerPub, taskID, and generation.
func NewStreamingReportVerifier(workerPub Public, taskID string, generation uint64) (*StreamingReportVerifier, error) {
	if err := workerPub.Validate(); err != nil {
		return nil, fmtStreamingVerifyErr(ErrStreamingSignature, err)
	}
	if !validStreamingID(taskID) {
		return nil, ErrStreamingReport
	}
	workerID := workerPub.ID()
	return &StreamingReportVerifier{
		workerPub: clonePublic(workerPub),
		taskID:    taskID,
		gen:       generation,
		workerID:  workerID,
		nextSeq:   1,
		prevHash:  genesisCheckpointHash(taskID, generation, workerID),
	}, nil
}

// Count returns the number of verified checkpoints accepted so far.
func (v *StreamingReportVerifier) Count() uint64 {
	if v == nil {
		return 0
	}
	return uint64(len(v.leaves))
}

// VerifyNext incrementally verifies one WorkCheckpoint chunk in O(1), enforcing:
// - non-sealed verifier state
// - matching TaskID, Generation, WorkerID
// - monotonic Seq (1..N without gaps or duplicates)
// - unbroken PrevCheckpointHash chain
// - ChunkSHA256 == sha256(ChunkBytes)
// - valid non-decreasing UTC RFC3339Nano TimestampUTC
// - valid Ed25519 signature over domain "nexum/streaming-report/v3\x00"
func (v *StreamingReportVerifier) VerifyNext(cp WorkCheckpoint) error {
	if v == nil {
		return ErrStreamingReport
	}
	res, ferr := streamcore.TryCheckStreamingVerify(streamcore.StreamingVerifyReq{
		Mode:          0,
		Sealed:        v.sealed,
		Count:         uint64(len(v.leaves)),
		ChunkLen:      int64(len(cp.ChunkBytes)),
		MetaMatch:     cp.TaskID == v.taskID && cp.Generation == v.gen && cp.WorkerID == v.workerID,
		SummaryValid:  len(cp.Summary) <= maxStreamingSummaryLen && validUTF8NoControl(cp.Summary),
		Seq:           cp.Seq,
		NextSeq:       v.nextSeq,
		PrevHashOk:    protocolHash(cp.PrevCheckpointHash) && subtle.ConstantTimeCompare([]byte(cp.PrevCheckpointHash), []byte(v.prevHash)) == 1,
		ChunkShaValid: protocolHash(cp.ChunkSHA256),
	})
	if err := mapStreamCoreErr(res, ferr, ErrStreamingReport); err != nil {
		return err
	}
	sum := sha256.Sum256(cp.ChunkBytes)
	ts, tsErr := parseStreamingTimestampUTC(cp.TimestampUTC)
	res2, ferr2 := streamcore.TryCheckStreamingVerify(streamcore.StreamingVerifyReq{
		Mode:          1,
		ChunkShaMatch: subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(cp.ChunkSHA256)) == 1,
		TsValid:       tsErr == nil,
		TimeRegressed: tsErr == nil && !v.prevTime.IsZero() && ts.Before(v.prevTime),
		SigLen:        int64(len(cp.Signature)),
	})
	if err := mapStreamCoreErr(res2, ferr2, ErrStreamingReport); err != nil {
		return err
	}
	msg, err := streamingCheckpointSigningBytes(cp)
	if err != nil {
		return err
	}
	if !ed25519.Verify(v.workerPub.Signing, msg, cp.Signature) {
		return ErrStreamingSignature
	}
	v.leaves = append(v.leaves, checkpointHashBytes(cp))
	v.prevHash = cp.CheckpointHash()
	v.prevTime = ts
	v.nextSeq++
	return nil
}

// VerifySeal verifies that finalSummary, sealedRootDigest, and optional sealSig match
// the exact verified checkpoint sequence, detecting truncation, extra post-seal chunks,
// tampered FinalSummary, or corrupted root digests fail-closed. Use VerifySealStrict
// when a worker-signed SealSignature is mandatory to prevent relay truncation + re-seal.
func (v *StreamingReportVerifier) VerifySeal(finalSummary, sealedRootDigest string, sealSig []byte) error {
	return v.verifySeal(finalSummary, sealedRootDigest, sealSig, false)
}

// VerifySealStrict verifies the sealed root digest AND requires a valid Ed25519
// SealSignature from workerPub, preventing untrusted relays from truncating tail
// checkpoints and forging an unsigned Seal.
func (v *StreamingReportVerifier) VerifySealStrict(finalSummary, sealedRootDigest string, sealSig []byte) error {
	return v.verifySeal(finalSummary, sealedRootDigest, sealSig, true)
}

func (v *StreamingReportVerifier) verifySeal(finalSummary, sealedRootDigest string, sealSig []byte, requireSignature bool) error {
	if v == nil {
		return ErrStreamingSealIntegrity
	}
	summaryOK := len(finalSummary) <= maxStreamingSummaryLen && validUTF8NoControl(finalSummary)
	rootValid := protocolHash(sealedRootDigest)
	rootMatch := false
	if len(v.leaves) > 0 && !v.sealed && summaryOK && rootValid {
		expectedRoot := computeStreamingSealedRoot(v.taskID, v.gen, v.workerID, v.leaves, finalSummary)
		rootMatch = subtle.ConstantTimeCompare([]byte(expectedRoot), []byte(sealedRootDigest)) == 1
	}
	res, ferr := streamcore.TryCheckStreamingVerify(streamcore.StreamingVerifyReq{
		Mode: 2, Sealed: v.sealed, Count: uint64(len(v.leaves)), SummaryValid: summaryOK,
		RootValid: rootValid, RootMatch: rootMatch, RequireSig: requireSignature, SigLen: int64(len(sealSig)),
	})
	if err := mapStreamCoreErr(res, ferr, ErrStreamingSealIntegrity); err != nil {
		return err
	}
	if requireSignature || len(sealSig) > 0 {
		msg, err := streamingSealSigningBytes(sealedRootDigest, v.taskID, v.gen, v.workerID, uint64(len(v.leaves)))
		if err != nil {
			return err
		}
		if !ed25519.Verify(v.workerPub.Signing, msg, sealSig) {
			return ErrStreamingSealIntegrity
		}
	}
	v.sealed = true
	return nil
}

// VerifyStreamingWorkReport performs full offline fail-closed verification of report
// against workerPub using StreamingReportVerifier (accepting incremental unsealed
// prefixes, unsigned Seal(), and signed SealSigned()).
func VerifyStreamingWorkReport(workerPub Public, report *StreamingWorkReport) error {
	return verifyStreamingWorkReport(workerPub, report, false)
}

// VerifyStreamingWorkReportStrict performs full offline fail-closed verification of a
// finalized StreamingWorkReport, requiring report.Sealed == true and a valid worker
// Ed25519 SealSignature (rejecting unsealed or unsigned-seal reports).
func VerifyStreamingWorkReportStrict(workerPub Public, report *StreamingWorkReport) error {
	return verifyStreamingWorkReport(workerPub, report, true)
}

func verifyStreamingWorkReport(workerPub Public, report *StreamingWorkReport, requireSignedSeal bool) error {
	if report == nil || len(report.Checkpoints) == 0 {
		return ErrStreamingReport
	}
	v, err := NewStreamingReportVerifier(workerPub, report.TaskID, report.Generation)
	if err != nil {
		return err
	}
	if report.WorkerID != v.workerID {
		return ErrStreamingSignature
	}
	for _, cp := range report.Checkpoints {
		if err := v.VerifyNext(cp); err != nil {
			return err
		}
	}
	hasSealArtifact := report.Sealed || report.SealedRootDigest != "" || len(report.SealSignature) > 0 || report.FinalSummary != ""
	res, ferr := streamcore.TryCheckStreamingVerify(streamcore.StreamingVerifyReq{
		Mode: 3, RequireSig: requireSignedSeal, ReportSealed: report.Sealed, HasSealArtifact: hasSealArtifact,
	})
	if err := mapStreamCoreErr(res, ferr, ErrStreamingSealIntegrity); err != nil {
		return err
	}
	if requireSignedSeal {
		return v.VerifySealStrict(report.FinalSummary, report.SealedRootDigest, report.SealSignature)
	}
	if hasSealArtifact {
		return v.VerifySeal(report.FinalSummary, report.SealedRootDigest, report.SealSignature)
	}
	return nil
}

func validStreamingID(id string) bool {
	ok, err := streamcore.TryValidStreamingId(id)
	return err == nil && ok
}

func parseStreamingTimestampUTC(ts string) (time.Time, error) {
	if !strings.HasSuffix(ts, "Z") {
		return time.Time{}, ErrStreamingReport
	}
	parsed, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return time.Time{}, ErrStreamingReport
	}
	// Enforce canonical RFC3339Nano formatting so TimestampUTC cannot carry non-canonical zero padding/offset tricks.
	if parsed.UTC().Format(time.RFC3339Nano) != ts {
		return time.Time{}, ErrStreamingReport
	}
	return parsed.UTC(), nil
}

func genesisCheckpointHash(taskID string, generation uint64, workerID string) string {
	payload := struct {
		TaskID     string `json:"task_id"`
		Generation uint64 `json:"generation"`
		WorkerID   string `json:"worker_id"`
	}{
		TaskID:     taskID,
		Generation: generation,
		WorkerID:   workerID,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		panic(fmt.Sprintf("nex: cannot encode streaming genesis payload: %v", err))
	}
	h := sha256.New()
	_, _ = h.Write([]byte(StreamingReportGenesisDomain))
	_, _ = h.Write(encoded)
	return hex.EncodeToString(h.Sum(nil))
}

func streamingCheckpointBodyBytes(cp WorkCheckpoint) ([]byte, error) {
	payload := struct {
		TaskID             string `json:"task_id"`
		Generation         uint64 `json:"generation"`
		Seq                uint64 `json:"seq"`
		PrevCheckpointHash string `json:"prev_checkpoint_hash"`
		ChunkSHA256        string `json:"chunk_sha256"`
		ChunkLen           int    `json:"chunk_len"`
		Summary            string `json:"summary"`
		TimestampUTC       string `json:"timestamp_utc"`
		WorkerID           string `json:"worker_id"`
	}{
		TaskID:             cp.TaskID,
		Generation:         cp.Generation,
		Seq:                cp.Seq,
		PrevCheckpointHash: cp.PrevCheckpointHash,
		ChunkSHA256:        cp.ChunkSHA256,
		ChunkLen:           len(cp.ChunkBytes),
		Summary:            cp.Summary,
		TimestampUTC:       cp.TimestampUTC,
		WorkerID:           cp.WorkerID,
	}
	return json.Marshal(payload)
}

func streamingCheckpointSigningBytes(cp WorkCheckpoint) ([]byte, error) {
	encoded, err := streamingCheckpointBodyBytes(cp)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(StreamingReportSignatureDomain)+len(encoded))
	out = append(out, StreamingReportSignatureDomain...)
	out = append(out, encoded...)
	return out, nil
}

func streamingSealSigningBytes(sealedRootDigest, taskID string, generation uint64, workerID string, count uint64) ([]byte, error) {
	payload := struct {
		SealedRootDigest string `json:"sealed_root_digest"`
		TaskID           string `json:"task_id"`
		Generation       uint64 `json:"generation"`
		WorkerID         string `json:"worker_id"`
		CheckpointCount  uint64 `json:"checkpoint_count"`
	}{
		SealedRootDigest: sealedRootDigest,
		TaskID:           taskID,
		Generation:       generation,
		WorkerID:         workerID,
		CheckpointCount:  count,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(StreamingReportSealSigDomain)+len(encoded))
	out = append(out, StreamingReportSealSigDomain...)
	out = append(out, encoded...)
	return out, nil
}

func computeStreamingMerkleRoot(checkpointHashes [][32]byte) string {
	if len(checkpointHashes) == 0 {
		return ""
	}
	level := make([][32]byte, len(checkpointHashes))
	for i, ch := range checkpointHashes {
		h := sha256.New()
		_, _ = h.Write([]byte(StreamingReportMerkleLeafDomain))
		_, _ = h.Write(ch[:])
		copy(level[i][:], h.Sum(nil))
	}
	for len(level) > 1 {
		nextLen := (len(level) + 1) / 2
		next := make([][32]byte, nextLen)
		for i := 0; i < nextLen; i++ {
			left := level[2*i]
			right := left
			if 2*i+1 < len(level) {
				right = level[2*i+1]
			}
			h := sha256.New()
			_, _ = h.Write([]byte(StreamingReportMerkleNodeDomain))
			_, _ = h.Write(left[:])
			_, _ = h.Write(right[:])
			copy(next[i][:], h.Sum(nil))
		}
		level = next
	}
	return hex.EncodeToString(level[0][:])
}

func computeStreamingSealedRoot(taskID string, generation uint64, workerID string, checkpointHashes [][32]byte, finalSummary string) string {
	merkleRoot := computeStreamingMerkleRoot(checkpointHashes)
	chainTip := hex.EncodeToString(checkpointHashes[len(checkpointHashes)-1][:])
	payload := struct {
		TaskID          string `json:"task_id"`
		Generation      uint64 `json:"generation"`
		WorkerID        string `json:"worker_id"`
		CheckpointCount uint64 `json:"checkpoint_count"`
		MerkleRoot      string `json:"merkle_root"`
		ChainTipHash    string `json:"chain_tip_hash"`
		FinalSummary    string `json:"final_summary"`
	}{
		TaskID:          taskID,
		Generation:      generation,
		WorkerID:        workerID,
		CheckpointCount: uint64(len(checkpointHashes)),
		MerkleRoot:      merkleRoot,
		ChainTipHash:    chainTip,
		FinalSummary:    finalSummary,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		panic(fmt.Sprintf("nex: cannot encode streaming sealed root payload: %v", err))
	}
	h := sha256.New()
	_, _ = h.Write([]byte(StreamingReportSealRootDomain))
	_, _ = h.Write(encoded)
	return hex.EncodeToString(h.Sum(nil))
}

func fmtStreamingVerifyErr(sentinel, inner error) error {
	if inner == nil {
		return sentinel
	}
	return errors.Join(sentinel, inner)
}
