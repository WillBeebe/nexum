// Package decision records signed, content-addressed decisions in a causal DAG.
// Each author maintains one chain per ledger. Extra edges let a decision cite
// work in other scopes, including the tips of independently verified subgraphs.
package decision

import (
	"crypto/ed25519"
	"errors"
	"maps"
	"slices"
	"sync"

	"github.com/WillBeebe/nexum/v3/decision/internal/decisioncore"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	domain     = "decision/v1"
	MaxAuthors = 4096
	MaxNodes   = 65536
	MaxParents = 256 // Additional dependencies, excluding Previous.
	MaxEdges   = 262144
)

var (
	ErrInvalid = errors.New("decision: invalid commitment or signature")
	ErrMissing = errors.New("decision: missing dependency")
	ErrFork    = errors.New("decision: conflicting author history")
	ErrLimit   = errors.New("decision: capacity exceeded")
)

func mapDecErr(code string) error {
	switch code {
	case "ErrMissing":
		return ErrMissing
	case "ErrFork":
		return ErrFork
	case "ErrLimit":
		return ErrLimit
	default:
		return ErrInvalid
	}
}

// Record contains only lowercase SHA-256 commitments. Author is a nex.Public
// ID. Previous is empty at genesis. Scope identifies a nested workflow, and
// Content commits to the application-specific decision and supporting evidence.
// Parents contains additional node IDs, distinct from each other and Previous.
type Record struct {
	Ledger   string   `json:"ledger"`
	Author   string   `json:"author"`
	Scope    string   `json:"scope"`
	Content  string   `json:"content"`
	Previous string   `json:"previous,omitempty"`
	Parents  []string `json:"parents,omitempty"`
}

// Node is a portable statement. Merge verifies its signature and dependencies.
type Node struct {
	Record    Record `json:"record"`
	Signature []byte `json:"signature"`
}

// ID commits to both the record and signature. A digest alone proves no authorship.
func (n Node) ID() string { return nex.Hash(n) }

func (n Node) clone() Node {
	n.Record.Parents = slices.Clone(n.Record.Parents)
	n.Signature = slices.Clone(n.Signature)
	return n
}

func (r Record) validate() error {
	hRes, err := decisioncore.TryValidateRecordHeader(
		r.Ledger, r.Author, r.Scope, r.Content, r.Previous, int64(len(r.Parents)), MaxParents,
	)
	if err != nil {
		return ErrInvalid
	}
	if !hRes.Ok {
		return mapDecErr(hRes.Err)
	}
	pRes, err := decisioncore.TryValidateParents(r.Parents, r.Previous, false)
	if err != nil {
		return ErrInvalid
	}
	if !pRes.Ok {
		return mapDecErr(pRes.Err)
	}
	return nil
}

func (r Record) canonical() bool {
	res, err := decisioncore.TryValidateParents(r.Parents, r.Previous, true)
	return err == nil && res.Ok
}

// Sign sorts a private copy of the additional parents. The signer must check
// permission and its last durable head before signing. A valid signature can
// still belong to a fork or depend on a node the receiver does not yet have.
func Sign(key nex.Identity, r Record) (Node, error) {
	pub, err := key.Public()
	if err != nil || pub.ID() != r.Author {
		return Node{}, ErrInvalid
	}
	if err := r.validate(); err != nil {
		return Node{}, err
	}
	r.Parents = slices.Clone(r.Parents)
	slices.Sort(r.Parents)
	if !r.canonical() {
		return Node{}, ErrInvalid
	}
	return Node{Record: r, Signature: nex.Sign(key, domain, r)}, nil
}

func (n Node) checkShape() error {
	if err := n.Record.validate(); err != nil {
		return err
	}
	if !n.Record.canonical() {
		return ErrInvalid
	}
	sRes, err := decisioncore.TryCheckSigLen(int64(len(n.Signature)))
	if err != nil || !sRes.Ok {
		return ErrInvalid
	}
	return nil
}

func (n Node) verifySignature(author nex.Public) error {
	if nex.Verify(author, domain, n.Record, n.Signature) != nil || author.ID() != n.Record.Author {
		return ErrInvalid
	}
	return nil
}

// Verify checks the canonical record and signature against a pinned author.
// It does not check ledger membership, dependencies, forks or freshness.
// Use Graph.Merge to establish ancestry in a particular ledger.
func (n Node) Verify(author nex.Public) error {
	if err := n.checkShape(); err != nil {
		return err
	}
	if len(n.Signature) != ed25519.SignatureSize {
		return ErrInvalid
	}
	return n.verifySignature(author)
}

// Graph is an in-memory, concurrency-safe replica. Construct with New.
// Applications persist snapshots and independently retain trusted heads.
type Graph struct {
	mu     sync.RWMutex
	ledger string
	pins   map[string]nex.Public
	heads  map[string]string
	nodes  map[string]Node
	edges  int
}

// New pins the ledger and approved identities out of band. Two identities
// sharing a signing key cannot have independent histories in one ledger.
func New(ledger string, pins []nex.Public) (*Graph, error) {
	allValid, distinct := true, true
	var g *Graph
	if len(pins) <= MaxAuthors {
		g = &Graph{
			ledger: ledger,
			pins:   make(map[string]nex.Public, len(pins)),
			heads:  make(map[string]string),
			nodes:  make(map[string]Node),
		}
		keys := map[string]bool{}
		for _, p := range pins {
			if p.Validate() != nil {
				allValid = false
				break
			}
			if keys[string(p.Signing)] {
				distinct = false
				break
			}
			keys[string(p.Signing)] = true
			g.pins[p.ID()] = nex.Public{Signing: slices.Clone(p.Signing), Encryption: slices.Clone(p.Encryption)}
		}
	}
	res, err := decisioncore.TryCheckNewGraph(ledger, int64(len(pins)), MaxAuthors, allValid, distinct)
	if err != nil {
		return nil, ErrInvalid
	}
	if !res.Ok {
		return nil, mapDecErr(res.Err)
	}
	return g, nil
}

func (r Record) dependencies() []string {
	if r.Previous == "" {
		return r.Parents
	}
	return append([]string{r.Previous}, r.Parents...)
}

// Merge verifies and installs an unordered batch atomically. Replays are
// harmless. A missing dependency or conflicting successor rejects the batch.
func (g *Graph) Merge(batch []Node) error {
	bRes, err := decisioncore.TryCheckMergeBatchLen(int64(len(batch)), MaxNodes)
	if err != nil {
		return ErrInvalid
	}
	if !bRes.Ok {
		return mapDecErr(bRes.Err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	staged := make(map[string]Node)
	edges, batchEdges := g.edges, 0
	for _, n := range batch {
		r := n.Record
		if err := n.checkShape(); err != nil {
			return err
		}
		pin, ok := g.pins[r.Author]
		id := n.ID()
		_, inGraph := g.nodes[id]
		_, inStaged := staged[id]
		seen := inGraph || inStaged
		hasPrev := r.Previous != ""
		count := len(r.Parents)
		if hasPrev {
			count++
		}
		sigOK := false
		if ok && r.Ledger == g.ledger && !seen && batchEdges+count <= MaxEdges && len(staged)+len(g.nodes) < MaxNodes && edges+count <= MaxEdges {
			sigOK = n.verifySignature(pin) == nil
		}
		mRes, err := decisioncore.TryPlanMergeStep(
			ok, r.Ledger == g.ledger, int64(len(r.Parents)), hasPrev,
			int64(batchEdges), seen, int64(len(staged)+len(g.nodes)), int64(edges),
			sigOK, MaxNodes, MaxEdges,
		)
		if err != nil {
			return ErrInvalid
		}
		if !mRes.Ok {
			return mapDecErr(mRes.Err)
		}
		batchEdges = int(mRes.Val.F0)
		edges = int(mRes.Val.F1)
		if mRes.Val.F2 {
			staged[id] = n.clone()
		}
	}
	if len(staged) == 0 {
		return nil
	}
	order, err := ordered(staged, g.nodes)
	if err != nil {
		return err
	}
	tips := maps.Clone(g.heads)
	for _, id := range order {
		r := staged[id].Record
		hRes, err := decisioncore.TryCheckMergeHeadStep(r.Previous, tips[r.Author])
		if err != nil {
			return ErrInvalid
		}
		if !hRes.Ok {
			return mapDecErr(hRes.Err)
		}
		tips[r.Author] = id
	}
	maps.Copy(g.nodes, staged)
	g.edges, g.heads = edges, tips
	return nil
}

// ordered uses stable ID order to break ties among available nodes. It checks
// closure relative to an already verified prefix and handles deep graphs
// iteratively, without a call frame per edge.
func ordered(nodes, prefix map[string]Node) ([]string, error) {
	pending := make(map[string]int)
	children := make(map[string][]string)
	order := make([]string, 0, len(nodes))
	for _, id := range slices.Sorted(maps.Keys(nodes)) {
		for _, dep := range nodes[id].Record.dependencies() {
			if _, ok := nodes[dep]; ok {
				pending[id]++
				children[dep] = append(children[dep], id)
			} else if _, ok := prefix[dep]; !ok {
				return nil, ErrMissing
			}
		}
		if pending[id] == 0 {
			order = append(order, id)
		}
	}
	for i := 0; i < len(order); i++ {
		for _, child := range children[order[i]] {
			pending[child]--
			if pending[child] == 0 {
				order = append(order, child)
			}
		}
	}
	fRes, err := decisioncore.TryCheckOrderedFinal(int64(len(order)), int64(len(nodes)))
	if err != nil || !fRes.Ok {
		return nil, ErrInvalid
	}
	return order, nil
}

// Head returns an author's latest accepted node ID or "" before genesis.
func (g *Graph) Head(author string) string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.heads[author]
}

// Heads returns a copy of the author frontier. Authors without decisions are absent.
func (g *Graph) Heads() map[string]string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return maps.Clone(g.heads)
}

// Root commits to the ledger and current author heads, which transitively
// commit to every node. The caller must authenticate a remote root separately.
func (g *Graph) Root() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return nex.Hash(struct {
		Domain, Ledger string
		Heads          map[string]string
	}{domain + "/root", g.ledger, g.heads})
}

// Node looks up a verified node and returns a detached copy.
func (g *Graph) Node(id string) (Node, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	n, ok := g.nodes[id]
	return n.clone(), ok
}
