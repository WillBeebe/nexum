package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

var ErrConflict = errors.New("identity: current binding changed")

// EndpointResolver is the native admission authority, owned by the integrating
// service. Inside a publication transaction it must read that same transaction.
type EndpointResolver interface {
	CurrentEndpoint(context.Context, Reference) (Observation, error)
}

// BindingReader is implemented by both *sql.DB and *sql.Tx. A transaction allows
// the host service to read native admission and binding state in one snapshot.
type BindingReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// InitializeBindingSchema creates one metadata-only table in a host-owned SQLite
// database. The host owns opening, durability settings, permissions, migrations,
// backup/restore and closing the database. No cloud service or network is used.
func InitializeBindingSchema(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return ErrInvalid
	}
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS nex_identity_bindings (
  authority TEXT NOT NULL,
  binding_id TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 1024),
  head_hash TEXT NOT NULL,
  record BLOB NOT NULL,
  PRIMARY KEY(authority, binding_id, revision)
 )`)
	return err
}

// ReadBindingHistory verifies the complete stored signature chain. Missing or
// corrupt records fail closed; the database is not treated as a signature proof.
func ReadBindingHistory(ctx context.Context, reader BindingReader, ref Reference) ([]Binding, error) {
	if reader == nil || !ref.valid() || ref.Namespace != BindingNamespace {
		return nil, ErrInvalid
	}
	rows, err := reader.QueryContext(ctx, `SELECT revision, head_hash, record FROM nex_identity_bindings WHERE authority=? AND binding_id=? ORDER BY revision LIMIT 1025`, ref.Authority, ref.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var chain []Binding
	for rows.Next() {
		var revision int64
		var hash string
		var raw []byte
		if err = rows.Scan(&revision, &hash, &raw); err != nil {
			return nil, err
		}
		if len(raw) > statusLimit || len(chain) >= 1024 {
			return nil, ErrInvalid
		}
		var b Binding
		if json.Unmarshal(raw, &b) != nil || b.Reference() != ref || b.Revision != revision || b.Hash() != hash {
			return nil, ErrInvalid
		}
		chain = append(chain, b)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(chain) == 0 {
		return nil, ErrStale
	}
	if err = VerifyChain(chain); err != nil {
		return nil, err
	}
	return chain, nil
}

// ReadBindingHead includes the actual observation time, not the record creation
// time. History remains readable after expiry and revocation; Verify enforces
// whether an identity may currently be used.
func ReadBindingHead(ctx context.Context, reader BindingReader, ref Reference) (Head, error) {
	chain, err := ReadBindingHistory(ctx, reader, ref)
	if err != nil {
		return Head{}, err
	}
	b := chain[len(chain)-1]
	return Head{Reference: b.Reference(), Revision: b.Revision, Hash: b.Hash(), Revoked: b.Status == "revoked", CheckedAt: time.Now().UTC()}, nil
}

// PublishBinding appends one authentic successor in the caller's SQLite
// transaction. Policy is verifier-owned, not a request field. Native must read
// authoritative endpoint state through this same transaction, so native and
// binding changes can commit together. Revocation deliberately does not require
// an active native credential. Roll back the transaction on any error.
//
// This function neither commits nor creates subscriber authority. An identical
// current body is idempotent; old or divergent successors return ErrConflict.
// verifyRecord rejects unsigned drafts, partial active countersignatures and
// revoked genesis. VerifyChain still guards an empty history, and a successor
// must match the stored head. Active rows still require fresh native endpoints.
func PublishBinding(ctx context.Context, tx *sql.Tx, b Binding, policy Policy, native EndpointResolver, now time.Time) error {
	if tx == nil || b.verifyRecord() != nil {
		return ErrInvalid
	}
	issuer, ok := policy.Issuers[b.Issuer.ID()]
	if !ok || issuer.Validate() != nil || issuer.ID() != b.Issuer.ID() || policy.Subject != b.Subject || policy.Audience != b.Audience {
		return ErrAuthority
	}
	if now.Before(b.At) || (b.Status == "active" && !now.Before(b.ExpiresAt)) {
		return ErrExpired
	}
	raw, err := json.Marshal(b)
	if err != nil || len(raw) > statusLimit {
		return ErrInvalid
	}
	chain, err := ReadBindingHistory(ctx, tx, b.Reference())
	if err != nil && !errors.Is(err, ErrStale) {
		return err
	}
	previous := ""
	identical := false
	if len(chain) == 0 {
		if VerifyChain([]Binding{b}) != nil {
			return ErrInvalid
		}
	} else {
		last := chain[len(chain)-1]
		previous = last.Hash()
		identical = previous == b.Hash()
		if !identical && (last.Revision+1 != b.Revision || b.Previous != previous) {
			return ErrConflict
		}
		if !identical && verifySuccessor(last, b) != nil {
			return ErrInvalid
		}
	}
	if b.Status == "active" {
		if native == nil {
			return ErrStale
		}
		for _, endpoint := range b.Endpoints {
			observation, err := native.CurrentEndpoint(ctx, endpoint.Reference)
			if err != nil || observation.Revoked || !fresh(observation.CheckedAt, now) || !observation.Endpoint.valid() || digest("endpoint", observation.Endpoint) != digest("endpoint", endpoint) {
				return ErrStale
			}
		}
	}
	if identical {
		return nil
	}
	// One insert changes current state and history together. The predicate and
	// primary key reject a stale writer even if another connection won the race.
	result, err := tx.ExecContext(ctx, `INSERT INTO nex_identity_bindings(authority,binding_id,revision,head_hash,record)
 SELECT ?,?,?,?,? WHERE COALESCE((SELECT head_hash FROM nex_identity_bindings WHERE authority=? AND binding_id=? ORDER BY revision DESC LIMIT 1),'')=?
 ON CONFLICT(authority,binding_id,revision) DO NOTHING`, b.Issuer.ID(), b.ID, b.Revision, b.Hash(), raw, b.Issuer.ID(), b.ID, previous)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrConflict
	}
	return nil
}

// LocalResolver composes local binding records with the integrating service's
// native authority. Use transaction-bound reads when admission needs an atomic
// snapshot; separate methods on *sql.DB do not provide a cross-record lease.
type LocalResolver struct {
	reader BindingReader
	native EndpointResolver
}

func NewLocalResolver(reader BindingReader, native EndpointResolver) (*LocalResolver, error) {
	if reader == nil || native == nil {
		return nil, ErrInvalid
	}
	return &LocalResolver{reader, native}, nil
}
func (r *LocalResolver) CurrentBinding(ctx context.Context, ref Reference) (Head, error) {
	return ReadBindingHead(ctx, r.reader, ref)
}
func (r *LocalResolver) CurrentEndpoint(ctx context.Context, ref Reference) (Observation, error) {
	return r.native.CurrentEndpoint(ctx, ref)
}
