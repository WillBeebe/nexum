package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const StatusTimeout = 3 * time.Second
const statusLimit = 16 << 10

// AuthorityScope limits which authority's current state a status signer may
// assert. Configure these locally; a peer cannot nominate its status authority.
type AuthorityScope struct {
	Namespace string `json:"namespace"`
	Authority string `json:"authority"`
}

type statusRequest struct {
	Version   int       `json:"version"`
	Nonce     string    `json:"nonce"`
	Kind      string    `json:"kind"`
	Reference Reference `json:"reference"`
}
type statusResponse struct {
	Request     statusRequest `json:"request"`
	At          time.Time     `json:"at"`
	Head        *Head         `json:"head,omitempty"`
	Observation *Observation  `json:"observation,omitempty"`
	Signature   []byte        `json:"signature"`
}

func (r statusResponse) signingBytes() []byte {
	r.Signature = nil
	return wire("current-status", r)
}
func copyScopes(scopes []AuthorityScope) (map[AuthorityScope]bool, error) {
	if len(scopes) == 0 || len(scopes) > 64 {
		return nil, ErrInvalid
	}
	out := make(map[AuthorityScope]bool, len(scopes))
	for _, s := range scopes {
		if !(Reference{s.Namespace, s.Authority, "scope"}).valid() {
			return nil, ErrInvalid
		}
		out[s] = true
	}
	return out, nil
}
func inScope(scopes map[AuthorityScope]bool, ref Reference) bool {
	return ref.valid() && scopes[AuthorityScope{ref.Namespace, ref.Authority}]
}
func decodeStatus(reader io.Reader, out any) error {
	raw, err := io.ReadAll(io.LimitReader(reader, statusLimit+1))
	if err != nil || len(raw) > statusLimit {
		return ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(out); err != nil {
		return ErrInvalid
	}
	if err = dec.Decode(new(any)); err != io.EOF {
		return ErrInvalid
	}
	return nil
}
func (r statusResponse) valid(now time.Time) bool {
	if r.Request.Version != 1 || !hashPattern.MatchString(r.Request.Nonce) || !r.Request.Reference.valid() || !validJSONTime(r.At) || !fresh(r.At, now) {
		return false
	}
	switch r.Request.Kind {
	case "binding":
		return r.Head != nil && r.Observation == nil && r.Head.Reference == r.Request.Reference && r.Head.Revision >= 1 && r.Head.Revision <= 1024 && hashPattern.MatchString(r.Head.Hash) && validJSONTime(r.Head.CheckedAt) && fresh(r.Head.CheckedAt, now)
	case "endpoint":
		return r.Observation != nil && r.Head == nil && r.Observation.Endpoint.Reference == r.Request.Reference && r.Observation.Endpoint.valid() && validJSONTime(r.Observation.CheckedAt) && fresh(r.Observation.CheckedAt, now)
	}
	return false
}

// NewStatusHandler exposes only authenticated, scoped, challenge-bound status
// reads. Source must read authoritative durable state, validate native evidence,
// and honor context cancellation. The handler does not store or issue identities.
// Serve over HTTPS; protect access tokens and keep request/response bodies out of
// logs. A reverse proxy must preserve the authentication header without logging it.
func NewStatusHandler(source Resolver, signer Identity, accessToken string, scopes []AuthorityScope) (http.Handler, error) {
	if source == nil || len(accessToken) < 32 || strings.ContainsAny(accessToken, "\r\n") {
		return nil, ErrInvalid
	}
	if _, err := signer.Public(); err != nil {
		return nil, ErrInvalid
	}
	allowed, err := copyScopes(scopes)
	if err != nil {
		return nil, err
	}
	key := append([]byte(nil), signer.Signing...)
	tokenHash := sha256.Sum256([]byte("Bearer " + accessToken))
	slots := make(chan struct{}, 16)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		fail := func(code int) { w.WriteHeader(code); _, _ = w.Write([]byte("{\"error\":\"status unavailable\"}\n")) }
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			fail(http.StatusMethodNotAllowed)
			return
		}
		supplied := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(tokenHash[:], supplied[:]) != 1 {
			fail(http.StatusUnauthorized)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			fail(http.StatusTooManyRequests)
			return
		}
		// Bound body reads as well as provider work on a real net/http connection.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(StatusTimeout))
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(StatusTimeout))
		ctx, cancel := context.WithTimeout(r.Context(), StatusTimeout)
		defer cancel()
		r.Body = http.MaxBytesReader(w, r.Body, statusLimit)
		var req statusRequest
		if decodeStatus(r.Body, &req) != nil || req.Version != 1 || !hashPattern.MatchString(req.Nonce) || (req.Kind != "binding" && req.Kind != "endpoint") {
			fail(http.StatusBadRequest)
			return
		}
		if !inScope(allowed, req.Reference) {
			fail(http.StatusForbidden)
			return
		}
		response := statusResponse{Request: req}
		var err error
		if req.Kind == "binding" {
			var h Head
			h, err = source.CurrentBinding(ctx, req.Reference)
			response.Head = &h
		} else {
			var o Observation
			o, err = source.CurrentEndpoint(ctx, req.Reference)
			response.Observation = &o
		}
		response.At = time.Now().UTC()
		if err != nil || ctx.Err() != nil || !response.valid(response.At) {
			fail(http.StatusServiceUnavailable)
			return
		}
		response.Signature = ed25519.Sign(key, response.signingBytes())
		_ = json.NewEncoder(w).Encode(response)
	}), nil
}

// RemoteResolver authenticates status against a verifier-pinned responder key,
// exact authority scopes, TLS and a fresh random challenge for every read. It
// sends public identity references only. No message content or endpoint private
// key is sent. The responder is trusted to report authoritative current state.
type RemoteResolver struct {
	endpoint    string
	signer      Public
	accessToken string
	scopes      map[AuthorityScope]bool
	client      *http.Client
}

func NewRemoteResolver(endpoint string, signer Public, accessToken string, scopes []AuthorityScope, client *http.Client) (*RemoteResolver, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(accessToken) < 32 || strings.ContainsAny(accessToken, "\r\n") || signer.Validate() != nil {
		return nil, ErrInvalid
	}
	allowed, err := copyScopes(scopes)
	if err != nil {
		return nil, err
	}
	// Copy rather than modify the caller's client. Redirects are always refused:
	// status credentials must not move to another URL, even on the same host.
	c := http.Client{}
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.Jar = nil
	signer.Signing = append([]byte(nil), signer.Signing...)
	signer.Encryption = append([]byte(nil), signer.Encryption...)
	return &RemoteResolver{endpoint, signer, accessToken, allowed, &c}, nil
}
func (r *RemoteResolver) read(ctx context.Context, kind string, ref Reference) (statusResponse, error) {
	if !inScope(r.scopes, ref) {
		return statusResponse{}, ErrAuthority
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return statusResponse{}, ErrStale
	}
	request := statusRequest{1, hex.EncodeToString(nonce), kind, ref}
	raw, err := json.Marshal(request)
	if err != nil {
		return statusResponse{}, ErrStale
	}
	ctx, cancel := context.WithTimeout(ctx, StatusTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(raw))
	if err != nil {
		return statusResponse{}, ErrStale
	}
	req.Header.Set("Authorization", "Bearer "+r.accessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	response, err := r.client.Do(req)
	if err != nil {
		return statusResponse{}, ErrStale
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return statusResponse{}, ErrStale
	}
	var result statusResponse
	if decodeStatus(response.Body, &result) != nil || result.Request != request || !result.valid(time.Now()) || !ed25519.Verify(r.signer.Signing, result.signingBytes(), result.Signature) {
		return statusResponse{}, ErrStale
	}
	return result, nil
}
func (r *RemoteResolver) CurrentBinding(ctx context.Context, ref Reference) (Head, error) {
	result, err := r.read(ctx, "binding", ref)
	if err != nil {
		return Head{}, err
	}
	return *result.Head, nil
}
func (r *RemoteResolver) CurrentEndpoint(ctx context.Context, ref Reference) (Observation, error) {
	result, err := r.read(ctx, "endpoint", ref)
	if err != nil {
		return Observation{}, err
	}
	return *result.Observation, nil
}
