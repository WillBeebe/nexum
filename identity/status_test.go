package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
)

const statusTestToken = "synthetic-status-read-token-32-bytes"

func statusFixture(t *testing.T) (Binding, Policy, *authority, Identity, []AuthorityScope) {
	t.Helper()
	issuer, owner, _, endpoint, policy, _ := fixture(t)
	b, err := Issue(issuer, policy.Subject, policy.Audience, []Endpoint{endpoint}, []Identity{owner}, time.Now().UTC().Add(-time.Second), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	source := &authority{}
	source.publish(b, time.Now().UTC())
	signer, _ := circuit.NewIdentity()
	scopes := []AuthorityScope{{BindingNamespace, b.Issuer.ID()}, {endpoint.Reference.Namespace, endpoint.Reference.Authority}}
	return b, policy, source, signer, scopes
}
func TestRemoteCurrentStateVerification(t *testing.T) {
	b, policy, source, signer, scopes := statusFixture(t)
	handler, err := NewStatusHandler(source, signer, statusTestToken, scopes)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	pub, _ := signer.Public()
	remote, err := NewRemoteResolver(server.URL, pub, statusTestToken, scopes, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Verify(context.Background(), []Binding{b}, policy, remote, time.Now()); err != nil {
		t.Fatal(err)
	}
	source.head.Revoked = true
	if _, err = Verify(context.Background(), []Binding{b}, policy, remote, time.Now()); !errors.Is(err, ErrRevoked) {
		t.Fatal("remote revocation", err)
	}
	source.head.Revoked = false
	observation := source.endpoints[b.Endpoints[0].Reference]
	observation.Revoked = true
	source.endpoints[b.Endpoints[0].Reference] = observation
	if _, err = Verify(context.Background(), []Binding{b}, policy, remote, time.Now()); !errors.Is(err, ErrStale) {
		t.Fatal("native revocation", err)
	}
	source.publish(b, time.Now().Add(-MaxObservationAge-time.Second))
	if _, err = remote.CurrentBinding(context.Background(), b.Reference()); err == nil {
		t.Fatal("signed stale observation accepted")
	}
	source.failure = true
	if _, err = remote.CurrentBinding(context.Background(), b.Reference()); err == nil {
		t.Fatal("unavailable authority accepted")
	}
}

func TestStatusTamperingReplayAndScope(t *testing.T) {
	b, _, source, signer, scopes := statusFixture(t)
	pub, _ := signer.Public()
	for _, scenario := range []string{"wrong signature", "altered head", "wrong nonce", "wrong reference", "wrong kind", "old status", "future status", "stale observation", "both payloads", "oversized", "unknown field", "trailing data"} {
		t.Run(scenario, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request statusRequest
				if json.NewDecoder(r.Body).Decode(&request) != nil {
					t.Error("request")
					return
				}
				head := source.head
				response := statusResponse{Request: request, At: time.Now().UTC(), Head: &head}
				switch scenario {
				case "wrong nonce":
					response.Request.Nonce = strings.Repeat("0", 64)
				case "wrong reference":
					response.Request.Reference.ID = strings.Repeat("0", 64)
				case "wrong kind":
					response.Request.Kind = "endpoint"
				case "old status":
					response.At = time.Now().Add(-time.Minute)
				case "future status":
					response.At = time.Now().Add(time.Minute)
				case "stale observation":
					response.Head.CheckedAt = time.Now().Add(-time.Minute)
				case "both payloads":
					response.Observation = &Observation{Endpoint: b.Endpoints[0], CheckedAt: time.Now()}
				}
				response.Signature = ed25519.Sign(signer.Signing, response.signingBytes())
				switch scenario {
				case "wrong signature":
					response.Signature[0] ^= 1
				case "altered head":
					response.Head.Hash = strings.Repeat("0", 64)
				}
				raw, _ := json.Marshal(response)
				switch scenario {
				case "oversized":
					raw = append(raw, bytes.Repeat([]byte(" "), statusLimit)...)
				case "unknown field":
					raw = append([]byte(`{"extra":true,`), raw[1:]...)
				case "trailing data":
					raw = append(raw, []byte(`{}`)...)
				}
				_, _ = w.Write(raw)
			}))
			defer server.Close()
			remote, err := NewRemoteResolver(server.URL, pub, statusTestToken, scopes, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			if _, err = remote.CurrentBinding(context.Background(), b.Reference()); err == nil {
				t.Fatal("bad status accepted")
			}
		})
	}
	// Reusing an otherwise valid, freshly signed response fails its next challenge.
	var saved []byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if saved == nil {
			var request statusRequest
			_ = json.NewDecoder(r.Body).Decode(&request)
			head := source.head
			response := statusResponse{Request: request, At: time.Now().UTC(), Head: &head}
			response.Signature = ed25519.Sign(signer.Signing, response.signingBytes())
			saved, _ = json.Marshal(response)
		}
		_, _ = w.Write(saved)
	}))
	defer server.Close()
	remote, _ := NewRemoteResolver(server.URL, pub, statusTestToken, scopes, server.Client())
	if _, err := remote.CurrentBinding(context.Background(), b.Reference()); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.CurrentBinding(context.Background(), b.Reference()); err == nil {
		t.Fatal("replayed response accepted")
	}
	if _, err := remote.CurrentBinding(context.Background(), Reference{BindingNamespace, "other-authority", b.ID}); !errors.Is(err, ErrAuthority) {
		t.Fatal("scope not enforced", err)
	}
	stranger, _ := circuit.NewIdentity()
	strangerPub, _ := stranger.Public()
	wrong, _ := NewRemoteResolver(server.URL, strangerPub, statusTestToken, scopes, server.Client())
	saved = nil
	if _, err := wrong.CurrentBinding(context.Background(), b.Reference()); err == nil {
		t.Fatal("wrong pinned signer accepted")
	}
}

func TestStatusAdmissionRedirectAndCancellation(t *testing.T) {
	b, _, source, signer, scopes := statusFixture(t)
	pub, _ := signer.Public()
	handler, _ := NewStatusHandler(source, signer, statusTestToken, scopes)
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	for _, tc := range []struct {
		name, method, token, body string
		want                      int
	}{
		{"unauthenticated", "POST", "", `{}`, 401},
		{"wrong token", "POST", "wrong", `{}`, 401},
		{"method", "GET", statusTestToken, `{}`, 405},
		{"invalid", "POST", statusTestToken, `{}`, 400},
		{"oversized", "POST", statusTestToken, strings.Repeat(" ", statusLimit+1), 400},
		{"out of scope", "POST", statusTestToken, `{"version":1,"nonce":"` + strings.Repeat("1", 64) + `","kind":"binding","reference":{"namespace":"nex.identity.binding/v1","authority":"untrusted","id":"1"}}`, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(tc.method, server.URL, strings.NewReader(tc.body))
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			response, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != tc.want || response.Header.Get("Cache-Control") != "no-store" {
				t.Fatal(response.StatusCode)
			}
		})
	}
	remote, _ := NewRemoteResolver(server.URL, pub, statusTestToken, scopes, server.Client())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := remote.CurrentBinding(ctx, b.Reference()); err == nil {
		t.Fatal("ignored cancellation")
	}
	if _, err := NewRemoteResolver("http://localhost/status", pub, statusTestToken, scopes, nil); err == nil {
		t.Fatal("plaintext transport allowed")
	}
	if _, err := NewRemoteResolver(server.URL+"?token=x", pub, statusTestToken, scopes, nil); err == nil {
		t.Fatal("URL credential channel allowed")
	}
	var followed atomic.Int32
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirected" {
			followed.Add(1)
			w.WriteHeader(500)
			return
		}
		http.Redirect(w, r, "/redirected", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	client := redirect.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { followed.Add(1); return nil }
	remote, _ = NewRemoteResolver(redirect.URL, pub, statusTestToken, scopes, client)
	if _, err := remote.CurrentBinding(context.Background(), b.Reference()); err == nil || followed.Load() != 0 {
		t.Fatal("status credentials followed redirect", err)
	}
	// The resolver must not mutate the client's redirect policy.
	req, _ := http.NewRequest("GET", redirect.URL, nil)
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if followed.Load() != 2 {
		t.Fatal("caller client mutated")
	}
}

type gatedStatus struct {
	head    Head
	entered chan struct{}
	release chan struct{}
}

func (g *gatedStatus) CurrentBinding(ctx context.Context, _ Reference) (Head, error) {
	g.entered <- struct{}{}
	select {
	case <-ctx.Done():
		return Head{}, ctx.Err()
	case <-g.release:
		return g.head, nil
	}
}
func (g *gatedStatus) CurrentEndpoint(context.Context, Reference) (Observation, error) {
	return Observation{}, ErrStale
}

func TestStatusBoundsConcurrentWorkAndCancelsProvider(t *testing.T) {
	b, _, source, signer, scopes := statusFixture(t)
	gate := &gatedStatus{source.head, make(chan struct{}, 16), make(chan struct{})}
	handler, _ := NewStatusHandler(gate, signer, statusTestToken, scopes)
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	// Always release blocked handlers, including when an assertion fails.
	defer func() {
		select {
		case <-gate.release:
		default:
			close(gate.release)
		}
	}()
	pub, _ := signer.Public()
	remote, _ := NewRemoteResolver(server.URL, pub, statusTestToken, scopes, server.Client())
	results := make(chan error, 16)
	for i := 0; i < 16; i++ {
		go func() { _, err := remote.CurrentBinding(context.Background(), b.Reference()); results <- err }()
	}
	for i := 0; i < 16; i++ {
		select {
		case <-gate.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("providers did not start")
		}
	}
	request := statusRequest{1, strings.Repeat("a", 64), "binding", b.Reference()}
	raw, _ := json.Marshal(request)
	req, _ := http.NewRequest("POST", server.URL, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+statusTestToken)
	response, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusTooManyRequests {
		t.Fatal("unbounded provider concurrency", response.StatusCode)
	}
	close(gate.release)
	for i := 0; i < 16; i++ {
		if err = <-results; err != nil {
			t.Fatal(err)
		}
	}

	// A dropped client cancels provider work, rather than leaving it behind.
	cancelGate := &gatedStatus{source.head, make(chan struct{}, 1), make(chan struct{})}
	cancelHandler, _ := NewStatusHandler(cancelGate, signer, statusTestToken, scopes)
	cancelServer := httptest.NewTLSServer(cancelHandler)
	defer cancelServer.Close()
	cancelRemote, _ := NewRemoteResolver(cancelServer.URL, pub, statusTestToken, scopes, cancelServer.Client())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() { _, err := cancelRemote.CurrentBinding(ctx, b.Reference()); finished <- err }()
	select {
	case <-cancelGate.entered:
	case <-time.After(time.Second):
		t.Fatal("provider not started")
	}
	cancel()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("canceled read succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("client failed to cancel")
	}
}

func TestStatusOutOfRangeAndInvalidTimesFailClosed(t *testing.T) {
	b, _, source, signer, scopes := statusFixture(t)
	pub, err := signer.Public()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	badPlus24 := time.FixedZone("bad-plus24", 24*3600)
	badMinus24 := time.FixedZone("bad-minus24", -24*3600)

	baseBindingResp := func(at, checkedAt time.Time) statusResponse {
		head := source.head
		head.CheckedAt = checkedAt
		return statusResponse{
			Request: statusRequest{Version: 1, Nonce: strings.Repeat("a", 64), Kind: "binding", Reference: b.Reference()},
			At:      at,
			Head:    &head,
		}
	}
	baseEndpointResp := func(at, checkedAt time.Time) statusResponse {
		obs := source.endpoints[b.Endpoints[0].Reference]
		obs.CheckedAt = checkedAt
		return statusResponse{
			Request:     statusRequest{Version: 1, Nonce: strings.Repeat("b", 64), Kind: "endpoint", Reference: b.Endpoints[0].Reference},
			At:          at,
			Observation: &obs,
		}
	}

	// Verify year -1, year 10000, and invalid timezone offsets fail statusResponse.valid()
	// even when `now` matches the out-of-range timestamp (so `fresh()` alone would accept).
	badTimes := []struct {
		name string
		t    time.Time
		now  time.Time
	}{
		{"year -1", time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"year 10000", time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"invalid tz +24h", now.In(badPlus24), now},
		{"invalid tz -24h", now.In(badMinus24), now},
	}
	for _, tc := range badTimes {
		t.Run(tc.name, func(t *testing.T) {
			cases := []struct {
				label string
				resp  statusResponse
			}{
				{"r.At binding", baseBindingResp(tc.t, tc.now)},
				{"Head.CheckedAt", baseBindingResp(tc.now, tc.t)},
				{"r.At endpoint", baseEndpointResp(tc.t, tc.now)},
				{"Observation.CheckedAt", baseEndpointResp(tc.now, tc.t)},
			}
			for _, c := range cases {
				if c.resp.valid(tc.now) {
					t.Fatalf("%s: statusResponse.valid() accepted %s", c.label, tc.name)
				}
				assertPanics(t, c.label+"/"+tc.name, func() { _ = c.resp.signingBytes() })
			}
		})
	}

	// Handler rejects invalid-timezone CheckedAt with 503 rather than signing or panicking.
	badSource := &authority{
		head: Head{
			Reference: source.head.Reference,
			Revision:  source.head.Revision,
			Hash:      source.head.Hash,
			CheckedAt: time.Now().In(badPlus24),
		},
		endpoints: map[Reference]Observation{
			b.Endpoints[0].Reference: {
				Endpoint:  b.Endpoints[0],
				CheckedAt: time.Now().In(badMinus24),
			},
		},
	}
	handler, err := NewStatusHandler(badSource, signer, statusTestToken, scopes)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	remote, err := NewRemoteResolver(server.URL, pub, statusTestToken, scopes, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remote.CurrentBinding(context.Background(), b.Reference()); !errors.Is(err, ErrStale) {
		t.Fatalf("CurrentBinding with invalid CheckedAt tz = %v, want ErrStale", err)
	}
	if _, err := remote.CurrentEndpoint(context.Background(), b.Endpoints[0].Reference); !errors.Is(err, ErrStale) {
		t.Fatalf("CurrentEndpoint with invalid CheckedAt tz = %v, want ErrStale", err)
	}
}
