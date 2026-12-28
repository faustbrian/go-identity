package sessionhttp_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type privacyDownloadFlow struct {
	handler http.Handler
	wire    string
	csrf    string
	job     identity.CommandID
	proof   capability.Proof
	proofs  string
	now     func() time.Time
}

func newPrivacyDownloadFlow(t *testing.T, issue func(context.Context, sessionhttp.PrivacyDownloadIssueInput, sessionhttp.PrivacyDownloadAdmit) (sessionhttp.PrivacyDownloadIssueResult, error), download func(context.Context, sessionhttp.PrivacyDownloadInput, sessionhttp.PrivacyDownloadAdmit) (sessionhttp.PrivacyDownloadResult, error)) privacyDownloadFlow {
	t.Helper()
	if issue == nil {
		issue = func(context.Context, sessionhttp.PrivacyDownloadIssueInput, sessionhttp.PrivacyDownloadAdmit) (sessionhttp.PrivacyDownloadIssueResult, error) {
			t.Error("download request reached the issue owner")
			return sessionhttp.PrivacyDownloadIssueResult{}, identity.UnavailableError{}
		}
	}
	if download == nil {
		download = func(context.Context, sessionhttp.PrivacyDownloadInput, sessionhttp.PrivacyDownloadAdmit) (sessionhttp.PrivacyDownloadResult, error) {
			t.Error("issue request reached the download owner")
			return sessionhttp.PrivacyDownloadResult{}, identity.UnavailableError{}
		}
	}
	f := newFixture(t, session.CredentialCookie)
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfWire, err := csrf.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	job, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: &transferDebit{}, Namespace: "privacy-export-flow", Key: [32]byte{3}, Now: f.config.Now, MaximumDuration: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	ops, err := sessionhttp.NewPrivacyDownloadOperations(sessionhttp.PrivacyDownloadConfig{
		Network: f.config.Network, Origin: "https://tenant.example", Audience: "identity-service",
		Cookie: f.config.Cookie, Rate: rate, Now: f.config.Now, MaximumDuration: time.Second,
		Issue: issue, Download: download,
	})
	if err != nil {
		t.Fatal(err)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity", Operations: ops})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "Privacy downloads", Version: "1"}}, selected, nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := capability.NewHMACSHA256Signer("synthetic", []byte(strings.Repeat("y", 32)))
	if err != nil {
		t.Fatal(err)
	}
	now := f.config.Now()
	proofs, err := capability.Issue(context.Background(), capability.Payload{Version: 1, Issuer: "https://issuer.example", Audiences: []string{"identity"}, Subject: "user-a",
		Resource: "identity.privacy-export/archive", Operation: "identity.privacy-export.download", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute),
		ID: "synthetic-download", Tenant: "tenant-a", MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(proofs, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return privacyDownloadFlow{handler: h, wire: f.wire, csrf: csrfWire, job: job, proof: proof, proofs: proofs, now: f.config.Now}
}

func (p privacyDownloadFlow) serve(t *testing.T, issue bool) *httptest.ResponseRecorder {
	t.Helper()
	path, body := "/v1/privacy-export/download", fmt.Sprintf(`{"jobID":%q,"capability":%q}`, p.job, p.proofs)
	if issue {
		path, body = "/v1/privacy-export/download-capability-issue", fmt.Sprintf(`{"jobID":%q,"expectedVersion":7,"audience":"identity-service"}`, p.job)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.8:1234", &tls.ConnectionState{}
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("Content-Type", "application/json")
	if issue {
		r.Header.Set("X-CSRF-Token", p.csrf)
	}
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: p.wire})
	w := httptest.NewRecorder()
	p.handler.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), p.wire) {
		t.Fatal("privacy download response lost private custody", w.Code)
	}
	return w
}

// An admitted capability issue returns the one newly acknowledged capability
// with its original publication version; a mismatched version, an elapsed
// capability, an owner that never admitted and every owner refusal category
// return no capability.
func TestPrivacyDownloadIssueReturnsOnlyTheAcknowledgedCapability(t *testing.T) {
	var result sessionhttp.PrivacyDownloadIssueResult
	var ownerErr error
	admit := true
	flow := newPrivacyDownloadFlow(t, func(ctx context.Context, in sessionhttp.PrivacyDownloadIssueInput, a sessionhttp.PrivacyDownloadAdmit) (sessionhttp.PrivacyDownloadIssueResult, error) {
		if admit {
			if err := a(ctx, in.Source.TenantID, "user-a", "", 0); err != nil {
				return sessionhttp.PrivacyDownloadIssueResult{}, err
			}
		}
		return result, ownerErr
	}, nil)
	expires := flow.now().Add(time.Minute)
	result = sessionhttp.PrivacyDownloadIssueResult{Capability: flow.proof, ExpiresAt: expires, Version: 7}
	w := flow.serve(t, true)
	var body struct {
		Capability string    `json:"capability"`
		ExpiresAt  time.Time `json:"expiresAt"`
		Version    uint64    `json:"version"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Capability != flow.proofs || !body.ExpiresAt.Equal(expires) || body.Version != 7 {
		t.Fatal("admitted issue did not return the acknowledged capability", w.Code, w.Body.String())
	}
	for _, c := range []struct {
		name   string
		setup  func()
		status int
		code   string
	}{
		{"mismatched publication version", func() { result.Version = 8 }, http.StatusServiceUnavailable, "unavailable"},
		{"elapsed capability", func() { result.ExpiresAt = flow.now() }, http.StatusServiceUnavailable, "unavailable"},
		{"owner never admitted", func() { admit = false }, http.StatusServiceUnavailable, "unavailable"},
		{"unauthenticated", func() { ownerErr = session.ErrUnauthenticated }, http.StatusUnauthorized, "download_denied"},
		{"forbidden", func() { ownerErr = identity.ForbiddenError{} }, http.StatusForbidden, "download_denied"},
		{"conflict", func() { ownerErr = identity.ConflictError{} }, http.StatusConflict, "download_denied"},
		{"unknown commit", func() { ownerErr = identity.UnknownCommitError{CommandID: adminStatusCommand} }, http.StatusServiceUnavailable, "unknown_commit"},
		{"invalid", func() { ownerErr = session.ErrInvalidInput }, http.StatusBadRequest, "invalid_request"},
	} {
		t.Run(c.name, func(t *testing.T) {
			result, ownerErr, admit = sessionhttp.PrivacyDownloadIssueResult{Capability: flow.proof, ExpiresAt: expires, Version: 7}, nil, true
			c.setup()
			w := flow.serve(t, true)
			if w.Code != c.status || strings.TrimSuffix(w.Body.String(), "\n") != `{"error":"`+c.code+`"}` || strings.Contains(w.Body.String(), "capability") {
				t.Fatal("refused issue returned the wrong category or a capability", w.Code, w.Body.String())
			}
		})
	}
}

// An admitted download streams exactly the verified archive with its length
// and digest; an empty, oversized or undigested archive is refused before any
// byte is written.
func TestPrivacyDownloadStreamsOnlyAVerifiedArchive(t *testing.T) {
	archive := []byte("verified privacy export archive")
	digest := sha256.Sum256(archive)
	var result sessionhttp.PrivacyDownloadResult
	var closed int
	var flow0job identity.CommandID
	flow := newPrivacyDownloadFlow(t, nil, func(ctx context.Context, in sessionhttp.PrivacyDownloadInput, a sessionhttp.PrivacyDownloadAdmit) (sessionhttp.PrivacyDownloadResult, error) {
		if string(in.JobID) != string(flow0job) {
			t.Error("download did not receive the requested job")
		}
		if err := a(ctx, in.Source.TenantID, "user-a", "grant-a", time.Minute); err != nil {
			return sessionhttp.PrivacyDownloadResult{}, err
		}
		return result, nil
	})
	flow0job = flow.job
	body := func() io.ReadCloser {
		return closeCounter{Reader: bytes.NewReader(archive), closed: &closed}
	}
	result = sessionhttp.PrivacyDownloadResult{Body: body(), ByteLength: uint64(len(archive)), SHA256: digest}
	w := flow.serve(t, false)
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), archive) || w.Header().Get("Content-Length") != strconv.Itoa(len(archive)) ||
		w.Header().Get("Content-Digest") != "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":" || closed != 1 {
		t.Fatal("verified archive was not streamed exactly", w.Code, w.Body.String(), closed)
	}
	for _, c := range []struct {
		name   string
		result sessionhttp.PrivacyDownloadResult
	}{
		{"no body", sessionhttp.PrivacyDownloadResult{ByteLength: uint64(len(archive)), SHA256: digest}},
		{"empty", sessionhttp.PrivacyDownloadResult{Body: body(), SHA256: digest}},
		{"oversized", sessionhttp.PrivacyDownloadResult{Body: body(), ByteLength: 1<<30 + 1, SHA256: digest}},
		{"undigested", sessionhttp.PrivacyDownloadResult{Body: body(), ByteLength: uint64(len(archive))}},
	} {
		t.Run(c.name, func(t *testing.T) {
			closed, result = 0, c.result
			w := flow.serve(t, false)
			if w.Code != http.StatusServiceUnavailable || strings.TrimSuffix(w.Body.String(), "\n") != `{"error":"unavailable"}` || (c.result.Body != nil && closed != 1) {
				t.Fatal("unverified archive was not refused or its body was not closed", w.Code, w.Body.String(), closed)
			}
		})
	}
}

type closeCounter struct {
	io.Reader
	closed *int
}

func (c closeCounter) Close() error {
	*c.closed++
	return nil
}
