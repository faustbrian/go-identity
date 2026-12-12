package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceUsernameRenameLoopback borrows the native parent's exact original
// ordinary cookie, fresh password proof and rename intent over a private pipe.
// It binds the transferred cookie to a verified current session, then consumes
// the typed public helper for the first commit and original-key retry after
// invalidation. It never signs in, manufactures proof or exports credentials.
func TestReferenceUsernameRenameLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_USERNAME_RENAME_STDIN") != "1" {
		t.Skip("no isolated Reference username rename fixture supplied")
	}
	var fixture struct {
		Origin, ReferenceOrigin, Certificate, OriginalCookie, CSRF string
		RequestKey, ProofID, IdentifierID, Username                string
		ExpectedIdentifierVersion, ExpectedVerificationVersion     uint64
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.Origin == "" || fixture.ReferenceOrigin == "" || fixture.Certificate == "" || fixture.OriginalCookie == "" || len(fixture.OriginalCookie) > 9216 ||
		fixture.CSRF == "" || fixture.RequestKey == "" || fixture.ProofID == "" || fixture.IdentifierID == "" || fixture.Username == "" ||
		fixture.ExpectedIdentifierVersion == 0 || fixture.ExpectedIdentifierVersion == ^uint64(0) || fixture.ExpectedVerificationVersion == 0 || fixture.ExpectedVerificationVersion == ^uint64(0) {
		t.Fatal("invalid isolated Reference username rename fixture input")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference username rename loopback trust")
	}
	referenceOrigin, err := url.Parse(fixture.ReferenceOrigin)
	if err != nil || len(fixture.ReferenceOrigin) > 256 || referenceOrigin.Scheme != "https" || referenceOrigin.Host == "" || referenceOrigin.User != nil || referenceOrigin.Opaque != "" ||
		referenceOrigin.Path != "" || referenceOrigin.RawQuery != "" || referenceOrigin.ForceQuery || referenceOrigin.Fragment != "" || referenceOrigin.String() != fixture.ReferenceOrigin {
		t.Fatal("invalid Reference username rename HTTP authority")
	}
	// This is configureReferenceSignin's original ordinary session policy,
	// not a synthesized cookie or a selectable companion credential profile.
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("invalid original Reference username session policy")
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("invalid original Reference username session scope")
	}
	original, err := http.ParseSetCookie(fixture.OriginalCookie)
	if err != nil || !referenceRefreshCookieScope(original, attributes) || original.Value == "" || original.MaxAge < 0 ||
		(original.MaxAge == 0 && !original.Expires.IsZero()) || (original.MaxAge > 0 && !original.Expires.After(time.Now())) {
		t.Fatal("invalid original Reference username cookie custody")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original Reference username session credential")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original Reference username synchronizer")
	}
	if _, err := identity.NewIdempotencyKey([]byte(fixture.RequestKey)); err != nil {
		t.Fatal("invalid original Reference username native key")
	}
	if _, err := identity.ParseIdentifierID(fixture.IdentifierID); err != nil {
		t.Fatal("invalid original Reference username identifier")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	verified := func(response *http.Response, method, path string) bool {
		if response == nil || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.Request == nil || response.Request.URL == nil ||
			response.Request.Method != method || response.Request.URL.String() != origin.String()+path || response.Request.Host != referenceOrigin.Host ||
			response.Request.Header.Get("Origin") != fixture.ReferenceOrigin || response.Request.Header.Get("Authorization") != "" || response.Request.Header.Get("X-API-Key") != "" {
			return false
		}
		cookies := response.Request.Cookies()
		return len(cookies) == 1 && cookies[0].Name == original.Name && cookies[0].Value == original.Value
	}
	read, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot construct real Reference username session read")
	}
	read.Host = referenceOrigin.Host
	read.Header.Set("Origin", fixture.ReferenceOrigin)
	read.AddCookie(original)
	originalRead, err := client.Do(read)
	if err != nil || originalRead == nil {
		t.Fatal("real Reference username session read did not return a response")
	}
	var current struct {
		Authenticated bool `json:"authenticated"`
		Principal     *struct {
			TenantID string `json:"tenantID"`
			UserID   string `json:"userID"`
		} `json:"principal"`
		Session *struct {
			ID string `json:"id"`
		} `json:"session"`
	}
	if readReferenceConsumerJSON(originalRead, &current) != nil || !verified(originalRead, http.MethodGet, "/v1/session/get") || originalRead.StatusCode != http.StatusOK ||
		!current.Authenticated || current.Principal == nil || current.Session == nil || current.Session.ID == "" ||
		len(originalRead.Header.Values("Set-Cookie")) != 0 || len(originalRead.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("original Reference username cookie did not prove current native session authority")
	}
	if _, err := identity.ParseIdentifierID(current.Principal.TenantID); err != nil {
		t.Fatal("original Reference username session lacks its native tenant")
	}
	if _, err := identity.ParseIdentifierID(current.Principal.UserID); err != nil {
		t.Fatal("original Reference username session lacks its native principal")
	}
	// Copy only the already validated original metadata into the adoption seam.
	// The verified native GET above, not fabricated signin output, binds custody.
	adoption := *originalRead
	adoption.Header = originalRead.Header.Clone()
	adoption.Header.Set("Set-Cookie", fixture.OriginalCookie)
	signinURL := *origin
	signinURL.Path = "/v1/username/signin"
	adoption.Request = &http.Request{Method: http.MethodPost, URL: &signinURL}
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt transferred original Reference username cookie")
	}
	request := identitytest.UsernameRenameRequest{
		Client: client, Origin: fixture.Origin, ReferenceOrigin: fixture.ReferenceOrigin, Session: adopted, CSRF: fixture.CSRF,
		RequestKey: fixture.RequestKey, ProofID: fixture.ProofID, IdentifierID: fixture.IdentifierID, Username: fixture.Username,
		ExpectedIdentifierVersion: fixture.ExpectedIdentifierVersion, ExpectedVerificationVersion: fixture.ExpectedVerificationVersion,
	}
	type receipt struct {
		Changed           bool   `json:"changed"`
		CommandID         string `json:"commandID"`
		CommitOutcome     string `json:"commitOutcome"`
		IdentifierVersion uint64 `json:"identifierVersion"`
		Recovery          struct {
			CommandID   string `json:"commandID"`
			TenantID    string `json:"tenantID"`
			UserID      string `json:"userID"`
			ActorID     string `json:"actorID"`
			ActorKind   string `json:"actorKind"`
			OperationID string `json:"operationID"`
			RecordID    string `json:"recordID"`
		} `json:"recovery"`
	}
	readReceipt := func(response *http.Response, callErr error) receipt {
		t.Helper()
		if callErr != nil || response == nil || response.Body == nil {
			t.Fatal("typed Reference username rename did not return a native response")
		}
		defer response.Body.Close()
		if !verified(response, http.MethodPost, "/v1/username/update") || response.StatusCode != http.StatusOK ||
			response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 ||
			response.Request.GetBody != nil || response.Request.Header.Get("X-CSRF-Token") != fixture.CSRF || response.Request.Header.Get("Idempotency-Key") != fixture.RequestKey {
			t.Fatal("typed Reference username rename changed verified original custody or returned renewed credentials")
		}
		var result receipt
		limited := &io.LimitedReader{R: response.Body, N: 16385}
		decoder := json.NewDecoder(limited)
		decoder.DisallowUnknownFields()
		if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || limited.N == 0 ||
			!result.Changed || result.CommitOutcome != "committed" || result.IdentifierVersion != fixture.ExpectedIdentifierVersion+1 ||
			result.Recovery.CommandID != result.CommandID || result.Recovery.TenantID != current.Principal.TenantID || result.Recovery.UserID != current.Principal.UserID ||
			result.Recovery.ActorID != current.Principal.UserID || result.Recovery.ActorKind != "user" || result.Recovery.OperationID != "identity.username.update" || result.Recovery.RecordID != fixture.IdentifierID {
			t.Fatal("typed Reference username rename lost its exact committed native receipt")
		}
		if _, err := identity.ParseCommandID(result.CommandID); err != nil {
			t.Fatal("typed Reference username rename lacks canonical original command identity")
		}
		return result
	}
	response, err := identitytest.IdentitytestUsernameRename(t, ctx, request)
	committed := readReceipt(response, err)
	// Do not read or replace session/proof after commit: native rename has
	// invalidated identifier-bound authentication, while original retry survives.
	response, err = identitytest.IdentitytestUsernameRename(t, ctx, request)
	replayed := readReceipt(response, err)
	if replayed != committed || client.Jar != nil {
		t.Fatal("typed original-key username retry changed its receipt or adopted new custody")
	}
	t.Log("identitytest username rename verified")
}
