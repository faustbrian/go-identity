package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePasskeyListLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PASSKEY_LIST_STDIN") != "1" {
		t.Skip("no isolated Reference passkey inventory fixture supplied")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	client, base, adopted, original := completeReferencePasskeyFixture(t, ctx)

	read := func(req identitytest.PasskeyListRequest, path string, status int, dest any) {
		t.Helper()
		res, err := identitytest.IdentitytestPasskeyList(t, ctx, req)
		if err != nil || res == nil {
			t.Fatal("passkey inventory did not return a native response")
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("passkey inventory status mismatch: passkey-status=%d expected=%d", res.StatusCode, status)
		}
		if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 ||
			res.Request == nil || res.Request.Method != http.MethodGet ||
			res.Request.URL == nil || res.Request.URL.String() != base+path ||
			res.Request.ContentLength != 0 || res.Header.Get("Cache-Control") != "no-store" ||
			len(res.Header.Values("Set-Cookie")) != 0 || len(res.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatal("passkey inventory lost its verified read-only request or credential-free response")
		}
		actual := res.Request.Cookies()
		if req.Session == nil && len(actual) != 0 || req.Session != nil &&
			(len(actual) != 1 || actual[0].Name != original.Name || actual[0].Value != original.Value) {
			t.Fatal("passkey inventory did not use only the selected session custody")
		}
		limited := &io.LimitedReader{R: res.Body, N: 16385}
		decoder := json.NewDecoder(limited)
		decoder.DisallowUnknownFields()
		if decoder.Decode(dest) != nil || decoder.Decode(new(any)) != io.EOF || limited.N == 0 {
			t.Fatal("passkey inventory returned an unexpected or oversized response")
		}
	}
	type page struct {
		Credentials []struct {
			ReferenceID    string     `json:"referenceID"`
			Version        uint64     `json:"version"`
			State          string     `json:"state"`
			Label          string     `json:"label"`
			AAGUID         [16]byte   `json:"aaguid"`
			BackupEligible bool       `json:"backupEligible"`
			BackupState    bool       `json:"backupState"`
			CreatedAt      time.Time  `json:"createdAt"`
			LastUsedAt     *time.Time `json:"lastUsedAt"`
		} `json:"credentials"`
		Next string `json:"next"`
	}
	request := identitytest.PasskeyListRequest{Client: client, Origin: base, Session: &adopted, Limit: 1}
	var first page
	read(request, "/v1/passkey/list?limit=1", http.StatusOK, &first)
	if len(first.Credentials) != 1 || first.Next != "" {
		t.Fatal("passkey inventory lost the single enrolled credential")
	}
	credential := first.Credentials[0]
	if _, err := identity.ParseIdentifierID(credential.ReferenceID); err != nil ||
		credential.Label != "HTTP key" || credential.State != "active" || credential.Version == 0 || credential.CreatedAt.IsZero() {
		t.Fatal("passkey inventory did not return the enrolled safe metadata")
	}
	request.After = credential.ReferenceID
	var rest page
	read(request, "/v1/passkey/list?after="+credential.ReferenceID+"&limit=1", http.StatusOK, &rest)
	if rest.Credentials == nil || len(rest.Credentials) != 0 || rest.Next != "" {
		t.Fatal("passkey inventory did not apply the exclusive native after boundary")
	}
	request.Session, request.After, request.Limit = nil, "", 0
	var denial struct {
		Error string `json:"error"`
	}
	read(request, "/v1/passkey/list", http.StatusUnauthorized, &denial)
	if denial.Error != "unauthenticated" {
		t.Fatal("anonymous passkey inventory did not return the expected safe denial")
	}
	t.Log("identitytest self passkey inventory verified")
}

func completeReferencePasskeyFixture(t *testing.T, ctx context.Context) (*http.Client, string, identitytest.SessionFixture, *http.Cookie) {
	t.Helper()
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	defer clear(wire)
	if err != nil || len(wire) > 32768 {
		t.Fatal("invalid disposable passkey ceremony envelope")
	}
	client, base, adopted, original, _ := completeReferencePasskeyFixtureEnvelope(t, ctx, wire)
	return client, base, adopted, original
}

func completeReferencePasskeyFixtureEnvelope(t *testing.T, ctx context.Context, wire []byte) (*http.Client, string, identitytest.SessionFixture, *http.Cookie, string) {
	t.Helper()
	var input struct {
		Endpoint, CeremonyOrigin, Certificate string
		Assertion                             json.RawMessage
		Flow, Device                          string
	}
	if len(wire) > 32768 || json.Unmarshal(wire, &input) != nil || input.CeremonyOrigin != "https://identity.example" || len(input.Assertion) == 0 || len(input.Assertion) > 16384 {
		t.Fatal("invalid disposable passkey ceremony envelope")
	}
	defer clear(input.Assertion)
	endpoint, err := canonicalReferenceDriverOrigin(input.Endpoint)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(input.Certificate)) {
		t.Fatal("invalid passkey fixture loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String()+"/v1/passkey/signin-verify", bytes.NewReader(input.Assertion))
	if err != nil {
		t.Fatal("cannot prepare original passkey verification request")
	}
	// This disposable listener routes the configured DNS ceremony separately
	// from its loopback inventory alias; TLS remains verified for its listener.
	request.Host = "identity.example"
	request.Header.Set("Origin", input.CeremonyOrigin)
	request.Header.Set("Content-Type", "application/json")
	request.GetBody = nil
	for _, raw := range []string{input.Flow, input.Device} {
		cookie, err := http.ParseSetCookie(raw)
		if err != nil || !cookie.Secure || cookie.Domain != "" {
			t.Fatal("invalid original passkey ceremony cookie")
		}
		request.AddCookie(cookie)
	}
	response, err := client.Do(request)
	if err != nil || response == nil {
		t.Fatal("real Reference passkey verification did not return a response")
	}
	var signed referenceSigninProjection
	if readReferenceConsumerJSON(response, &signed) != nil || response.StatusCode != http.StatusOK ||
		response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || !signed.SignedIn || signed.CommitOutcome != "committed" {
		t.Fatalf("real Reference passkey verification did not issue the session (HTTP %d)", response.StatusCode)
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("invalid Reference passkey cookie policy")
	}
	adopted, err := identitytest.NewSessionFixture(t, response, policy)
	issued := response.Cookies()
	if err != nil || len(issued) != 1 || issued[0].Name != "__Host-session" {
		t.Fatal("cannot adopt the original Reference passkey session cookie")
	}
	return client, endpoint.String(), adopted, issued[0], response.Header.Get("X-CSRF-Token")
}
