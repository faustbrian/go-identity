package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceSSOSAMLCredentialsRotateLoopback runs against the parent's real
// disabled SAML provider. The parent retains signing-reference, IdP-pin,
// attributed-effect and expiry-recovery checks; this consumer owns only the
// published helper's original browser request and exact explicit repeat.
func TestReferenceSSOSAMLCredentialsRotateLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SSO_SAML_CREDENTIALS_ROTATE_STDIN") != "1" {
		t.Skip("no isolated Reference SAML signing-credential fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, SigninSetCookie, CSRF              string
		TenantID, UserID, SessionID, OrganizationID, ProviderID string
		RequestKey                                              string
		ExpectedVersion, Generation                             uint64
		CredentialEnvelope                                      []byte
		IssuedAt, ExpiresAt                                     time.Time
	}
	const inputLimit = 32768
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > inputLimit || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.SigninSetCookie == "" || len(fixture.SigninSetCookie) > 9216 || fixture.SessionID == "" || fixture.ProviderID == "" ||
		fixture.ExpectedVersion != 2 || fixture.Generation != 2 || len(fixture.CredentialEnvelope) == 0 || len(fixture.CredentialEnvelope) > 32768 ||
		fixture.IssuedAt.IsZero() || fixture.IssuedAt != fixture.IssuedAt.UTC().Truncate(time.Microsecond) ||
		fixture.ExpiresAt != fixture.ExpiresAt.UTC().Truncate(time.Microsecond) || !fixture.ExpiresAt.After(fixture.IssuedAt) {
		t.Fatal("invalid private native SAML signing-credential fixture")
	}
	defer clear(fixture.CredentialEnvelope)
	for _, value := range []string{fixture.TenantID, fixture.UserID, fixture.OrganizationID} {
		if _, err := identity.ParseSubjectID(value); err != nil {
			t.Fatal("invalid original native SAML rotation scope")
		}
	}
	if _, err := identity.NewIdempotencyKey([]byte(fixture.RequestKey)); err != nil {
		t.Fatal("invalid original native SAML rotation key")
	}
	origin, err := url.Parse(fixture.Origin)
	if err != nil || len(fixture.Origin) > 256 || origin.Scheme != "https" || origin.User != nil || origin.Hostname() != "127.0.0.1" ||
		origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" {
		t.Fatal("invalid original SAML rotation loopback origin")
	}
	port, err := strconv.Atoi(origin.Port())
	if err != nil || port < 1 || port > 65535 || origin.Host != "127.0.0.1:"+strconv.Itoa(port) || origin.String() != fixture.Origin {
		t.Fatal("noncanonical original SAML rotation loopback origin")
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid native SAML rotation loopback trust")
	}
	original, err := http.ParseSetCookie(fixture.SigninSetCookie)
	if err != nil || !original.Secure || !original.HttpOnly || original.Path != "/" || original.Domain != "" || original.MaxAge < 0 {
		t.Fatal("invalid original SAML rotation browser cookie")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original SAML rotation session credential")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original SAML rotation synchronizer")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: original.Name, SameSite: original.SameSite})
	if err != nil {
		t.Fatal("invalid original SAML rotation cookie policy")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13}, Protocols: protocols,
		DisableKeepAlives: true, MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	read := func(response *http.Response, callErr error, path string) []byte {
		t.Helper()
		if response != nil && response.Body != nil {
			defer response.Body.Close()
		}
		if callErr != nil || response == nil || response.Body == nil || response.StatusCode != http.StatusOK || response.TLS == nil ||
			!response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != origin.String()+path ||
			response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 ||
			len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Location")) != 0 || len(response.Header.Values("Authorization")) != 0 {
			t.Fatal("SAML rotation consumer lost verified native HTTPS response or browser custody")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 8192 || !json.Valid(body) {
			clear(body)
			t.Fatal("SAML rotation consumer lost bounded readable native JSON")
		}
		for _, secret := range []string{original.Value, fixture.CSRF, fixture.RequestKey, base64.RawURLEncoding.EncodeToString(fixture.CredentialEnvelope)} {
			if bytes.Contains(body, []byte(secret)) {
				clear(body)
				t.Fatal("SAML rotation response disclosed original browser or encrypted signing custody")
			}
		}
		return body
	}
	observe := func() (*http.Response, string) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.Origin+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("cannot observe genuine original SAML administrator")
		}
		request.Header.Set("Origin", fixture.Origin)
		request.AddCookie(original)
		response, callErr := client.Do(request)
		body := read(response, callErr, "/v1/session/get")
		defer clear(body)
		var observed struct {
			Authenticated bool                               `json:"authenticated"`
			Principal     *struct{ TenantID, UserID string } `json:"principal"`
			Session       *struct {
				ID string `json:"id"`
			} `json:"session"`
		}
		version := response.Header.Get("X-Session-Version")
		currentVersion, versionErr := strconv.ParseUint(version, 10, 64)
		if json.Unmarshal(body, &observed) != nil || !observed.Authenticated || observed.Principal == nil || observed.Session == nil ||
			observed.Principal.TenantID != fixture.TenantID || observed.Principal.UserID != fixture.UserID || observed.Session.ID != fixture.SessionID ||
			versionErr != nil || currentVersion == 0 || version != strconv.FormatUint(currentVersion, 10) {
			t.Fatal("original browser did not authenticate the exact native SAML administrator session")
		}
		return response, version
	}
	current, originalVersion := observe()
	// This verified current read binds the parent's original signin metadata to
	// this listener; adoption does not create authentication or a new cookie.
	adoption := *current
	adoption.Header = current.Header.Clone()
	adoption.Header.Set("Set-Cookie", fixture.SigninSetCookie)
	signinURL := *origin
	signinURL.Path = "/v1/password/signin"
	adoption.Request = &http.Request{Method: http.MethodPost, URL: &signinURL}
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt original genuine SAML administrator browser")
	}
	request := identitytest.SSOProviderCredentialsRotateRequest{
		Client: client, Origin: fixture.Origin, ReferenceOrigin: fixture.Origin, Session: adopted, CSRF: fixture.CSRF, RequestKey: fixture.RequestKey,
		ProviderID: fixture.ProviderID, ExpectedVersion: fixture.ExpectedVersion, CredentialEnvelope: fixture.CredentialEnvelope,
		Generation: fixture.Generation, IssuedAt: fixture.IssuedAt, ExpiresAt: fixture.ExpiresAt,
	}
	var first []byte
	defer func() { clear(first) }()
	for range 2 {
		response, callErr := identitytest.IdentitytestSSOProviderCredentialsRotate(t, ctx, request)
		body := read(response, callErr, "/v1/sso/provider/credentials-rotate")
		sent := response.Request
		cookies := sent.Cookies()
		if sent.Method != http.MethodPost || sent.GetBody != nil || sent.ContentLength <= 0 || sent.Host != origin.Host || len(cookies) != 1 ||
			cookies[0].Name != original.Name || cookies[0].Value != original.Value || sent.Header.Get("Origin") != fixture.Origin ||
			sent.Header.Get("X-CSRF-Token") != fixture.CSRF || sent.Header.Get("Idempotency-Key") != fixture.RequestKey ||
			sent.Header.Get("Content-Type") != "application/json" || len(sent.Header.Values("Authorization")) != 0 || len(sent.Header.Values("X-API-Key")) != 0 {
			clear(body)
			t.Fatal("published SAML rotation helper changed original browser, key, reference or synchronizer custody")
		}
		var reply struct {
			ProviderID             string                              `json:"providerID"`
			Version                uint64                              `json:"version"`
			Active                 bool                                `json:"active"`
			ReconciliationRequired bool                                `json:"reconciliationRequired"`
			Completion             struct{ CommandID, Outcome string } `json:"completion"`
		}
		var fields map[string]json.RawMessage
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&reply) != nil || decoder.Decode(new(any)) != io.EOF || json.Unmarshal(body, &fields) != nil || len(fields) != 5 ||
			reply.ProviderID != fixture.ProviderID || reply.Version != fixture.ExpectedVersion+1 || !reply.Active || reply.ReconciliationRequired ||
			reply.Completion.Outcome != "committed" {
			clear(body)
			t.Fatal("published SAML rotation helper did not return exact credential-free committed metadata")
		}
		if _, err := identity.ParseCommandID(reply.Completion.CommandID); err != nil {
			clear(body)
			t.Fatal("SAML rotation completion has no canonical native command identity")
		}
		if first == nil {
			first = bytes.Clone(body)
		} else if !bytes.Equal(first, body) {
			clear(body)
			t.Fatal("exact SAML signing reference and caller-key repeat changed native metadata")
		}
		clear(body)
	}
	if _, version := observe(); version != originalVersion || client.Jar != nil {
		t.Fatal("SAML signing rotation renewed or replaced original browser custody")
	}
	t.Log("identitytest original-browser SAML signing-credential rotation verified")
}
