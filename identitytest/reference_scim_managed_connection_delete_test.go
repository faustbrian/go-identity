package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceSCIMManagedConnectionDeleteLoopback consumes only the native
// parent's original administrator browser and connection selector. It owns
// first admission and an explicit exact repeat; the parent independently proves
// original provisioning-bearer denial, one pending cascade and retained data.
func TestReferenceSCIMManagedConnectionDeleteLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SCIM_MANAGED_CONNECTION_DELETE_STDIN") != "1" {
		t.Skip("no isolated Reference SCIM managed connection deletion fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, SigninSetCookie, CookieName, CSRF string
		SessionID, TenantID, UserID, ConnectionID              string
		SameSite                                               int
		ExpectedVersion                                        uint64
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 32768 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.SigninSetCookie == "" || len(fixture.SigninSetCookie) > 9216 || fixture.ExpectedVersion != 1 ||
		len(fixture.Certificate) > 16384 || len(fixture.Origin) > 256 {
		t.Fatal("invalid private SCIM managed connection deletion fixture")
	}
	for _, selected := range []string{fixture.TenantID, fixture.UserID, fixture.ConnectionID} {
		if _, err := identity.ParseSubjectID(selected); err != nil {
			t.Fatal("invalid original SCIM managed connection deletion identity")
		}
	}
	// SessionSpec uses its own bounded opaque key, not the subject-ID grammar.
	if len(fixture.SessionID) == 0 || len(fixture.SessionID) > 128 {
		t.Fatal("invalid original SCIM administrator session identity")
	}
	for i := range len(fixture.SessionID) {
		if fixture.SessionID[i] < 33 || fixture.SessionID[i] > 126 {
			t.Fatal("invalid original SCIM administrator session identity")
		}
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original SCIM managed connection deletion synchronizer")
	}
	origin, err := url.Parse(fixture.Origin)
	if err != nil || origin.Scheme != "https" || origin.User != nil || origin.Hostname() != "127.0.0.1" || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" {
		t.Fatal("invalid SCIM managed connection deletion loopback origin")
	}
	port, err := strconv.Atoi(origin.Port())
	if err != nil || port < 1 || port > 65535 || origin.Host != "127.0.0.1:"+strconv.Itoa(port) || origin.String() != fixture.Origin {
		t.Fatal("noncanonical SCIM managed connection deletion loopback origin")
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid SCIM managed connection deletion loopback trust")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: fixture.CookieName, SameSite: http.SameSite(fixture.SameSite)})
	if err != nil {
		t.Fatal("invalid original SCIM administrator cookie policy")
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("invalid original SCIM administrator cookie scope")
	}
	original, err := http.ParseSetCookie(fixture.SigninSetCookie)
	if err != nil || original.Valid() != nil || original.Name != attributes.Name || original.Domain != "" || original.Path != attributes.Path ||
		!original.Secure || original.HttpOnly != attributes.HttpOnly || original.SameSite != attributes.SameSite || original.Partitioned || len(original.Unparsed) != 0 || original.MaxAge < 0 {
		t.Fatal("invalid original SCIM administrator cookie metadata")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original SCIM administrator credential")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		Protocols:       protocols, DisableKeepAlives: true, MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	readNative := func(response *http.Response, callErr error, method, path string) []byte {
		t.Helper()
		if response != nil && response.Body != nil {
			defer response.Body.Close()
		}
		if callErr != nil || response == nil || response.Body == nil || response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 {
			t.Fatal("SCIM managed connection deletion did not return verified native HTTPS")
		}
		request := response.Request
		if request == nil || request.URL == nil || request.URL.String() != origin.String()+path || request.URL.RawPath != "" || request.URL.EscapedPath() != request.URL.Path || request.Method != method || request.Host != origin.Host || request.GetBody != nil || len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 ||
			response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("SCIM managed connection deletion changed native request or response custody")
		}
		cookies := request.Cookies()
		if len(cookies) != 1 || len(request.Header.Values("Cookie")) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value {
			t.Fatal("SCIM managed connection deletion replaced original administrator custody")
		}
		for _, header := range []string{"Authorization", "X-API-Key", "Proxy-Authorization", "Idempotency-Key", "Content-Encoding", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range", "Range", "Forwarded", "X-Forwarded-Host", "X-Forwarded-For"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("SCIM managed connection deletion introduced unselected authority or conditional input")
			}
		}
		for _, header := range []string{"Set-Cookie", "X-CSRF-Token", "Authorization", "Location"} {
			if len(response.Header.Values(header)) != 0 {
				t.Fatal("SCIM managed connection deletion returned replacement credentials or redirect")
			}
		}
		for _, values := range response.Header {
			for _, value := range values {
				if strings.Contains(value, original.Value) || strings.Contains(value, fixture.CSRF) {
					t.Fatal("SCIM managed connection deletion disclosed original custody in headers")
				}
			}
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 16384 || !json.Valid(body) || bytes.Contains(body, []byte(original.Value)) || bytes.Contains(body, []byte(fixture.CSRF)) {
			clear(body)
			t.Fatal("SCIM managed connection deletion lost bounded native JSON or disclosed browser custody")
		}
		return body
	}
	readSession := func() (*http.Response, string) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("cannot observe original SCIM administrator session")
		}
		request.AddCookie(original)
		response, callErr := client.Do(request)
		body := readNative(response, callErr, http.MethodGet, "/v1/session/get")
		defer clear(body)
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
		version := response.Header.Get("X-Session-Version")
		n, versionErr := strconv.ParseUint(version, 10, 64)
		if json.Unmarshal(body, &current) != nil || !current.Authenticated || current.Principal == nil || current.Principal.TenantID != fixture.TenantID || current.Principal.UserID != fixture.UserID || current.Session == nil || current.Session.ID != fixture.SessionID || versionErr != nil || n == 0 || version != strconv.FormatUint(n, 10) || len(response.Header.Values("X-Session-Version")) != 1 ||
			response.Request.ContentLength != 0 || response.Request.Body != nil && response.Request.Body != http.NoBody || len(response.Request.Header.Values("Origin")) != 0 || len(response.Request.Header.Values("X-CSRF-Token")) != 0 || len(response.Request.Header.Values("Content-Type")) != 0 {
			t.Fatal("original SCIM administrator cookie lost its exact native session authority")
		}
		return response, version
	}
	observed, beforeVersion := readSession()
	// Restore only the parent's original cookie metadata on a verified live
	// session GET. Keep its actual request and TLS identity; invent no signin.
	adoption := *observed
	adoption.Header = observed.Header.Clone()
	adoption.Header.Set("Set-Cookie", fixture.SigninSetCookie)
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt verified original SCIM administrator metadata")
	}
	request := identitytest.SCIMManagedConnectionDeleteRequest{Client: client, Origin: origin.String(), ReferenceOrigin: origin.String(), Session: adopted, CSRF: fixture.CSRF, ConnectionID: fixture.ConnectionID, ExpectedVersion: fixture.ExpectedVersion}
	var first []byte
	defer func() { clear(first) }()
	for range 2 {
		response, callErr := identitytest.IdentitytestSCIMManagedConnectionDelete(t, ctx, request)
		body := readNative(response, callErr, http.MethodPost, "/v1/scim/connection-delete")
		actual := response.Request
		if actual.ContentLength <= 0 || actual.Header.Get("Content-Type") != "application/json" || len(actual.Header.Values("Content-Type")) != 1 || actual.Header.Get("Origin") != fixture.Origin || len(actual.Header.Values("Origin")) != 1 || actual.Header.Get("X-CSRF-Token") != fixture.CSRF || len(actual.Header.Values("X-CSRF-Token")) != 1 || client.Jar != nil {
			clear(body)
			t.Fatal("SCIM managed connection deletion changed original mutation custody")
		}
		var fields, deletion, cascade map[string]json.RawMessage
		var result struct {
			Deletion struct {
				LocalAuthorityDenied bool `json:"localAuthorityDenied"`
				Cascade              struct {
					CascadeID           string            `json:"cascadeID"`
					Generation          uint64            `json:"generation"`
					Status              string            `json:"status"`
					ExternalLimitations []json.RawMessage `json:"externalLimitations"`
				} `json:"cascade"`
			} `json:"deletion"`
		}
		if len(body) > 4096 || json.Unmarshal(body, &result) != nil || !result.Deletion.LocalAuthorityDenied || result.Deletion.Cascade.Generation != 1 || result.Deletion.Cascade.Status != "deletion-pending" || result.Deletion.Cascade.ExternalLimitations == nil || len(result.Deletion.Cascade.ExternalLimitations) != 0 ||
			json.Unmarshal(body, &fields) != nil || len(fields) != 1 || json.Unmarshal(fields["deletion"], &deletion) != nil || len(deletion) != 2 || json.Unmarshal(deletion["cascade"], &cascade) != nil || len(cascade) != 4 {
			clear(body)
			t.Fatal("SCIM managed connection deletion did not preserve the exact pending local-denial state")
		}
		if _, err := identity.ParseCascadeID(result.Deletion.Cascade.CascadeID); err != nil {
			clear(body)
			t.Fatal("SCIM managed connection deletion lacks its original native cascade identity")
		}
		if first == nil {
			first = bytes.Clone(body)
		} else if !bytes.Equal(first, body) {
			clear(body)
			t.Fatal("explicit original deletion repeat changed the native pending cascade response")
		}
		clear(body)
	}
	if _, afterVersion := readSession(); afterVersion != beforeVersion {
		t.Fatal("connection deletion replaced or renewed the original administrator session")
	}
	// Only the redacted native response crosses back to the parent for equality
	// with its own natural repeat. Pending local denial is not completed erasure.
	fmt.Println("identitytest SCIM managed connection delete pending " + string(first))
	t.Log("identitytest SCIM managed connection delete verified")
}
