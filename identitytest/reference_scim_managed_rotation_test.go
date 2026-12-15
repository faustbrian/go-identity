package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// This same source runs in a clean consumer requiring the published toolkit.
// The native fixture owns the original session, connection and provisioning
// bearer. Only this process deliberately reads and retains the successor; it
// never crosses stdout, errors, environment variables or another fixture.
func TestReferenceSCIMManagedRotationLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SCIM_MANAGED_ROTATION_STDIN") != "1" {
		t.Skip("no isolated Reference SCIM managed rotation fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, SigninSetCookie, CSRF  string
		SessionID, TenantID, UserID                 string
		OriginalBearer, OriginalTokenID, SCIMUserID string
		Connection                                  json.RawMessage
	}
	const limit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > limit || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		len(fixture.Certificate) > limit || len(fixture.SigninSetCookie) > 9216 || len(fixture.OriginalBearer) == 0 || len(fixture.OriginalBearer) > 1024 {
		t.Fatal("invalid private native SCIM rotation fixture")
	}
	defer clear(fixture.Connection)
	type connectionView struct {
		ConnectionID, TenantID, OrganizationID, ProviderID string
		Version                                            uint64
		Mappings                                           []struct {
			Source, Target string
			Writable       bool
		}
		DeprovisionPolicy string
	}
	var expected connectionView
	if json.Unmarshal(fixture.Connection, &expected) != nil || expected.Version != 1 || expected.TenantID != fixture.TenantID || expected.DeprovisionPolicy != "remove-membership" {
		t.Fatal("invalid original native SCIM rotation connection")
	}
	for _, id := range []string{fixture.UserID, fixture.TenantID, fixture.OriginalTokenID, expected.ConnectionID, expected.OrganizationID, fixture.SCIMUserID} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			t.Fatal("invalid original native SCIM rotation selection")
		}
	}
	origin, err := url.Parse(fixture.Origin)
	if err != nil || len(fixture.Origin) > 256 || origin.Scheme != "https" || origin.User != nil || origin.Hostname() != "127.0.0.1" ||
		origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" {
		t.Fatal("invalid native SCIM rotation loopback origin")
	}
	port, err := strconv.Atoi(origin.Port())
	if err != nil || port < 1 || port > 65535 || origin.Host != "127.0.0.1:"+strconv.Itoa(port) || origin.String() != fixture.Origin {
		t.Fatal("noncanonical native SCIM rotation loopback origin")
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid native SCIM rotation loopback trust")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("invalid original SCIM rotation cookie policy")
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("invalid original SCIM rotation cookie scope")
	}
	original, err := http.ParseSetCookie(fixture.SigninSetCookie)
	if err != nil || original == nil || original.Valid() != nil || original.Name != attributes.Name || original.Domain != "" || original.Path != attributes.Path ||
		!original.Secure || original.HttpOnly != attributes.HttpOnly || original.SameSite != attributes.SameSite || original.Partitioned || len(original.Unparsed) != 0 {
		t.Fatal("invalid original native SCIM rotation browser cookie")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original native SCIM rotation session credential")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original native SCIM rotation synchronizer")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated original SCIM rotation browser")
	}
	jar.SetCookies(origin, []*http.Cookie{original})
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		Protocols:       protocols, DisableKeepAlives: true, MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	read := func(response *http.Response, callErr error, method, path, media string, status int) []byte {
		t.Helper()
		if response != nil && response.Body != nil {
			defer response.Body.Close()
		}
		if callErr != nil || response == nil || response.Body == nil || response.StatusCode != status || response.TLS == nil || !response.TLS.HandshakeComplete ||
			len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 || response.Request == nil || response.Request.URL == nil ||
			response.Request.URL.String() != fixture.Origin+path || response.Request.Method != method || response.Header.Get("Content-Type") != media ||
			response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("SCIM rotation consumer lost the exact verified native HTTPS response")
		}
		for _, header := range []string{"Set-Cookie", "X-CSRF-Token", "Authorization"} {
			if len(response.Header.Values(header)) != 0 {
				t.Fatal("SCIM rotation response replaced original browser custody")
			}
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, limit+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > limit || !json.Valid(body) {
			clear(body)
			t.Fatal("SCIM rotation lost bounded native JSON")
		}
		for _, secret := range []string{original.Value, fixture.CSRF, fixture.OriginalBearer} {
			if bytes.Contains(body, []byte(secret)) {
				clear(body)
				t.Fatal("SCIM rotation response disclosed original credential custody")
			}
		}
		return body
	}
	readSession := func() []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.Origin+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("cannot observe genuine original SCIM rotation session")
		}
		response, callErr := client.Do(request)
		body := read(response, callErr, http.MethodGet, "/v1/session/get", "application/json", http.StatusOK)
		var observed struct {
			Authenticated bool
			Principal     *struct{ TenantID, UserID string }
			Session       *struct{ ID string }
		}
		if json.Unmarshal(body, &observed) != nil || !observed.Authenticated || observed.Session == nil || observed.Session.ID != fixture.SessionID ||
			observed.Principal == nil || observed.Principal.TenantID != fixture.TenantID || observed.Principal.UserID != fixture.UserID {
			clear(body)
			t.Fatal("original SCIM rotation cookie did not authenticate the exact native session")
		}
		return body
	}
	sessionBefore := readSession()
	defer clear(sessionBefore)
	provisioning := *client
	provisioning.Jar = nil
	readUser := func(bearer, id string, status int) []byte {
		t.Helper()
		path := "/scim/v2/Users/" + url.PathEscape(id)
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.Origin+path, nil)
		if err != nil {
			t.Fatal("cannot construct retained SCIM User observation")
		}
		request.Header.Set("Authorization", "Bearer "+bearer)
		response, callErr := provisioning.Do(request)
		body := read(response, callErr, http.MethodGet, path, "application/scim+json", status)
		if len(response.Request.Cookies()) != 0 {
			clear(body)
			t.Fatal("provisioning observation added browser authority")
		}
		return body
	}
	priorUser := readUser(fixture.OriginalBearer, fixture.SCIMUserID, http.StatusOK)
	defer clear(priorUser)
	input := identitytest.SCIMManagedConnectionRotateRequest{Client: client, Origin: fixture.Origin, CSRF: fixture.CSRF, ConnectionID: expected.ConnectionID, ExpectedVersion: expected.Version}
	rotate := func() []byte {
		t.Helper()
		response, callErr := identitytest.IdentitytestSCIMManagedConnectionRotate(t, ctx, input)
		body := read(response, callErr, http.MethodPost, "/v1/scim/connection-rotate", "application/json", http.StatusOK)
		request := response.Request
		cookies := request.Cookies()
		if request.GetBody != nil || request.ContentLength <= 0 || request.Header.Get("Origin") != fixture.Origin || request.Header.Get("X-CSRF-Token") != fixture.CSRF ||
			request.Header.Get("Content-Type") != "application/json" || len(cookies) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value {
			clear(body)
			t.Fatal("published rotation helper changed original keyless browser intent")
		}
		for _, header := range []string{"Authorization", "X-API-Key", "Idempotency-Key", "X-Actor-ID", "X-Tenant-ID"} {
			if len(request.Header.Values(header)) != 0 {
				clear(body)
				t.Fatal("published rotation helper added alternate authority or a key")
			}
		}
		return body
	}
	first := rotate()
	defer clear(first)
	var result struct {
		Connection                                 connectionView
		PreviousBearerDisposition, Bearer, TokenID string
	}
	var fields map[string]json.RawMessage
	expected.Version++
	if json.Unmarshal(first, &result) != nil || json.Unmarshal(first, &fields) != nil || len(fields) != 4 || !reflect.DeepEqual(result.Connection, expected) ||
		result.PreviousBearerDisposition != "revoked" || result.Bearer == "" || result.Bearer == fixture.OriginalBearer || result.TokenID == fixture.OriginalTokenID {
		t.Fatal("published rotation did not reveal one exact zero-overlap native successor")
	}
	if _, err := identity.ParseSubjectID(result.TokenID); err != nil {
		t.Fatal("rotation successor has no canonical native token identity")
	}
	denied := readUser(fixture.OriginalBearer, fixture.SCIMUserID, http.StatusUnauthorized)
	clear(denied)
	retained := readUser(result.Bearer, fixture.SCIMUserID, http.StatusOK)
	if !bytes.Equal(priorUser, retained) {
		clear(retained)
		t.Fatal("successor lost the original retained SCIM User")
	}
	clear(retained)
	// This explicit original-intent repeat follows a confirmed first response.
	// The native owner may return only the retained metadata, not issue again.
	repeated := rotate()
	defer clear(repeated)
	var recovery struct {
		Connection                connectionView
		PreviousBearerDisposition string
	}
	fields = nil
	if json.Unmarshal(repeated, &recovery) != nil || json.Unmarshal(repeated, &fields) != nil || len(fields) != 2 ||
		!reflect.DeepEqual(recovery.Connection, expected) || recovery.PreviousBearerDisposition != "revoked" || bytes.Contains(repeated, []byte(result.Bearer)) || bytes.Contains(repeated, []byte(result.TokenID)) {
		t.Fatal("explicit original rotation repeat issued or revealed another successor")
	}
	retained = readUser(result.Bearer, fixture.SCIMUserID, http.StatusOK)
	if !bytes.Equal(priorUser, retained) {
		clear(retained)
		t.Fatal("explicit repeat changed retained successor authority")
	}
	clear(retained)
	sessionAfter := readSession()
	defer clear(sessionAfter)
	current := jar.Cookies(origin)
	if !bytes.Equal(sessionBefore, sessionAfter) || client.Jar != jar || len(current) != 1 || current[0].Name != original.Name || current[0].Value != original.Value {
		t.Fatal("SCIM rotation renewed or replaced the original administrator session")
	}
	t.Log("identitytest original-browser SCIM rotation and retained successor verified")
}
