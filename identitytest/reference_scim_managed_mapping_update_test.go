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

// This same test source runs in a clean consumer of the published toolkit.
// Reference alone owns native signup, authorization, provisioning and mappings.
func TestReferenceSCIMManagedMappingUpdateLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SCIM_MANAGED_MAPPING_UPDATE_STDIN") != "1" {
		t.Skip("no isolated Reference SCIM mapping update fixture supplied")
	}
	type mapping struct {
		Source   string `json:"source"`
		Target   string `json:"target"`
		Writable bool   `json:"writable"`
	}
	var fixture struct {
		Origin, Certificate, SigninSetCookie, CSRF string
		SessionID, TenantID, UserID                string
		OrganizationID, ProviderID, ConnectionID   string
		RequestKey                                 string
		ExpectedVersion                            uint64
		OriginalMappings, Mappings                 []mapping
		DeprovisionPolicy                          string
	}
	const inputLimit = 32768
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > inputLimit || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.SigninSetCookie == "" || len(fixture.SigninSetCookie) > 9216 || fixture.SessionID == "" || fixture.ProviderID == "" ||
		fixture.ExpectedVersion != 1 || fixture.DeprovisionPolicy != "remove-membership" || len(fixture.OriginalMappings) != 1 || len(fixture.Mappings) != 2 ||
		fixture.OriginalMappings[0].Source != "userName" || !fixture.OriginalMappings[0].Writable || fixture.Mappings[0].Source != "displayName" || !fixture.Mappings[0].Writable ||
		fixture.Mappings[1] != fixture.OriginalMappings[0] || fixture.Mappings[0].Target == fixture.Mappings[1].Target {
		t.Fatal("invalid private native SCIM mapping update fixture")
	}
	for _, selected := range []string{fixture.TenantID, fixture.UserID, fixture.OrganizationID, fixture.ConnectionID} {
		if _, err := identity.ParseSubjectID(selected); err != nil {
			t.Fatal("invalid original native SCIM mapping update scope")
		}
	}
	if _, err := identity.NewIdempotencyKey([]byte(fixture.RequestKey)); err != nil {
		t.Fatal("invalid original native SCIM mapping update key")
	}
	origin, err := url.Parse(fixture.Origin)
	if err != nil || len(fixture.Origin) > 256 || origin.Scheme != "https" || origin.User != nil || origin.Hostname() != "127.0.0.1" || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" {
		t.Fatal("invalid SCIM mapping update loopback origin")
	}
	port, err := strconv.Atoi(origin.Port())
	if err != nil || port < 1 || port > 65535 || origin.Host != "127.0.0.1:"+strconv.Itoa(port) || origin.String() != fixture.Origin {
		t.Fatal("noncanonical SCIM mapping update loopback origin")
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid native SCIM mapping update loopback trust")
	}
	original, err := http.ParseSetCookie(fixture.SigninSetCookie)
	if err != nil || original.Name == "" || !original.Secure || !original.HttpOnly || original.Path != "/" || original.Domain != "" || original.MaxAge < 0 {
		t.Fatal("invalid original native SCIM mapping update browser cookie")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original native SCIM mapping update session credential")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original native SCIM mapping update synchronizer")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated original SCIM mapping update browser")
	}
	jar.SetCookies(origin, []*http.Cookie{original})
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		Protocols:       protocols, DisableKeepAlives: true,
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	read := func(response *http.Response, callErr error, path string, status int) []byte {
		t.Helper()
		if response != nil && response.Body != nil {
			defer response.Body.Close()
		}
		if callErr != nil || response == nil || response.Body == nil || response.StatusCode != status || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != origin.String()+path || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Location")) != 0 {
			t.Fatal("SCIM mapping update consumer lost verified native HTTPS response or browser custody")
		}
		request := response.Request
		cookies := request.Cookies()
		if request.Host != origin.Host || request.GetBody != nil || len(cookies) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value || len(request.Header.Values("Authorization")) != 0 || len(request.Header.Values("X-API-Key")) != 0 {
			t.Fatal("SCIM mapping update consumer substituted original browser authority or enabled implicit replay")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 4096 || !json.Valid(body) {
			clear(body)
			t.Fatal("SCIM mapping update consumer lost bounded readable native JSON")
		}
		for _, secret := range []string{original.Value, fixture.CSRF, fixture.RequestKey} {
			if bytes.Contains(body, []byte(secret)) {
				clear(body)
				t.Fatal("SCIM mapping update response disclosed original custody or key")
			}
		}
		return body
	}
	readSession := func() string {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("cannot observe genuine original SCIM mapping administrator")
		}
		response, callErr := client.Do(request)
		body := read(response, callErr, "/v1/session/get", http.StatusOK)
		defer clear(body)
		var observed struct {
			Authenticated bool                               `json:"authenticated"`
			Principal     *struct{ TenantID, UserID string } `json:"principal"`
			Session       *struct {
				ID string `json:"id"`
			} `json:"session"`
		}
		if json.Unmarshal(body, &observed) != nil || !observed.Authenticated || observed.Session == nil || observed.Session.ID != fixture.SessionID || observed.Principal == nil || observed.Principal.TenantID != fixture.TenantID || observed.Principal.UserID != fixture.UserID {
			t.Fatal("published consumer did not authenticate the genuinely signed original SCIM mapping administrator")
		}
		version := response.Header.Get("X-Session-Version")
		if n, err := strconv.ParseUint(version, 10, 64); err != nil || n == 0 || version != strconv.FormatUint(n, 10) {
			t.Fatal("native original mapping administrator has no canonical session version")
		}
		return version
	}
	beforeSession := readSession()
	toMappings := func(selected []mapping) []identitytest.SCIMManagedConnectionUpdateMapping {
		result := make([]identitytest.SCIMManagedConnectionUpdateMapping, len(selected))
		for i, m := range selected {
			result[i] = identitytest.SCIMManagedConnectionUpdateMapping{Source: m.Source, Target: m.Target, Writable: m.Writable}
		}
		return result
	}
	request := identitytest.SCIMManagedConnectionUpdateRequest{Client: client, Origin: fixture.Origin, CSRF: fixture.CSRF, RequestKey: fixture.RequestKey,
		OrganizationID: fixture.OrganizationID, ProviderID: fixture.ProviderID, ConnectionID: fixture.ConnectionID, ExpectedVersion: fixture.ExpectedVersion,
		Mappings: toMappings(fixture.Mappings), DeprovisionPolicy: fixture.DeprovisionPolicy}
	const path = "/v1/scim/connection-update"
	var first []byte
	defer func() { clear(first) }()
	for range 2 {
		response, callErr := identitytest.IdentitytestSCIMManagedConnectionUpdate(t, ctx, request)
		body := read(response, callErr, path, http.StatusOK)
		sent := response.Request
		if sent.Method != http.MethodPost || sent.ContentLength <= 0 || sent.Header.Get("Origin") != fixture.Origin || sent.Header.Get("X-CSRF-Token") != fixture.CSRF || sent.Header.Get("Idempotency-Key") != fixture.RequestKey || sent.Header.Get("Content-Type") != "application/json" {
			clear(body)
			t.Fatal("published SCIM mapping update helper changed original request custody")
		}
		var fields, connectionFields map[string]json.RawMessage
		var got struct {
			TenantID, OrganizationID, ProviderID, ConnectionID string
			Mappings                                           []mapping
			DeprovisionPolicy                                  string
			Version                                            uint64
		}
		if json.Unmarshal(body, &fields) != nil || len(fields) != 1 || json.Unmarshal(fields["connection"], &connectionFields) != nil || len(connectionFields) != 7 || json.Unmarshal(fields["connection"], &got) != nil ||
			got.TenantID != fixture.TenantID || got.OrganizationID != fixture.OrganizationID || got.ProviderID != fixture.ProviderID || got.ConnectionID != fixture.ConnectionID || got.Version != fixture.ExpectedVersion+1 || got.DeprovisionPolicy != fixture.DeprovisionPolicy || !reflect.DeepEqual(got.Mappings, fixture.Mappings) {
			clear(body)
			t.Fatal("published SCIM mapping update lost exact native selected successor")
		}
		if first == nil {
			first = bytes.Clone(body)
		} else if !bytes.Equal(first, body) {
			clear(body)
			t.Fatal("explicit original-key mapping repeat changed native result bytes")
		}
		clear(body)
	}
	changed := request
	changed.Mappings = toMappings(fixture.OriginalMappings)
	response, callErr := identitytest.IdentitytestSCIMManagedConnectionUpdate(t, ctx, changed)
	body := read(response, callErr, path, http.StatusConflict)
	defer clear(body)
	var rejected map[string]json.RawMessage
	if json.Unmarshal(body, &rejected) != nil || len(rejected) != 1 || string(rejected["error"]) != `"conflict"` || response.Request.Header.Get("Idempotency-Key") != fixture.RequestKey {
		t.Fatal("changed mapping intent did not conflict under the exact original key")
	}
	current := client.Jar.Cookies(origin)
	if readSession() != beforeSession || client.Jar != jar || len(current) != 1 || current[0].Name != original.Name || current[0].Value != original.Value {
		t.Fatal("mapping update/repeat renewed the administrator session or replaced browser custody")
	}
	t.Log("identitytest original-browser SCIM mapping update and repeat verified")
}
