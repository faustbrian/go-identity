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
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceOrganizationMFASelfListLoopback receives the native parent's
// original successful OTP-completion Set-Cookie and independently checked first
// cursor through a private pipe. Only this test reconstructs response metadata
// for fixture adoption; the real reader must authenticate the stored OTP session.
func TestReferenceOrganizationMFASelfListLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_MFA_SELF_LIST_STDIN") != "1" {
		t.Skip("no isolated Reference completed-MFA organization self-list fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, SigninSetCookie, CookieName string
		SameSite                                         int
		FirstOrganizationID, SecondOrganizationID        string
		FirstCursor                                      string
	}
	const inputLimit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > inputLimit || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.SigninSetCookie == "" || len(fixture.SigninSetCookie) > 9216 ||
		fixture.FirstOrganizationID == "" || len(fixture.FirstOrganizationID) > 128 ||
		fixture.SecondOrganizationID == "" || len(fixture.SecondOrganizationID) > 128 ||
		fixture.FirstOrganizationID == fixture.SecondOrganizationID || fixture.FirstCursor == "" || len(fixture.FirstCursor) > 512 {
		t.Fatal("invalid private completed-MFA organization self-list fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid completed-MFA organization self-list loopback trust")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: fixture.CookieName, SameSite: http.SameSite(fixture.SameSite)})
	if err != nil {
		t.Fatal("invalid original completed-MFA session policy")
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("invalid original completed-MFA session scope")
	}
	original, err := http.ParseSetCookie(fixture.SigninSetCookie)
	if err != nil || !referenceRefreshCookieScope(original, attributes) {
		t.Fatal("invalid original completed-MFA session cookie")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("invalid original completed-MFA session credential")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	read := func(response *http.Response, callErr error, cursor string, authenticated bool, status int) map[string]json.RawMessage {
		t.Helper()
		if response != nil && response.Body != nil {
			defer response.Body.Close()
		}
		if callErr != nil || response == nil || response.Body == nil {
			t.Fatal("completed-MFA organization self-list did not return a native response")
		}
		query := url.Values{"limit": {"1"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		request := response.Request
		if response.StatusCode != status || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+"/v1/organization/list?"+query.Encode() ||
			request.Method != http.MethodGet || request.Host != origin.Host || request.ContentLength != 0 || request.Body != nil && request.Body != http.NoBody ||
			len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 || request.GetBody != nil ||
			response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 ||
			len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Authorization")) != 0 {
			t.Fatal("completed-MFA organization self-list lost verified read-only request or native response custody")
		}
		for _, header := range []string{"Authorization", "Origin", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("completed-MFA organization self-list introduced authority or metadata outside its native read contract")
			}
		}
		cookies := request.Cookies()
		if !authenticated && (len(cookies) != 0 || len(request.Header.Values("Cookie")) != 0) || authenticated &&
			(len(cookies) != 1 || len(request.Header.Values("Cookie")) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value) {
			t.Fatal("completed-MFA organization self-list substituted original OTP-session custody")
		}
		for _, values := range response.Header {
			for _, value := range values {
				if strings.Contains(value, original.Value) {
					t.Fatal("completed-MFA organization self-list disclosed original session custody in response headers")
				}
			}
		}
		var body map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &body) != nil || body == nil {
			t.Fatal("completed-MFA organization self-list did not return bounded native JSON")
		}
		for _, value := range body {
			stringsOnly := json.NewDecoder(bytes.NewReader(value))
			for {
				token, err := stringsOnly.Token()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal("completed-MFA organization self-list returned invalid native JSON")
				}
				if text, ok := token.(string); ok && strings.Contains(text, original.Value) {
					t.Fatal("completed-MFA organization self-list disclosed original session custody")
				}
			}
		}
		return body
	}
	assertPage := func(body map[string]json.RawMessage, id, slug, cursor string) {
		t.Helper()
		var rows []map[string]json.RawMessage
		if json.Unmarshal(body["organizations"], &rows) != nil || len(rows) != 1 {
			t.Fatal("completed-MFA organization self-list did not return its exact bounded page")
		}
		row := rows[0]
		var actualID, name, actualSlug string
		var version uint64
		if len(row) != 4 || json.Unmarshal(row["id"], &actualID) != nil || actualID != id ||
			json.Unmarshal(row["name"], &name) != nil || name != "Completed MFA self-list fixture" ||
			json.Unmarshal(row["slug"], &actualSlug) != nil || actualSlug != slug ||
			json.Unmarshal(row["version"], &version) != nil || version != 1 {
			t.Fatal("completed-MFA organization self-list changed its exact safe current organization projection")
		}
		if cursor == "" {
			if len(body) != 1 {
				t.Fatal("completed-MFA organization self-list did not preserve the terminal page projection")
			}
			return
		}
		var actualCursor string
		if len(body) != 2 || json.Unmarshal(body["nextCursor"], &actualCursor) != nil || actualCursor != cursor {
			t.Fatal("completed-MFA organization self-list changed the independently verified opaque continuation")
		}
	}

	// An actual authorized native page establishes stored-session authority before
	// adopting the parent's original OTP-completion header. No local metadata or
	// successful TLS handshake alone is treated as evidence of authentication.
	probe, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/organization/list?limit=1", nil)
	if err != nil {
		t.Fatal("cannot construct original completed-MFA session observation")
	}
	probe.AddCookie(original)
	observed, err := client.Do(probe)
	first := read(observed, err, "", true, http.StatusOK)
	assertPage(first, fixture.FirstOrganizationID, "mfa-self-list-0", fixture.FirstCursor)
	adoption := *observed
	adoption.Header = http.Header{"Set-Cookie": {fixture.SigninSetCookie}}
	signinURL := *origin
	signinURL.Path = "/v1/mfa/otp-verify"
	adoption.Request = &http.Request{Method: http.MethodPost, URL: &signinURL}
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt original successful Reference OTP-session response metadata")
	}

	request := identitytest.OrganizationMFASelfListRequest{
		Client: client, Origin: origin.String(), Session: &adopted, Limit: 1,
	}
	response, err := identitytest.IdentitytestOrganizationMFASelfList(t, ctx, request)
	assertPage(read(response, err, "", true, http.StatusOK), fixture.FirstOrganizationID, "mfa-self-list-0", fixture.FirstCursor)
	request.Cursor = fixture.FirstCursor
	response, err = identitytest.IdentitytestOrganizationMFASelfList(t, ctx, request)
	// The native parent policy-filters the intervening membership; continuation
	// must reach the later authorized organization, not stop at the filtered row.
	assertPage(read(response, err, fixture.FirstCursor, true, http.StatusOK), fixture.SecondOrganizationID, "mfa-self-list-2", "")
	request.Session, request.Cursor = nil, ""
	response, err = identitytest.IdentitytestOrganizationMFASelfList(t, ctx, request)
	denied := read(response, err, "", false, http.StatusForbidden)
	var code string
	if len(denied) != 1 || json.Unmarshal(denied["error"], &code) != nil || code != "forbidden" {
		t.Fatal("anonymous completed-MFA organization self-list did not preserve its native safe denial")
	}
	t.Log("identitytest completed MFA organization self-list verified")
}
