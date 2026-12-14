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

// TestReferenceOrganizationMFAMyTeamsLoopback receives the native parent's
// original successful OTP-completion Set-Cookie, selected team IDs and first
// cursor through a private pipe. Only fixture adoption reconstructs response
// metadata; each page must authenticate the stored completed OTP session.
func TestReferenceOrganizationMFAMyTeamsLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_MFA_MY_TEAMS_STDIN") != "1" {
		t.Skip("no isolated Reference completed-MFA own-team fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, SigninSetCookie, CookieName string
		SameSite                                         int
		OrganizationID, FirstTeamID, SecondTeamID        string
		FirstCursor                                      string
	}
	const inputLimit = 16384
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, inputLimit+1))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > inputLimit || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF ||
		fixture.SigninSetCookie == "" || len(fixture.SigninSetCookie) > 9216 ||
		fixture.OrganizationID == "" || len(fixture.OrganizationID) > 128 ||
		fixture.FirstTeamID == "" || len(fixture.FirstTeamID) > 128 ||
		fixture.SecondTeamID == "" || len(fixture.SecondTeamID) > 128 ||
		fixture.FirstTeamID == fixture.SecondTeamID || fixture.FirstCursor != fixture.FirstTeamID {
		t.Fatal("invalid private completed-MFA own-team fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid completed-MFA own-team loopback trust")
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

	read := func(response *http.Response, callErr error, cursor string) map[string]json.RawMessage {
		t.Helper()
		if response != nil && response.Body != nil {
			defer response.Body.Close()
		}
		if callErr != nil || response == nil || response.Body == nil {
			t.Fatal("completed-MFA own-team read did not return a native response")
		}
		query := url.Values{"organizationID": {fixture.OrganizationID}, "limit": {"1"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		request := response.Request
		if response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			request == nil || request.URL == nil || request.URL.String() != origin.String()+"/v1/organization/team/list-mine?"+query.Encode() ||
			request.Method != http.MethodGet || request.Host != origin.Host || request.ContentLength != 0 || request.Body != nil && request.Body != http.NoBody ||
			len(request.TransferEncoding) != 0 || len(request.Trailer) != 0 || request.GetBody != nil ||
			response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 ||
			len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Authorization")) != 0 {
			t.Fatal("completed-MFA own-team read lost verified read-only request or native response custody")
		}
		for _, header := range []string{"Authorization", "Origin", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("completed-MFA own-team read introduced authority or metadata outside its native read contract")
			}
		}
		cookies := request.Cookies()
		if len(cookies) != 1 || len(request.Header.Values("Cookie")) != 1 || cookies[0].Name != original.Name || cookies[0].Value != original.Value {
			t.Fatal("completed-MFA own-team read substituted original OTP-session custody")
		}
		for _, values := range response.Header {
			for _, value := range values {
				if strings.Contains(value, original.Value) {
					t.Fatal("completed-MFA own-team read disclosed original session custody in response headers")
				}
			}
		}
		var body map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &body) != nil || body == nil {
			t.Fatal("completed-MFA own-team read did not return bounded native JSON")
		}
		for _, value := range body {
			stringsOnly := json.NewDecoder(bytes.NewReader(value))
			for {
				token, err := stringsOnly.Token()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal("completed-MFA own-team read returned invalid native JSON")
				}
				if text, ok := token.(string); ok && strings.Contains(text, original.Value) {
					t.Fatal("completed-MFA own-team read disclosed original session custody")
				}
			}
		}
		return body
	}
	assertPage := func(body map[string]json.RawMessage, teamID, cursor string) {
		t.Helper()
		var organizationVersion uint64
		var teams []map[string]json.RawMessage
		if json.Unmarshal(body["organizationVersion"], &organizationVersion) != nil || organizationVersion != 1 ||
			json.Unmarshal(body["teams"], &teams) != nil || len(teams) != 1 {
			t.Fatal("completed-MFA own-team read changed the exact bounded native page")
		}
		team := teams[0]
		var id, name string
		var version uint64
		if len(team) != 3 || json.Unmarshal(team["id"], &id) != nil || id != teamID ||
			json.Unmarshal(team["name"], &name) != nil || name != "Completed MFA team fixture" ||
			json.Unmarshal(team["version"], &version) != nil || version != 2 {
			t.Fatal("completed-MFA own-team read changed the exact safe admitted-team projection")
		}
		if cursor == "" {
			if len(body) != 2 {
				t.Fatal("completed-MFA own-team read did not preserve the terminal page projection")
			}
			return
		}
		var actualCursor string
		if len(body) != 3 || json.Unmarshal(body["nextCursor"], &actualCursor) != nil || actualCursor != cursor {
			t.Fatal("completed-MFA own-team read changed the independently verified native continuation")
		}
	}

	// Like the sibling self-list consumer, observe native stored-session
	// authentication before adopting the original OTP-completion response metadata.
	query := url.Values{"organizationID": {fixture.OrganizationID}, "limit": {"1"}}
	probe, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/organization/team/list-mine?"+query.Encode(), nil)
	if err != nil {
		t.Fatal("cannot construct original completed-MFA session observation")
	}
	probe.AddCookie(original)
	observed, err := client.Do(probe)
	assertPage(read(observed, err, ""), fixture.FirstTeamID, fixture.FirstCursor)
	adoption := *observed
	adoption.Header = http.Header{"Set-Cookie": {fixture.SigninSetCookie}}
	signinURL := *origin
	signinURL.Path = "/v1/mfa/otp-verify"
	adoption.Request = &http.Request{Method: http.MethodPost, URL: &signinURL}
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt original successful Reference OTP-session response metadata")
	}

	request := identitytest.OrganizationMFAMyTeamsRequest{
		Client: client, Origin: origin.String(), Session: &adopted, OrganizationID: fixture.OrganizationID, Limit: 1,
	}
	response, err := identitytest.IdentitytestOrganizationMFAMyTeams(t, ctx, request)
	assertPage(read(response, err, ""), fixture.FirstTeamID, fixture.FirstCursor)
	request.Cursor = fixture.FirstCursor
	response, err = identitytest.IdentitytestOrganizationMFAMyTeams(t, ctx, request)
	// The native fixture has another user's intervening team and a removed
	// admission. Its original cursor must reach only this user's later live team.
	assertPage(read(response, err, fixture.FirstCursor), fixture.SecondTeamID, "")
	t.Log("identitytest completed MFA organization teams verified")
}
