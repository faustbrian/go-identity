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
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceAdminSessionInventoryLoopback consumes one unconsumed native
// password/TOTP continuation over the Reference harness's private pipe. Only
// real HTTPS completion can supply the ordinary session adopted by the helper;
// the fixture never supplies a reconstructed signin or administrator cookie.
func TestReferenceAdminSessionInventoryLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ADMIN_SESSION_INVENTORY_STDIN") != "1" {
		t.Skip("no isolated Reference administrator inventory fixture supplied")
	}
	var fixture struct {
		referenceAdminMFAContinuation
		TargetSubjectID, ForeignSubjectID string
		ExpectedSessionIDs                []string
	}
	readReferenceAdminConsumerFixture(t, &fixture)
	if !validReferenceAdminMFAContinuation(fixture.referenceAdminMFAContinuation) ||
		!referenceAdminInventoryID(fixture.TargetSubjectID) || !referenceAdminInventoryID(fixture.ForeignSubjectID) || fixture.ForeignSubjectID == fixture.TargetSubjectID ||
		len(fixture.ExpectedSessionIDs) != 2 || !referenceAdminInventoryID(fixture.ExpectedSessionIDs[0]) || !referenceAdminInventoryID(fixture.ExpectedSessionIDs[1]) || fixture.ExpectedSessionIDs[0] >= fixture.ExpectedSessionIDs[1] {
		t.Fatal("invalid isolated Reference administrator inventory fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	authenticated := completeReferenceAdminMFA(t, ctx, fixture.referenceAdminMFAContinuation)
	origin, client, adopted, original := authenticated.origin, authenticated.client, authenticated.adopted, authenticated.original
	if authenticated.sessionID == fixture.ExpectedSessionIDs[0] || authenticated.sessionID == fixture.ExpectedSessionIDs[1] {
		t.Fatal("Reference administrator completion did not create its independent ordinary session")
	}

	request := identitytest.AdminSessionInventoryRequest{Client: client, Origin: origin.String(), Session: &adopted,
		TargetSubjectID: identity.SubjectID(fixture.TargetSubjectID), Limit: 1}
	read := func(input identitytest.AdminSessionInventoryRequest) (*http.Response, map[string]json.RawMessage) {
		t.Helper()
		response, err := identitytest.IdentitytestAdminSessionInventory(t, ctx, input)
		if err != nil || response == nil {
			t.Fatal("real Reference administrator inventory did not return a native response")
		}
		expectedQuery := origin.Query()
		expectedQuery.Set("targetSubjectID", string(input.TargetSubjectID))
		expectedQuery.Set("limit", "1")
		if input.Cursor != "" {
			expectedQuery.Set("cursor", input.Cursor)
		}
		expectedURL := origin.String() + "/v1/admin/session-list?" + expectedQuery.Encode()
		var fields map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &fields) != nil || fields == nil || !referenceAdminInventoryHTTPS(response, expectedURL, http.MethodGet) ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Authorization")) != 0 {
			t.Fatal("real Reference administrator inventory lost exact credential-free HTTPS response custody")
		}
		if response.Request.Header.Get("Origin") != origin.String() || response.Request.ContentLength != 0 || response.Request.Body != nil && response.Request.Body != http.NoBody {
			t.Fatal("real Reference administrator inventory changed the selected bodyless page request")
		}
		for _, header := range []string{"Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key"} {
			if len(response.Request.Header.Values(header)) != 0 {
				t.Fatal("real Reference administrator inventory added alternate authority or mutation input")
			}
		}
		cookies := response.Request.Cookies()
		if input.Session == nil {
			if len(cookies) != 0 {
				t.Fatal("anonymous Reference inventory borrowed original credentials")
			}
		} else if len(cookies) != 1 || cookies[0].Name != original[0].Name || cookies[0].Value != original[0].Value {
			t.Fatal("real Reference administrator inventory changed original ordinary cookie custody")
		}
		return response, fields
	}
	for index, expectedID := range fixture.ExpectedSessionIDs {
		response, fields := read(request)
		if response.StatusCode != http.StatusOK || len(fields) != 2 || fields["sessions"] == nil || fields["nextCursor"] == nil {
			t.Fatalf("real Reference administrator inventory did not return its authorized safe page (HTTP %d)", response.StatusCode)
		}
		var devices []map[string]json.RawMessage
		var cursor string
		if json.Unmarshal(fields["sessions"], &devices) != nil || len(devices) != 1 || len(devices[0]) != 6 || json.Unmarshal(fields["nextCursor"], &cursor) != nil || bytes.Equal(fields["nextCursor"], []byte("null")) {
			t.Fatal("real Reference administrator page lost its bounded safe shape")
		}
		for _, field := range []string{"sessionID", "label", "lastSeenAt", "expiresAt", "current", "inactive"} {
			if devices[0][field] == nil || bytes.Equal(devices[0][field], []byte("null")) {
				t.Fatal("real Reference administrator page omitted required safe metadata")
			}
		}
		var page struct {
			Sessions []identitytest.SessionDevice `json:"sessions"`
		}
		if json.Unmarshal(fields["sessions"], &page.Sessions) != nil || page.Sessions[0].SessionID != expectedID || page.Sessions[0].Current ||
			page.Sessions[0].LastSeenAt.IsZero() || page.Sessions[0].LastSeenAt.Location() != time.UTC || page.Sessions[0].ExpiresAt.Location() != time.UTC || !page.Sessions[0].ExpiresAt.After(page.Sessions[0].LastSeenAt) ||
			!referenceAdminInventoryLabel(page.Sessions[0].Label) {
			t.Fatal("real Reference administrator page changed native ordered target metadata")
		}
		if index == 0 && (cursor == "" || cursor == request.Cursor) || index == 1 && cursor != "" {
			t.Fatal("real Reference administrator cursor did not continue once and exhaust")
		}
		request.Cursor = cursor
	}
	for _, denied := range []identitytest.AdminSessionInventoryRequest{
		{Client: client, Origin: origin.String(), Session: &adopted, TargetSubjectID: identity.SubjectID(fixture.ForeignSubjectID), Limit: 1},
		{Client: client, Origin: origin.String(), TargetSubjectID: identity.SubjectID(fixture.TargetSubjectID), Limit: 1},
	} {
		response, fields := read(denied)
		var code string
		if response.StatusCode != http.StatusForbidden || len(fields) != 1 || json.Unmarshal(fields["error"], &code) != nil || code != "denied" {
			t.Fatalf("real Reference administrator inventory did not deny the unselected authority without metadata (HTTP %d)", response.StatusCode)
		}
	}
	t.Log("identitytest admin session inventory verified")
}

// These fields remain promoted into each child's flat private JSON envelope.
// They carry one native password challenge, never administrator authority.
type referenceAdminMFAContinuation struct {
	Origin, Certificate, CommandID, PreAuthID, ChallengeID, FactorID, Token, Code string
	FlowCookies                                                                   []string
}

type referenceAdminMFASession struct {
	origin    *url.URL
	client    *http.Client
	adopted   identitytest.SessionFixture
	original  []*http.Cookie
	csrf      string
	sessionID string
}

func readReferenceAdminConsumerFixture(t *testing.T, target any) {
	t.Helper()
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 32768 || decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatal("invalid isolated Reference administrator consumer fixture")
	}
}

func validReferenceAdminMFAContinuation(fixture referenceAdminMFAContinuation) bool {
	return fixture.CommandID != "" && fixture.PreAuthID != "" && fixture.ChallengeID != "" && fixture.FactorID != "" &&
		len(fixture.Token) > 0 && len(fixture.Token) <= 8192 && len(fixture.Code) >= 4 && len(fixture.Code) <= 128 &&
		len(fixture.FlowCookies) > 0 && len(fixture.FlowCookies) <= 16
}

// Share only the existing native password/TOTP completion and original HTTPS
// adoption. Each consumer still owns its operation and result assertions.
func completeReferenceAdminMFA(t *testing.T, ctx context.Context, fixture referenceAdminMFAContinuation) referenceAdminMFASession {
	t.Helper()
	if !validReferenceAdminMFAContinuation(fixture) {
		t.Fatal("invalid original Reference MFA continuation")
	}
	if _, err := identity.ParseCommandID(fixture.CommandID); err != nil {
		t.Fatal("invalid original Reference MFA command identity")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference administrator consumer loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// This is the password variant used by referenceImpersonationAdminPreparedPassword,
	// not enrollment confirmation, a new challenge or an authentication bypass.
	body, err := json.Marshal(struct {
		CommandID   string `json:"commandID"`
		PreAuthID   string `json:"preAuthID"`
		ChallengeID string `json:"challengeID"`
		FactorID    string `json:"factorID"`
		Token       string `json:"token"`
		Code        string `json:"code"`
		CallbackURL string `json:"callbackURL"`
		TrustDevice bool   `json:"trustDevice"`
	}{fixture.CommandID, fixture.PreAuthID, fixture.ChallengeID, fixture.FactorID, fixture.Token, fixture.Code, origin.String() + "/reset", false})
	if err != nil || len(body) > 16384 {
		clear(body)
		t.Fatal("cannot encode original Reference password/TOTP continuation")
	}
	defer clear(body)
	complete, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/mfa/totp-verify", bytes.NewReader(body))
	if err != nil {
		t.Fatal("cannot construct original Reference password/TOTP completion")
	}
	complete.GetBody = nil
	complete.Header.Set("Origin", origin.String())
	complete.Header.Set("Content-Type", "application/json")
	complete.Header.Set("X-MFA-Variant", "password")
	flowNames := make(map[string]bool, len(fixture.FlowCookies))
	for _, raw := range fixture.FlowCookies {
		if len(raw) > 9216 {
			t.Fatal("invalid original Reference MFA flow cookie envelope")
		}
		cookie, err := http.ParseSetCookie(raw)
		if err != nil || cookie.Value == "" || !cookie.Secure || cookie.Domain != "" || flowNames[cookie.Name] {
			t.Fatal("invalid original Reference MFA flow cookie custody")
		}
		flowNames[cookie.Name] = true
		complete.AddCookie(cookie)
	}
	signin, err := client.Do(complete)
	if err != nil || signin == nil {
		t.Fatal("real Reference password/TOTP completion did not return a response")
	}
	var completed struct {
		SignedIn      bool   `json:"signedIn"`
		CommitOutcome string `json:"commitOutcome"`
		CommandID     string `json:"commandID"`
		SessionID     string `json:"sessionID"`
		Error         string `json:"error"`
	}
	if readReferenceConsumerJSON(signin, &completed) != nil || !referenceAdminInventoryHTTPS(signin, origin.String()+"/v1/mfa/totp-verify", http.MethodPost) {
		t.Fatal("real Reference password/TOTP completion lost verified native response custody")
	}
	if signin.StatusCode != http.StatusOK || !completed.SignedIn || completed.CommitOutcome != "committed" || completed.CommandID != fixture.CommandID || completed.SessionID == "" || completed.Error != "" {
		t.Fatalf("real Reference password/TOTP completion failed (HTTP %d, class %s)", signin.StatusCode, referenceAdminInventoryFailureClass(completed.Error))
	}
	csrf := signin.Header.Get("X-CSRF-Token")
	if _, err := session.ParseCSRFToken(csrf); err != nil || len(signin.Header.Values("X-CSRF-Token")) != 1 {
		t.Fatal("real Reference MFA signin did not deliver one native synchronizer")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("cannot select original Reference administrator session policy")
	}
	adopted, err := identitytest.NewSessionFixture(t, signin, policy)
	if err != nil {
		t.Fatal("cannot adopt original HTTPS Reference password/TOTP signin")
	}
	original := signin.Cookies()
	if len(original) != 1 || original[0].Name != "__Host-session" {
		t.Fatal("real Reference MFA signin did not deliver one original ordinary cookie")
	}
	return referenceAdminMFASession{origin: origin, client: client, adopted: adopted, original: original, csrf: csrf, sessionID: completed.SessionID}
}

func referenceAdminInventoryHTTPS(response *http.Response, target, method string) bool {
	return response != nil && response.TLS != nil && response.TLS.HandshakeComplete && len(response.TLS.VerifiedChains) != 0 &&
		response.Request != nil && response.Request.URL != nil && response.Request.Method == method && response.Request.URL.String() == target
}

func referenceAdminInventoryID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for i := range len(value) {
		if value[i] < '!' || value[i] > '~' {
			return false
		}
	}
	return true
}

func referenceAdminInventoryLabel(value string) bool {
	if len(value) > 128 || !utf8.ValidString(value) {
		return false
	}
	return !strings.ContainsFunc(value, unicode.IsControl)
}

func referenceAdminInventoryFailureClass(code string) string {
	// Only the owning TOTP handler's fixed public codes may reach diagnostics.
	switch code {
	case "invalid_request", "denied", "conflict", "not_found", "method_not_allowed", "misdirected_request", "https_required", "origin_denied", "rate_limited", "unavailable", "replay", "in_progress", "not_committed":
		return code
	default:
		return "unclassified"
	}
}
