package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceSessionSelfRevokeLoopback borrows the genuine registered user's
// existing original browser A and sibling B from TestReferencePostgresSelfSessionRevoke.
// Both are authenticated independently over real HTTPS before fixture adoption.
// No signin, token minting, shadow route or synthetic authority exists here.
func TestReferenceSessionSelfRevokeLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SESSION_SELF_REVOKE_STDIN") != "1" {
		t.Skip("no isolated Reference selected self-revoke fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, OriginalCookie, TargetCookie, CSRF string
		CallerID, TargetID, TenantID, UserID                    string
		CallerVersion, TargetVersion                            uint64
	}
	readReferenceAdminConsumerFixture(t, &fixture)
	if fixture.CallerID == fixture.TargetID || !referenceAdminInventoryID(fixture.CallerID) || !referenceAdminInventoryID(fixture.TargetID) || !referenceAdminInventoryID(fixture.TenantID) || !referenceAdminInventoryID(fixture.UserID) || fixture.CallerVersion == 0 || fixture.TargetVersion == 0 || fixture.TargetVersion == ^uint64(0) {
		t.Fatal("invalid original A/B-session selection")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || len(fixture.Certificate) > 16384 || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid original Reference self-revoke loopback trust")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("original Reference self-revoke cookie policy unavailable")
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("original Reference self-revoke cookie scope unavailable")
	}
	cookie := func(line string) *http.Cookie {
		t.Helper()
		original, err := http.ParseSetCookie(line)
		if len(line) > 9216 || err != nil || !referenceRefreshCookieScope(original, attributes) {
			t.Fatal("invalid transferred original self-revoke cookie metadata")
		}
		if _, err := session.ParseToken(original.Value); err != nil {
			t.Fatal("invalid transferred original self-revoke credential")
		}
		return original
	}
	callerCookie, targetCookie := cookie(fixture.OriginalCookie), cookie(fixture.TargetCookie)
	if callerCookie.Value == targetCookie.Value {
		t.Fatal("original caller and selected sibling share a credential")
	}
	if _, err := session.ParseCSRFToken(fixture.CSRF); err != nil {
		t.Fatal("invalid original caller stored-session synchronizer")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	read := func(original *http.Cookie) (*http.Response, referenceSessionProjection, uint64) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.Origin+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("cannot construct real original-session observation")
		}
		request.Header.Set("Origin", fixture.Origin)
		request.AddCookie(original)
		response, err := client.Do(request)
		if err != nil || response == nil {
			t.Fatal("real original-session observation did not return HTTPS")
		}
		var current referenceSessionProjection
		if readReferenceConsumerJSON(response, &current) != nil || response.StatusCode != 200 || !referenceAdminInventoryHTTPS(response, fixture.Origin+"/v1/session/get", http.MethodGet) || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Authorization")) != 0 {
			t.Fatal("original-session observation lost verified private response custody")
		}
		if !current.Authenticated {
			if current.Principal != nil || current.Session != nil || len(response.Header.Values("X-Session-Version")) != 0 {
				t.Fatal("revoked target retained private session metadata")
			}
			return response, current, 0
		}
		version, err := strconv.ParseUint(response.Header.Get("X-Session-Version"), 10, 64)
		if err != nil || version == 0 || len(response.Header.Values("X-Session-Version")) != 1 || response.Header.Get("X-Session-Version") != strconv.FormatUint(version, 10) || current.Principal == nil || current.Session == nil || string(current.Principal.TenantID) != fixture.TenantID || string(current.Principal.UserID) != fixture.UserID {
			t.Fatal("genuine original-session observation lost exact native owner/version")
		}
		return response, current, version
	}
	originalResponse, callerBefore, callerVersion := read(callerCookie)
	_, targetBefore, targetVersion := read(targetCookie)
	if !callerBefore.Authenticated || !targetBefore.Authenticated || callerBefore.Session.ID != fixture.CallerID || targetBefore.Session.ID != fixture.TargetID || callerVersion != fixture.CallerVersion || targetVersion != fixture.TargetVersion || !reflect.DeepEqual(callerBefore.Principal, targetBefore.Principal) {
		t.Fatal("transferred original A/B cookies did not authenticate the exact distinct sessions")
	}
	// Copy only the original cookie metadata supplied by the native signin
	// fixture onto the already verified live GET response for adoption. Keep
	// its actual GET request/TLS identity; do not reconstruct a signin result.
	adoption := *originalResponse
	adoption.Header = originalResponse.Header.Clone()
	adoption.Header.Set("Set-Cookie", fixture.OriginalCookie)
	adopted, err := identitytest.NewSessionFixture(t, &adoption, policy)
	if err != nil {
		t.Fatal("cannot adopt verified original caller metadata")
	}
	page, err := identitytest.IdentitytestSessionDeviceInventory(t, ctx, identitytest.SessionDeviceInventoryRequest{
		Client: client, Origin: origin.String(), Session: &adopted, Limit: 100,
	})
	if err != nil || page.NextCursor != "" {
		t.Fatal("genuine bounded Reference device inventory did not complete")
	}
	var seenCaller, seenTarget bool
	for _, device := range page.Sessions {
		if device.SessionID == fixture.CallerID {
			if seenCaller || !device.Current || device.Inactive {
				t.Fatal("device inventory lost original current caller")
			}
			seenCaller = true
		}
		if device.SessionID == fixture.TargetID {
			if seenTarget || device.Current || device.Inactive {
				t.Fatal("device inventory lost selected active sibling")
			}
			seenTarget = true
		}
	}
	if !seenCaller || !seenTarget {
		t.Fatal("authorized device inventory omitted the observed A/B-session selection")
	}
	input := identitytest.SessionSelfRevokeRequest{Client: client, Origin: origin.String(), Session: &adopted, CSRF: fixture.CSRF, SessionID: fixture.TargetID, ExpectedVersion: targetVersion}
	type result struct {
		Disposition, CommitOutcome string
		CommandID                  identity.CommandID
		Recovery                   *struct {
			CommandID             identity.CommandID `json:"commandID"`
			TenantID              identity.TenantID  `json:"tenantID"`
			UserID                identity.UserID    `json:"userID"`
			ActorID               identity.ActorID   `json:"actorID"`
			ActorKind             string             `json:"actorKind"`
			OperationID, RecordID string
		}
		Error string
	}
	call := func() (result, []byte, map[string]json.RawMessage) {
		t.Helper()
		response, err := identitytest.IdentitytestSessionSelfRevoke(t, ctx, input)
		if err != nil || response == nil {
			t.Fatal("real selected self-revoke did not return a native response")
		}
		var payload json.RawMessage
		var got result
		var fields map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &payload) != nil || !referenceAdminInventoryHTTPS(response, fixture.Origin+"/v1/session/revoke-one", http.MethodPost) || response.StatusCode != 200 || json.Unmarshal(payload, &got) != nil || json.Unmarshal(payload, &fields) != nil || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Authorization")) != 0 {
			t.Fatal("real selected self-revoke lost its original private native result")
		}
		request := response.Request
		if request.GetBody != nil || request.Header.Get("Origin") != fixture.Origin || request.Header.Get("X-CSRF-Token") != fixture.CSRF || len(request.Header.Values("X-CSRF-Token")) != 1 || request.Header.Get("Content-Type") != "application/json" {
			t.Fatal("real selected self-revoke changed original intent or enabled body replay")
		}
		for _, header := range []string{"Authorization", "X-API-Key", "Idempotency-Key", "X-Actor-ID", "X-Tenant-ID"} {
			if len(request.Header.Values(header)) != 0 {
				t.Fatal("real selected self-revoke added alternate authority or a retry key")
			}
		}
		cookies := request.Cookies()
		if len(cookies) != 1 || cookies[0].Name != callerCookie.Name || cookies[0].Value != callerCookie.Value {
			t.Fatal("real selected self-revoke replaced original caller custody")
		}
		for _, secret := range []string{callerCookie.Value, targetCookie.Value, fixture.CSRF} {
			if bytes.Contains(payload, []byte(secret)) {
				t.Fatal("native self-revoke result disclosed original credential custody")
			}
		}
		return got, payload, fields
	}
	committed, receipt, fields := call()
	defer clear(receipt)
	if committed.Disposition != "revoked" || committed.CommitOutcome != "committed" || committed.CommandID == "" || committed.Recovery == nil || committed.Error != "" || len(fields) != 4 {
		t.Fatal("selected genuine sibling was not confirmed revoked")
	}
	q := committed.Recovery
	if q.CommandID != committed.CommandID || string(q.TenantID) != fixture.TenantID || string(q.UserID) != fixture.UserID || q.ActorID != identity.ActorID(q.UserID) || q.ActorKind != "user" || q.OperationID != "identity.session.revoke-one" || q.RecordID != fixture.TargetID {
		t.Fatal("original self-revoke command changed native owner or target history")
	}
	if _, err := identity.ParseCommandID(string(committed.CommandID)); err != nil {
		t.Fatal("selected genuine sibling did not retain a canonical native command")
	}
	assertIsolated := func() {
		t.Helper()
		_, caller, version := read(callerCookie)
		_, target, _ := read(targetCookie)
		if !reflect.DeepEqual(callerBefore, caller) || version != callerVersion || target.Authenticated {
			t.Fatal("selected sibling revocation changed caller or left target authenticated")
		}
	}
	assertIsolated()
	// Deliberate second invocation only after confirmed commit: preserve exact
	// original ID/version/cookie/synchronizer. No uncertain request is replayed.
	repeated, repeatPayload, repeatFields := call()
	clear(repeatPayload)
	if repeated.Disposition != "already-revoked" || repeated.CommitOutcome != "none" || repeated.CommandID != "" || repeated.Recovery != nil || repeated.Error != "" || len(repeatFields) != 2 {
		t.Fatal("explicit retained repeat minted another command or lost native no-op")
	}
	assertIsolated()
	// Only the credential-free original native receipt crosses stdout, so the
	// parent can independently recover its durable command and inspect effects.
	fmt.Printf("identitytest self session revoke committed %s\n", receipt)
	t.Log("identitytest selected self session revoke and repeat verified")
}
