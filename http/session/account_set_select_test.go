package sessionhttp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func TestAccountSetSelectHTTPKeepsOriginalCallerAndTargetSeparate(t *testing.T) {
	fixture := newFixture(t, session.CredentialCookie)
	browser, container := newAccountSetCookie(t)
	scope := accountSetBrowserScope()
	scope.ContainerID = browser.ContainerID
	// Start after a successful switch. A retry must still use caller slot 1,
	// not take its caller from the changed active pointer (slot 2).
	set, err := session.NewSessionSet(session.SessionSetSpec{TenantID: scope.TenantID, Origin: scope.Origin, Audience: scope.Audience, ContainerID: scope.ContainerID,
		Version: 3, ActiveSessionID: "target-session", Members: []session.SessionSetMember{
			{SessionID: "caller-session", FamilyID: "caller-family", UserID: "caller-user", Slot: 1},
			{SessionID: "target-session", FamilyID: "target-family", UserID: "target-user", Slot: 2},
		}})
	if err != nil {
		t.Fatal(err)
	}
	sample := func() (string, string) {
		t.Helper()
		cookie, err := session.NewToken(32)
		if err != nil {
			t.Fatal(err)
		}
		csrf, err := session.NewCSRFToken()
		if err != nil {
			t.Fatal(err)
		}
		wire, err := cookie.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		sync, err := csrf.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		return wire, sync
	}
	callerCookie, callerCSRF := sample()
	targetCookie, targetCSRF := sample()
	key := accountSetBootstrapKey(t)
	wireDigest := func(wire string) session.TokenDigest {
		t.Helper()
		original, err := session.ParseToken(wire)
		if err != nil {
			t.Fatal(err)
		}
		out, err := original.Digest(key, string(scope.TenantID))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	wantCaller, wantTarget := wireDigest(callerCookie), wireDigest(targetCookie)
	backend := &transferDebit{}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: backend, Namespace: "account-set-test", Key: [32]byte{1}, Now: fixture.config.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	var reads, selects int
	var nativeResult sessionhttp.AccountSetSelectionResult
	nativeErr := session.ErrSessionSetConflict
	op, err := sessionhttp.NewAccountSetSelectionOperation(sessionhttp.AccountSetSelectionConfig{
		Network: fixture.config.Network, Origin: identityhttp.Origin(scope.Origin), Audience: scope.Audience,
		BootstrapKey: accountSetBootstrapKey(t), Rate: rate, Now: fixture.config.Now, MaximumDuration: time.Second,
		ReadContainer: func(_ context.Context, gotScope session.SessionSetScope, got session.SessionSetCredential) (session.SessionSet, time.Time, error) {
			reads++
			if gotScope != scope || got == (session.SessionSetCredential{}) || backend.calls != reads {
				t.Fatal("first authority read bypassed trusted scope or ingress admission")
			}
			return set, fixture.config.Now().Add(time.Minute), nil
		},
		SelectActive: func(_ context.Context, in sessionhttp.AccountSetSelectionInput) (sessionhttp.AccountSetSelectionResult, error) {
			selects++
			gotCaller, callerErr := in.Current.Credential.Digest(key, string(scope.TenantID))
			gotTarget, targetErr := in.Target.Credential.Digest(key, string(scope.TenantID))
			gotCallerCSRF, callerSyncErr := in.CurrentCSRF.Reveal()
			gotTargetCSRF, targetSyncErr := in.TargetCSRF.Reveal()
			if in.Scope != scope || in.Selection.ExpectedSetVersion != 2 || in.Selection.TargetSessionID != "target-session" ||
				in.ExpectedCurrentSessionID != "caller-session" || in.Current.TenantID != scope.TenantID || in.Target.TenantID != scope.TenantID ||
				callerErr != nil || targetErr != nil || gotCaller != wantCaller || gotTarget != wantTarget ||
				callerSyncErr != nil || targetSyncErr != nil || gotCallerCSRF != callerCSRF || gotTargetCSRF != targetCSRF {
				t.Fatal("native command lost the original caller or target")
			}
			return nativeResult, nativeErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func() *http.Request {
		body := fmt.Sprintf(`{"containerID":%q,"targetSessionID":"target-session","expectedSetVersion":2}`, scope.ContainerID)
		r := httptest.NewRequest(http.MethodPost, "https://tenant.example/v1/session/select-active", strings.NewReader(body))
		r.RequestURI = r.URL.RequestURI()
		r.Header.Set("Origin", scope.Origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", "browser-original-request-key")
		r.Header.Set("X-Account-Set-Caller-Slot", "1")
		r.Header.Set("X-CSRF-Token", callerCSRF)
		r.Header.Set("X-Account-Set-Target-CSRF", targetCSRF)
		r.AddCookie(&container)
		r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-1", Value: callerCookie})
		r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: targetCookie})
		return r
	}
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("X-Account-Set-Caller-Slot") },
		func(r *http.Request) { r.Header.Add("X-Account-Set-Target-CSRF", targetCSRF) },
		func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("a", 15)) },
		func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("a", 129)) },
	} {
		r := request()
		change(r)
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, r)
		if w.Code < 400 || w.Code >= 500 || reads != 0 || selects != 0 || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("invalid selection envelope reached authority", w.Code)
		}
	}
	w := httptest.NewRecorder()
	op.Handler.ServeHTTP(w, request())
	if w.Code != http.StatusConflict || reads != 1 || selects != 1 || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("native selection outcome was not preserved", w.Code)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	original, err := fixture.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	original.SessionID, original.FamilyID, original.UserID, original.Audience = "target-session", "target-family", "target-user", scope.Audience
	original.Authentication.Proof.Subject, original.Authentication.Proof.Audience = "target-user", scope.Audience
	target, err := session.NewSession(original)
	if err != nil {
		t.Fatal(err)
	}
	nativeErr = nil
	nativeResult = sessionhttp.AccountSetSelectionResult{Set: set, Session: target, ExpiresAt: fixture.config.Now().Add(time.Minute), Receipt: identity.CommandResult{
		Binding: identity.CommandBinding{CommandID: command, TenantID: scope.TenantID, ActorID: "caller-user", UserID: "target-user", OperationID: "identity.session.select-active", RecordID: scope.ContainerID},
		Outcome: identity.CommitOutcomeCommitted, Feature: &identity.FeatureReceipt{BeforeVersion: 2, AfterVersion: 3},
	}}
	assertResponse := func(wantVersion bool) {
		t.Helper()
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, request())
		var body map[string]any
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["commandID"] != string(command) || body["commitOutcome"] != "committed" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("committed selection result violated its response contract", w.Code)
		}
		if wantVersion {
			if len(body) != 5 || body["sessionID"] != "target-session" || body["setVersion"] != float64(3) || body["cookieSlot"] != float64(2) {
				t.Fatal("newly acknowledged selection returned the wrong original session or slot")
			}
		} else if len(body) != 2 {
			t.Fatal("retry exposed current or historical session material")
		}
	}
	assertResponse(true)
	nativeResult = sessionhttp.AccountSetSelectionResult{Receipt: nativeResult.Receipt, Replayed: true}
	assertResponse(false)
}
