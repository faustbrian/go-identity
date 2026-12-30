package sessionhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/deliverytest"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func TestAccountSetEnrollmentDeliversOriginalOnceAfterAcknowledgedCommit(t *testing.T) {
	fixture := newFixture(t, session.CredentialCookie)
	browser, marker := newAccountSetCookie(t)
	spec, err := fixture.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	scope := accountSetBrowserScope()
	scope.ContainerID = browser.ContainerID
	spec.Audience, spec.Authentication.Proof.Audience = scope.Audience, scope.Audience
	admitted, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	set, err := session.NewSessionSet(session.SessionSetSpec{TenantID: scope.TenantID, Origin: scope.Origin, Audience: scope.Audience,
		ContainerID: scope.ContainerID, Version: 1, ActiveSessionID: spec.SessionID,
		Members: []session.SessionSetMember{{SessionID: spec.SessionID, UserID: spec.UserID, FamilyID: spec.FamilyID, Slot: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	synchronizer, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	sync, err := synchronizer.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	backend := &transferDebit{}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: backend, Namespace: "account-enroll-test", Key: [32]byte{1}, Now: fixture.config.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	key := accountSetBootstrapKey(t)
	original, err := session.ParseToken(fixture.wire)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := original.Digest(key, string(scope.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	confirmed := sessionhttp.AccountSetEnrollmentResult{Set: set, Session: admitted, ExpiresAt: fixture.config.Now().Add(time.Minute), Receipt: identity.CommandResult{
		Binding: identity.CommandBinding{CommandID: command, TenantID: scope.TenantID, ActorID: identity.ActorID(spec.UserID), UserID: spec.UserID,
			OperationID: "identity.session.container-enroll", RecordID: scope.ContainerID},
		Outcome: identity.CommitOutcomeCommitted, Feature: &identity.FeatureReceipt{AfterVersion: 1},
	}}
	native := confirmed
	var nativeErr error
	op, err := sessionhttp.NewAccountSetEnrollmentOperation(sessionhttp.AccountSetEnrollmentConfig{
		Network: fixture.config.Network, Origin: identityhttp.Origin(scope.Origin), Audience: scope.Audience, BootstrapKey: key,
		SessionCookie: fixture.config.Cookie, Rate: rate, Now: fixture.config.Now, MaximumDuration: time.Second,
		ReadContainer: func(context.Context, session.SessionSetScope, session.SessionSetCredential) (session.SessionSet, time.Time, error) {
			t.Fatal("first enrollment required an already persisted container")
			return session.SessionSet{}, time.Time{}, nil
		},
		Enroll: func(_ context.Context, in sessionhttp.AccountSetEnrollmentInput) (sessionhttp.AccountSetEnrollmentResult, error) {
			calls++
			got, digestErr := in.Joining.Credential.Digest(key, string(scope.TenantID))
			gotSync, syncErr := in.JoiningCSRF.Reveal()
			if backend.calls != calls || in.Scope != scope || in.Credential == (session.SessionSetCredential{}) || in.ExpectedSetVersion != 0 ||
				in.ExpectedJoiningSessionID != spec.SessionID || in.ExpectedCurrentSessionID != "" || in.Current != (session.GetRequest{}) ||
				in.Joining.TenantID != scope.TenantID || digestErr != nil || got != digest || syncErr != nil || gotSync != sync {
				t.Fatal("transport did not provide the exact original custody after IP admission")
			}
			return native, nativeErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "https://tenant.example/v1/session/container/enroll",
			strings.NewReader(`{"joiningSessionID":"session-a","expectedSetVersion":0}`))
		r.RequestURI = r.URL.RequestURI()
		r.Header.Set("Origin", scope.Origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", "browser-original-enrollment-key")
		r.Header.Set("X-CSRF-Token", sync)
		r.AddCookie(&marker)
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: fixture.wire})
		return r
	}
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		func(r *http.Request) { r.Header.Set("X-Account-Set-Caller-Slot", "1") },
		func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
	} {
		r := request()
		change(r)
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, r)
		if w.Code < 400 || w.Code >= 500 || calls != 0 || len(w.Result().Cookies()) != 0 {
			t.Fatal("invalid enrollment reached native authority or delivered custody", w.Code)
		}
	}
	serve := func() (*httptest.ResponseRecorder, map[string]any) {
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, request())
		var result map[string]any
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || strings.Contains(w.Body.String(), fixture.wire) || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("enrollment response leaked original custody or lost no-store", w.Code)
		}
		return w, result
	}
	w, result := serve()
	cookies := w.Result().Cookies()
	if w.Code != http.StatusOK || result["containerID"] != scope.ContainerID || result["sessionID"] != spec.SessionID || result["cookieSlot"] != float64(1) || result["setVersion"] != float64(1) ||
		len(cookies) != 1 || cookies[0].Name != "__Host-identity-account-slot-1" || cookies[0].Value != fixture.wire || cookies[0].Domain != "" ||
		cookies[0].Path != "/" || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("fresh committed enrollment did not deliver only the original assigned slot", w.Code)
	}
	native = sessionhttp.AccountSetEnrollmentResult{Receipt: confirmed.Receipt, Replayed: true}
	w, result = serve()
	if w.Code != http.StatusOK || len(result) != 2 || result["commandID"] != string(command) || result["commitOutcome"] != "committed" || len(w.Result().Cookies()) != 0 {
		t.Fatal("enrollment replay did not stay metadata-only", w.Code)
	}
	native = confirmed
	native.ExpiresAt = fixture.config.Now()
	w, result = serve()
	if w.Code != http.StatusServiceUnavailable || result["commitOutcome"] != "committed" || result["cookieSlot"] != nil || len(w.Result().Cookies()) != 0 {
		t.Fatal("elapsed original container lifetime allowed cookie delivery", w.Code)
	}
	native, nativeErr = sessionhttp.AccountSetEnrollmentResult{}, session.ErrSessionSetFull
	w, result = serve()
	if w.Code != http.StatusConflict || result["error"] != "account_set_full" || len(w.Result().Cookies()) != 0 {
		t.Fatal("a full account set did not preserve the non-enrolling outcome", w.Code)
	}
	// A receipt the transport cannot tie to this request, or one without a
	// defined outcome, may still describe a commit: both answer unknown, and
	// the unbound one does not echo the owner's command.
	native, nativeErr = confirmed, nil
	native.Receipt.Binding.TenantID = "tenant-b"
	w, _ = serve()
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"commitOutcome":"unknown","error":"unavailable"}`+"\n" || len(w.Result().Cookies()) != 0 {
		t.Fatal("an unbound enrollment receipt read as nothing committed or echoed its command", w.Code, w.Body.String())
	}
	native = confirmed
	native.Receipt.Outcome = identity.CommitOutcomeInvalid
	w, result = serve()
	if w.Code != http.StatusServiceUnavailable || result["commitOutcome"] != "unknown" || result["commandID"] != string(command) || result["cookieSlot"] != nil || len(w.Result().Cookies()) != 0 {
		t.Fatal("a bound enrollment receipt without an outcome read as nothing committed", w.Code, w.Body.String())
	}
	// The same composition without middleware succeeds, so the refusal below
	// is the middleware's, not the configuration's.
	if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: fixture.config.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}},
		[]identityhttp.OperationDescriptor{op}, nil); err != nil {
		t.Fatal("account-set enrollment did not compose", err)
	}
	// Account-set slot delivery takes no operation middleware: composing it
	// with any is refused, so no middleware can commit its response early
	// and strand the slot cookie. If this ever binds, the handler needs the
	// early-commit guard the other cookie bindings have.
	for _, write := range []deliverytest.Write{deliverytest.Flush, deliverytest.Stream, deliverytest.FlushError} {
		if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: fixture.config.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}},
			[]identityhttp.OperationDescriptor{op}, deliverytest.EarlyWrite("identity/session", write)); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal(write, "account-set enrollment accepted operation middleware", err)
		}
	}
}
