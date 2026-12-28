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

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/deliverytest"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func TestAccountSetRebindUsesFreshOriginalCustodyAndDeadline(t *testing.T) {
	fixture := newFixture(t, session.CredentialCookie)
	browser, marker := newAccountSetCookie(t)
	scope := accountSetBrowserScope()
	scope.ContainerID = browser.ContainerID
	spec, err := fixture.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Audience, spec.Authentication.Proof.Audience = scope.Audience, scope.Audience
	original, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	set, err := session.NewSessionSet(session.SessionSetSpec{TenantID: scope.TenantID, Origin: scope.Origin, Audience: scope.Audience,
		ContainerID: scope.ContainerID, Version: 2, ActiveSessionID: "another-session", Members: []session.SessionSetMember{
			{SessionID: spec.SessionID, UserID: spec.UserID, FamilyID: spec.FamilyID, Slot: 1},
			{SessionID: "another-session", UserID: "another-user", FamilyID: "another-family", Slot: 2},
		}})
	if err != nil {
		t.Fatal(err)
	}
	newSynchronizer := func() string {
		t.Helper()
		value, err := session.NewCSRFToken()
		if err != nil {
			t.Fatal(err)
		}
		wire, err := value.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	sync, otherSync := newSynchronizer(), newSynchronizer()
	key := accountSetBootstrapKey(t)
	token, err := session.ParseToken(fixture.wire)
	if err != nil {
		t.Fatal(err)
	}
	wantDigest, err := token.Digest(key, string(scope.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	backend := &transferDebit{}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: backend, Namespace: "account-rebind-test", Key: [32]byte{1}, Now: fixture.config.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	now := fixture.config.Now()
	cutoff := now.Add(time.Second)
	good := sessionhttp.AccountSetRebindResult{Set: set, Session: original, Slot: 1, ExpiresAt: now.Add(time.Minute), AdmissionExpiresAt: cutoff}
	native := good
	var reads, lastReadDebit int
	var expirySample, subjectSamples int
	op, err := sessionhttp.NewAccountSetRebindOperation(sessionhttp.AccountSetRebindConfig{
		Network: fixture.config.Network, Origin: identityhttp.Origin(scope.Origin), Audience: scope.Audience, BootstrapKey: key,
		SessionCookie: fixture.config.Cookie, Rate: rate, MaximumDuration: time.Second,
		Now: func() time.Time {
			if expirySample != 0 && backend.calls > lastReadDebit {
				subjectSamples++
				if subjectSamples >= expirySample {
					return cutoff
				}
			}
			return now
		},
		ReadMember: func(_ context.Context, in sessionhttp.AccountSetRebindInput) (sessionhttp.AccountSetRebindResult, error) {
			reads++
			lastReadDebit = backend.calls
			digest, digestErr := in.Original.Credential.Digest(key, string(scope.TenantID))
			actualSync, syncErr := in.CSRF.Reveal()
			if in.Scope != scope || in.Credential == (session.SessionSetCredential{}) || in.SessionID != spec.SessionID || in.Original.TenantID != scope.TenantID ||
				digestErr != nil || digest != wantDigest || syncErr != nil {
				t.Fatal("rebind did not forward exact original custody")
			}
			if actualSync != sync {
				return sessionhttp.AccountSetRebindResult{}, session.ErrSessionSetForbidden
			}
			return native, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(csrf string, ordinary bool) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "https://tenant.example/v1/session/container/rebind", strings.NewReader(`{"sessionID":"session-a"}`))
		r.RequestURI = r.URL.RequestURI()
		r.Header.Set("Origin", scope.Origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf)
		r.AddCookie(&marker)
		if ordinary {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: fixture.wire})
		}
		return r
	}
	serve := func(r *http.Request) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, r)
		var result map[string]any
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || strings.Contains(w.Body.String(), fixture.wire) ||
			w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("rebind leaked original custody or lost no-store", w.Code)
		}
		return w, result
	}
	keyed := request(sync, true)
	keyed.Header.Set("Idempotency-Key", "browser-enrollment-receipt-key")
	if w, _ := serve(keyed); w.Code != http.StatusBadRequest || reads != 0 || backend.calls != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatal("an enrollment command key entered the rebind path", w.Code)
	}
	missing := request(sync, false)
	missing.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: fixture.wire})
	if w, _ := serve(missing); w.Code != http.StatusForbidden || reads != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatal("the selected slot substituted for the ordinary original", w.Code)
	}
	if w, _ := serve(request(otherSync, true)); w.Code != http.StatusForbidden || reads != 1 || backend.calls != 1 || len(w.Result().Cookies()) != 0 {
		t.Fatal("another synchronizer reached subject admission or delivered a cookie", w.Code)
	}
	w, result := serve(request(sync, true))
	cookies := w.Result().Cookies()
	if w.Code != http.StatusOK || len(result) != 4 || reads != 2 || backend.calls != 3 || result["cookieSlot"] != float64(1) ||
		result["containerID"] != scope.ContainerID || result["sessionID"] != spec.SessionID || result["setVersion"] != float64(2) ||
		len(cookies) != 1 || cookies[0].Name != "__Host-identity-account-slot-1" || cookies[0].Value != fixture.wire ||
		!cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Path != "/" || cookies[0].Domain != "" || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("fresh custody did not recover only its own original slot", w.Code)
	}
	expirySample = 1
	if w, _ := serve(request(sync, true)); w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 || backend.calls != 5 {
		t.Fatal("rebind renewed an original admission that expired during subject admission", w.Code)
	}
	expirySample, subjectSamples = 2, 0
	if w, result := serve(request(sync, true)); w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 || len(result) != 1 || backend.calls != 7 {
		t.Fatal("rebind committed a cookie or routing metadata after the original admission expired", w.Code)
	}
	// The same composition without middleware succeeds, so the refusal below
	// is the middleware's, not the configuration's.
	if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: fixture.config.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}},
		[]identityhttp.OperationDescriptor{op}, nil); err != nil {
		t.Fatal("account-set rebind did not compose", err)
	}
	// Rebind shares the slot delivery that takes no operation middleware, so
	// no middleware can commit its response early and strand the slot cookie.
	for _, write := range []deliverytest.Write{deliverytest.Flush, deliverytest.Stream, deliverytest.FlushError} {
		if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: fixture.config.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}},
			[]identityhttp.OperationDescriptor{op}, deliverytest.EarlyWrite("identity/session", write)); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal(write, "account-set rebind accepted operation middleware", err)
		}
	}
}
