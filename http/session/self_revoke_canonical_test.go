package sessionhttp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type canonicalSelfRevokeOwner struct {
	base              selfRevokeOwner
	input             sessionhttp.SelfRevokeInput
	event             identity.LifecycleEventID
	repeatedEvent     identity.LifecycleEventID
	repeatedError     error
	calls             int
	denyBeforeAdmit   bool
	repeatAdmission   bool
	suppressAdmission bool
}

func (s *canonicalSelfRevokeOwner) RevokeCanonicalWithAdmission(ctx context.Context, in sessionhttp.SelfRevokeInput, admit sessionhttp.CanonicalSelfRevokeAdmission) (sessionhttp.SelfRevokeResult, error) {
	s.calls++
	s.input = in
	if s.denyBeforeAdmit {
		return sessionhttp.SelfRevokeResult{}, session.ErrUnauthenticated
	}
	if s.suppressAdmission {
		return sessionhttp.SelfRevokeResult{AlreadyRevoked: true}, nil
	}
	event, err := admit(ctx, "user-a")
	if err != nil {
		return sessionhttp.SelfRevokeResult{}, err
	}
	s.event = event
	if s.repeatAdmission {
		// Even a consumer ignoring this error must not turn a second subject
		// admission into another event identity or an HTTP success.
		s.repeatedEvent, s.repeatedError = admit(ctx, "user-a")
	}
	return s.base.RevokeWithAdmission(ctx, in, func(context.Context, identity.UserID) error { return nil })
}

func canonicalSelfRevokeFixture(t *testing.T, owner *canonicalSelfRevokeOwner, rate *selfRevokeRate) http.Handler {
	t.Helper()
	_, _, c := adminStatusFixture(t)
	op, err := sessionhttp.NewCanonicalSelfRevokeOperation(sessionhttp.SelfRevokeConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, OriginalCookieName: c.OriginalCookieName, Rate: rate, MaximumDuration: c.MaximumDuration}, owner)
	if err != nil {
		t.Fatal(err)
	}
	return op.Handler
}

func TestCanonicalSelfRevokeAdmitsOriginalInputAndOneDistinctEvent(t *testing.T) {
	owner, rate := &canonicalSelfRevokeOwner{}, &selfRevokeRate{}
	handler := canonicalSelfRevokeFixture(t, owner, rate)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, selfRevokeRequest())
	if w.Code != http.StatusOK || owner.calls != 1 || rate.ip != 1 || rate.subject != 1 {
		t.Fatal("selected invocation lost original admission", w.Code)
	}
	if _, err := identity.ParseLifecycleEventID(string(owner.event)); err != nil || string(owner.event) == string(owner.input.CommandID) {
		t.Fatal("selected owner did not receive distinct original event identity")
	}
	if owner.input.SessionID != "session-b" || owner.input.ExpectedVersion != 1 || owner.input.Credential.Kind() != session.CredentialCookie || !reflect.DeepEqual(owner.input, owner.base.input) {
		t.Fatal("original request custody changed across selected port")
	}
	if strings.Contains(w.Body.String(), string(owner.event)) || len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("selected profile changed private transport or disclosed event custody")
	}
	var response map[string]json.RawMessage
	if json.Unmarshal(w.Body.Bytes(), &response) != nil || response["eventID"] != nil || string(response["disposition"]) != `"revoked"` {
		t.Fatal("selected profile changed existing response shape")
	}
}

func TestCanonicalSelfRevokeDenialAndRepeatedAdmissionCannotMintAnotherEvent(t *testing.T) {
	for _, test := range []struct {
		name   string
		owner  canonicalSelfRevokeOwner
		rate   selfRevokeRate
		status int
		event  bool
	}{
		{"IP denial", canonicalSelfRevokeOwner{}, selfRevokeRate{denyIP: true}, 429, false},
		{"original caller denial", canonicalSelfRevokeOwner{denyBeforeAdmit: true}, selfRevokeRate{}, 401, false},
		{"subject denial", canonicalSelfRevokeOwner{}, selfRevokeRate{denySubject: true}, 429, false},
		{"missing admission", canonicalSelfRevokeOwner{suppressAdmission: true}, selfRevokeRate{}, 503, false},
		{"repeated admission", canonicalSelfRevokeOwner{repeatAdmission: true}, selfRevokeRate{}, 503, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner, rate := test.owner, test.rate
			handler := canonicalSelfRevokeFixture(t, &owner, &rate)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, selfRevokeRequest())
			if w.Code != test.status || (owner.event != "") != test.event || owner.repeatedEvent != "" {
				t.Fatal("denied/repeated invocation gained event custody or success", w.Code)
			}
			if test.owner.repeatAdmission && owner.repeatedError == nil {
				t.Fatal("repeated admission was not rejected")
			}
		})
	}
}

func TestCanonicalSelfRevokeUnknownPreservesOriginalCommandWithoutRetry(t *testing.T) {
	owner, rate := &canonicalSelfRevokeOwner{base: selfRevokeOwner{fail: true}}, &selfRevokeRate{}
	w := httptest.NewRecorder()
	canonicalSelfRevokeFixture(t, owner, rate).ServeHTTP(w, selfRevokeRequest())
	var response struct {
		CommandID     identity.CommandID           `json:"commandID"`
		CommitOutcome string                       `json:"commitOutcome"`
		Recovery      *sessionhttp.SignOutRecovery `json:"recovery"`
	}
	if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &response) != nil || owner.calls != 1 || owner.event == "" || response.CommandID != owner.input.CommandID || response.CommitOutcome != "unknown" || response.Recovery == nil || response.Recovery.CommandID != owner.input.CommandID {
		t.Fatal("ambiguous selected operation retried or lost original custody")
	}
}

func TestCanonicalSelfRevokeKeepsLegacyWireAndRejectsCompetingOwners(t *testing.T) {
	_, _, c := adminStatusFixture(t)
	config := sessionhttp.SelfRevokeConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, OriginalCookieName: c.OriginalCookieName, Rate: &selfRevokeRate{}, MaximumDuration: c.MaximumDuration}
	if _, err := sessionhttp.NewCanonicalSelfRevokeOperation(config, nil); err == nil {
		t.Fatal("missing selected owner accepted")
	}
	var absent *canonicalSelfRevokeOwner
	if _, err := sessionhttp.NewCanonicalSelfRevokeOperation(config, absent); err == nil {
		t.Fatal("typed nil selected owner accepted")
	}
	config.Native = &selfRevokeOwner{}
	if _, err := sessionhttp.NewCanonicalSelfRevokeOperation(config, &canonicalSelfRevokeOwner{}); err == nil {
		t.Fatal("competing legacy owner accepted by selected constructor")
	}
	for _, selected := range []bool{false, true} {
		t.Run(fmt.Sprint(selected), func(t *testing.T) {
			legacy, canonical, rate := &selfRevokeOwner{}, &canonicalSelfRevokeOwner{}, &selfRevokeRate{}
			var handler http.Handler
			if selected {
				handler = canonicalSelfRevokeFixture(t, canonical, rate)
			} else {
				handler = selfRevokeFixture(t, legacy, rate)
			}
			r := adminSessionRevokeRequest(`{"sessionID":"session-b","expectedVersion":"1","eventID":"AgICAgICAgICAgICAgICAg"}`)
			r.URL.Path = "/v1/session/revoke-one"
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != 400 || legacy.calls != 0 || canonical.calls != 0 || rate.ip != 0 {
				t.Fatal("wire input acquired event/command identity control", w.Code)
			}
		})
	}
}
