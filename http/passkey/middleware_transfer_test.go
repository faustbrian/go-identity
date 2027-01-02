package passkeyhttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passkey "github.com/faustbrian/go-passkey"
	webauthn "github.com/faustbrian/go-webauthn"
)

func invalidMiddleware() []identityhttp.MiddlewareDescriptor {
	return []identityhttp.MiddlewareDescriptor{{Owner: "extension", Middleware: identityhttp.Middleware{Name: "custody", Order: 1, Handler: func(next http.Handler) http.Handler { return next }}}}
}

// Every handler constructor refuses invalid middleware rather than publish a
// pipeline that would run it.
func TestHandlerConstructorsRefuseInvalidMiddleware(t *testing.T) {
	registration, _, _, _, _, _ := registrationFixture(t)
	signin, _, _, _ := signinFixture(t)
	signup, _, _, _ := signupFixture(t)
	inventory, _, _, _ := inventoryFixture(t)
	update, _, _, _, _, _ := updateFixture(t)
	deletion, _, _, _, _ := deletionFixture(t)
	sessionUpdate, _, _, _, _, _ := sessionUpdateFixture(t)
	sessionDeletion, _, _, _, _, _ := sessionDeletionFixture(t)
	sessionEnrollment, _, _, _, _ := sessionEnrollmentFixture(t)
	m := invalidMiddleware()
	for name, build := range map[string]func() (http.Handler, error){
		"registration":     func() (http.Handler, error) { return NewRegistrationOptionsHandlerWithMiddleware(registration, m) },
		"signin":           func() (http.Handler, error) { return NewSigninOptionsHandlerWithMiddleware(signin, m) },
		"signup":           func() (http.Handler, error) { return newSignupHandler(signup, m, false) },
		"inventory":        func() (http.Handler, error) { return NewListHandlerWithMiddleware(inventory, m) },
		"update":           func() (http.Handler, error) { return NewUpdateHandlerWithMiddleware(update, m) },
		"delete":           func() (http.Handler, error) { return NewDeleteHandlerWithMiddleware(deletion, m) },
		"session update":   func() (http.Handler, error) { return NewSessionUpdateHandlerWithMiddleware(sessionUpdate, m) },
		"session deletion": func() (http.Handler, error) { return NewSessionDeletionHandlerWithMiddleware(sessionDeletion, m) },
		"session enrollment": func() (http.Handler, error) {
			return NewSessionEnrollmentOptionsHandlerWithMiddleware(sessionEnrollment, m)
		},
	} {
		if h, err := build(); h != nil || err == nil {
			t.Fatal("a handler accepted invalid middleware", name)
		}
	}
}

// spentAssertion returns genuine assertion options whose reveal-once JSON
// was already transferred.
func spentAssertion(t *testing.T, now time.Time, ceremony webauthn.CeremonyContext) webauthn.AssertionOptions {
	t.Helper()
	options := protocolAssertion(t, now, ceremony)
	if err := options.TransferJSON(t.Context(), func(context.Context, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	return options
}

// Options whose reveal-once JSON was already spent are never delivered as
// fresh options.
func TestSpentOptionsAreNeverDelivered(t *testing.T) {
	const id = identity.CommandID("AAAAAAAAAAAAAAAAAAAABA")
	user := webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}
	t.Run("session update", func(t *testing.T) {
		c, owner, _, _, cookie, csrf := sessionUpdateFixture(t)
		now := c.Now()
		c.Now = func() time.Time { return now }
		owner.optionsResult = &passkey.KeyedAssertionOptionsResult{CommandID: id, Receipt: sessionUpdateOptionsReceipt(t, id), Options: spentAssertion(t, now, user)}
		h, err := NewSessionUpdateHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, updateRequest(sessionUpdateOptionsWire, cookie, csrf))
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), `"options"`) || !strings.Contains(w.Body.String(), `"commitOutcome":"committed"`) {
			t.Fatal("spent session update options were delivered", w.Code, w.Body.String())
		}
	})
	t.Run("session deletion", func(t *testing.T) {
		c, owner, _, _, cookie, csrf := sessionDeletionFixture(t)
		now := c.Now()
		c.Now = func() time.Time { return now }
		out := sessionDeletionObservation(t, identity.CommitOutcomeCommitted, true)
		owner.err = nil
		owner.optionsResult = passkey.KeyedAssertionOptionsResult{CommandID: out.CommandID, Receipt: out.Receipt}
		owner.optionsResult.Options = deletionProtocolOptions(t, now)
		if err := owner.optionsResult.Options.TransferJSON(t.Context(), func(context.Context, []byte) error { return nil }); err != nil {
			t.Fatal(err)
		}
		h, err := NewSessionDeletionHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, deletionRequest(sessionDeletionOptionsWire, cookie, csrf))
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), `"options"`) || !strings.Contains(w.Body.String(), `"commitOutcome":"committed"`) {
			t.Fatal("spent session deletion options were delivered", w.Code, w.Body.String())
		}
	})
	t.Run("registration", func(t *testing.T) {
		c, owner, _, cookie, device, csrf := scriptedRegistrationFixture(t)
		now := c.Now()
		c.Now = func() time.Time { return now }
		options := protocolRegistration(t, now, webauthn.CeremonyContext{CommandID: "AAAAAAAAAAAAAAAAAAAAAw", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}, false)
		spend(t, options.TransferJSON)
		owner.options = &passkey.KeyedRegistrationOptionsResult{CommandID: "AAAAAAAAAAAAAAAAAAAAAw", Receipt: registrationOptionsReceipt(t), Options: options}
		h, err := NewRegistrationOptionsHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, registrationRequest("register-options", registrationOptionsWire, cookie, device, csrf))
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), `"options"`) || !strings.Contains(w.Body.String(), `"commitOutcome":"committed"`) {
			t.Fatal("spent registration options were delivered", w.Code, w.Body.String())
		}
	})
	t.Run("signin", func(t *testing.T) {
		c, owner, flow, device := scriptedSigninFixture(t)
		now := c.Now()
		c.Now = func() time.Time { return now }
		options := protocolAssertion(t, now, webauthn.CeremonyContext{CommandID: "AAAAAAAAAAAAAAAAAAAAAw", TenantID: "tenant-a", AnonymousFlowID: "AAAAAAAAAAAAAAAAAAAAAQ", ActorID: "service-a", CorrelationID: "original"})
		spend(t, options.TransferJSON)
		owner.options = &passkey.KeyedAssertionOptionsResult{CommandID: "AAAAAAAAAAAAAAAAAAAAAw", Receipt: signinOptionsReceipt(t), Options: options}
		h, err := NewSigninOptionsHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signinRequest("signin-options", signinIdentifiedWire, flow, device))
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), `"options"`) || !strings.Contains(w.Body.String(), `"commitOutcome":"committed"`) {
			t.Fatal("spent signin options were delivered", w.Code, w.Body.String())
		}
	})
	t.Run("signup", func(t *testing.T) {
		c, denied, flow, device := signupFixture(t)
		now := c.Now()
		c.Now = func() time.Time { return now }
		options := protocolRegistration(t, now, webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "new-user", ActorID: "service-a", CorrelationID: "original"}, true)
		spend(t, options.TransferJSON)
		owner := &scriptedSignup{deniedSignup: *denied, options: &passkey.KeyedRegistrationOptionsResult{CommandID: id, Receipt: signupOptionsReceipt(t, id), Options: options}}
		c.Service = owner
		h, err := newSignupHandler(c, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signupRequest("register-options", signupOptionsWire, flow, device))
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), `"options"`) || !strings.Contains(w.Body.String(), `"commitOutcome":"committed"`) {
			t.Fatal("spent signup options were delivered", w.Code, w.Body.String())
		}
	})
	t.Run("session enrollment", func(t *testing.T) {
		c, owner, _, cookie, csrf := sessionEnrollmentFixture(t)
		now := c.Now()
		c.Now = func() time.Time { return now }
		owner.err = nil
		options := protocolAssertion(t, now, webauthn.CeremonyContext{CommandID: "AAAAAAAAAAAAAAAAAAAAAw", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"})
		spend(t, options.TransferJSON)
		owner.assertionResult = passkey.KeyedAssertionOptionsResult{CommandID: "AAAAAAAAAAAAAAAAAAAAAw", Receipt: enrollmentObservation(t, 0, identity.CommitOutcomeCommitted), Options: options}
		h, err := NewSessionEnrollmentOptionsHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, enrollmentRequest("register-options", enrollmentAssertionWire, cookie, csrf))
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), `"options"`) || !strings.Contains(w.Body.String(), `"commitOutcome":"committed"`) {
			t.Fatal("spent enrollment options were delivered", w.Code, w.Body.String())
		}
	})
}

// spend transfers reveal-once options JSON so any later transfer fails.
func spend(t *testing.T, transfer func(context.Context, func(context.Context, []byte) error) error) {
	t.Helper()
	if err := transfer(t.Context(), func(context.Context, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
