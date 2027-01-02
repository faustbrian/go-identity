package passkeyhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	passkey "github.com/faustbrian/go-passkey"
	webauthn "github.com/faustbrian/go-webauthn"
)

// scriptedRegistration is a native boundary double whose every answer a row
// chooses; a nil answer keeps the denying default.
type scriptedRegistration struct {
	deniedEnrollment
	proofErr    error
	options     *passkey.KeyedRegistrationOptionsResult
	optionsErr  error
	source      *passkey.CeremonyRateSource
	register    *webauthn.VerifiedRegistration
	registerErr error
}

func (s *scriptedRegistration) Reauthentication(ctx context.Context, id auth.ProofID) (auth.SignedReauthenticationRecord, error) {
	if s.proofErr != nil {
		s.proofReads++
		return auth.SignedReauthenticationRecord{}, s.proofErr
	}
	return s.deniedEnrollment.Reauthentication(ctx, id)
}

func (s *scriptedRegistration) KeyedRegistrationOptions(ctx context.Context, r passkey.KeyedRegistrationOptionsRequest) (passkey.KeyedRegistrationOptionsResult, error) {
	if s.options == nil && s.optionsErr == nil {
		return s.deniedEnrollment.KeyedRegistrationOptions(ctx, r)
	}
	s.deniedEnrollment.options++
	s.last = r
	if s.options == nil {
		return passkey.KeyedRegistrationOptionsResult{}, s.optionsErr
	}
	return *s.options, s.optionsErr
}

func (s *scriptedRegistration) RegistrationRateSource(ctx context.Context, r passkey.RegistrationCeremonyRateRequest) (passkey.CeremonyRateSource, error) {
	if s.source == nil {
		return s.deniedEnrollment.RegistrationRateSource(ctx, r)
	}
	s.sources++
	return *s.source, nil
}

func (s *scriptedRegistration) Register(ctx context.Context, r passkey.RegistrationCompletion) (webauthn.VerifiedRegistration, error) {
	if s.register == nil && s.registerErr == nil {
		return s.deniedEnrollment.Register(ctx, r)
	}
	s.completions++
	if s.register == nil {
		return webauthn.VerifiedRegistration{}, s.registerErr
	}
	return *s.register, s.registerErr
}

func scriptedRegistrationFixture(t *testing.T) (RegistrationConfig, *scriptedRegistration, *observedSession, *http.Cookie, *http.Cookie, string) {
	t.Helper()
	c, denied, reader, cookie, device, csrf := registrationFixture(t)
	owner := &scriptedRegistration{deniedEnrollment: *denied}
	c.Proofs, c.Service = owner, owner
	return c, owner, reader, cookie, device, csrf
}

func registrationOptionsReceipt(t *testing.T) identity.CommandResult {
	t.Helper()
	op := identity.FeatureOperation{Owner: "passkey", OperationID: "identity.passkey.register-options", SchemaID: "identity.passkey.register-options.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	receipt := identity.CommandResult{Binding: identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAw", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, PolicyID: "policy-a", PolicyVersion: 9, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "correlation-a", RecordID: "AAAAAAAAAAAAAAAAAAAAAw"}, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "options-audit", Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: 0, AfterVersion: 1}}
	if err := receipt.Validate(); err != nil {
		t.Fatal("invalid receipt fixture", err)
	}
	return receipt
}

const registrationOptionsWire = `{"proofID":"AAAAAAAAAAAAAAAAAAAAAQ"}`

// Each request-side refusal stops before native options: a foreign body mode,
// missing or malformed custody, an unauthenticated session and every proof
// that is not this session's original registration proof.
func TestRegistrationOptionsRefusesEveryForeignRequest(t *testing.T) {
	for name, tc := range map[string]struct {
		body   string
		mutate func(*http.Request, *scriptedRegistration, *observedSession)
		status int
	}{
		"session enrollment body": {`{"mode":"session","phase":"assertion"}`, nil, 400},
		"no session cookie": {registrationOptionsWire, func(r *http.Request, _ *scriptedRegistration, _ *observedSession) {
			r.Header.Del("Cookie")
		}, 400},
		"malformed session token": {registrationOptionsWire, func(r *http.Request, _ *scriptedRegistration, _ *observedSession) {
			r.Header.Set("Cookie", "__Host-identity_session=short; "+deviceCookieHeader(r))
		}, 400},
		"no device cookie": {registrationOptionsWire, func(r *http.Request, _ *scriptedRegistration, _ *observedSession) {
			r.Header.Set("Cookie", sessionCookieHeader(r))
		}, 400},
		"inactive session": {registrationOptionsWire, func(_ *http.Request, _ *scriptedRegistration, o *observedSession) {
			o.observation.Active = false
		}, 401},
		"proof unavailable": {registrationOptionsWire, func(_ *http.Request, s *scriptedRegistration, _ *observedSession) {
			s.proofErr = errors.New("synthetic")
		}, 503},
		"proof invalid": {registrationOptionsWire, func(_ *http.Request, s *scriptedRegistration, _ *observedSession) {
			s.proofErr = auth.ErrInvalidProof
		}, 403},
		"proof other tenant":  {registrationOptionsWire, func(_ *http.Request, s *scriptedRegistration, _ *observedSession) { s.proof.Proof.Tenant = "tenant-b" }, 403},
		"proof other subject": {registrationOptionsWire, func(_ *http.Request, s *scriptedRegistration, _ *observedSession) { s.proof.Proof.Subject = "user-b" }, 403},
		"proof other session": {registrationOptionsWire, func(_ *http.Request, s *scriptedRegistration, _ *observedSession) { s.proof.SessionID = "session-b" }, 403},
		"proof other version": {registrationOptionsWire, func(_ *http.Request, s *scriptedRegistration, _ *observedSession) { s.proof.SessionVersion = 2 }, 403},
		"proof other action": {registrationOptionsWire, func(_ *http.Request, s *scriptedRegistration, _ *observedSession) {
			s.proof.Action = "identity.passkey.register-verify"
		}, 403},
		"proof other purpose": {registrationOptionsWire, func(_ *http.Request, s *scriptedRegistration, _ *observedSession) {
			s.proof.Proof.Purpose = "session-issue"
		}, 403},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, reader, cookie, device, csrf := scriptedRegistrationFixture(t)
			h, err := NewRegistrationOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			r := registrationRequest("register-options", tc.body, cookie, device, csrf)
			if tc.mutate != nil {
				tc.mutate(r, owner, reader)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || owner.deniedEnrollment.options != 0 || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("a foreign registration request reached native options", w.Code, owner.deniedEnrollment.options, w.Body.String())
			}
		})
	}
}

// Native options are delivered only for this user's committed original
// command; every other receipt, a native refusal, or undeliverable options is
// refused without exposing options.
func TestRegistrationOptionsDeliversOnlyTheOriginalReceipt(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*passkey.KeyedRegistrationOptionsResult)
		err    error
		status int
	}{
		"replayed original":   {nil, nil, 200},
		"native denial":       {nil, identity.ForbiddenError{}, 403},
		"native unavailable":  {nil, errors.New("synthetic"), 503},
		"uncommitted receipt": {func(o *passkey.KeyedRegistrationOptionsResult) { o.Receipt.Outcome = identity.CommitOutcomeUnknown }, nil, 503},
		"invalid receipt":     {func(o *passkey.KeyedRegistrationOptionsResult) { o.Receipt.Binding.CommandID = "" }, nil, 503},
		"other command":       {func(o *passkey.KeyedRegistrationOptionsResult) { o.CommandID = "AAAAAAAAAAAAAAAAAAAABA" }, nil, 503},
		"other tenant":        {func(o *passkey.KeyedRegistrationOptionsResult) { o.Receipt.Binding.TenantID = "tenant-b" }, nil, 503},
		"other user": {func(o *passkey.KeyedRegistrationOptionsResult) {
			o.Receipt.Binding.UserID, o.Receipt.Binding.ActorID = "user-b", "user-b"
		}, nil, 503},
		"other actor": {func(o *passkey.KeyedRegistrationOptionsResult) { o.Receipt.Binding.ActorID = "user-b" }, nil, 503},
		"service actor": {func(o *passkey.KeyedRegistrationOptionsResult) {
			o.Receipt.Binding.ActorKind = authorization.SubjectServiceAccount
		}, nil, 503},
		"other operation": {func(o *passkey.KeyedRegistrationOptionsResult) {
			o.Receipt.Binding.OperationID = "identity.passkey.register-verify"
		}, nil, 503},
		"fresh without ceremony": {func(o *passkey.KeyedRegistrationOptionsResult) { o.Replayed = false }, nil, 503},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, cookie, device, csrf := scriptedRegistrationFixture(t)
			receipt := registrationOptionsReceipt(t)
			out := passkey.KeyedRegistrationOptionsResult{CommandID: receipt.Binding.CommandID, Receipt: receipt, Replayed: true}
			if tc.mutate != nil {
				tc.mutate(&out)
			}
			owner.options, owner.optionsErr = &out, tc.err
			if tc.err != nil {
				owner.options = nil
			}
			h, err := NewRegistrationOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, registrationRequest("register-options", registrationOptionsWire, cookie, device, csrf))
			if w.Code != tc.status || owner.deniedEnrollment.options != 1 {
				t.Fatal("registration options delivered the wrong outcome", w.Code, w.Body.String())
			}
			var response optionsResponse
			if tc.status == 200 && (json.Unmarshal(w.Body.Bytes(), &response) != nil || response.CommandID != receipt.Binding.CommandID || !response.Replayed || response.CommitOutcome != "committed" || len(response.Options) != 0) {
				t.Fatal("the original replay was not delivered exactly", w.Body.String())
			}
			if tc.status != 200 && strings.Contains(w.Body.String(), "options") {
				t.Fatal("a refused receipt exposed options", w.Body.String())
			}
		})
	}
}

func sessionCookieHeader(r *http.Request) string {
	c, _ := r.Cookie("__Host-identity_session")
	return c.String()
}

func deviceCookieHeader(r *http.Request) string {
	c, _ := r.Cookie("__Host-identity_device")
	return c.String()
}

const registrationVerifyWire = `{"proofID":"AAAAAAAAAAAAAAAAAAAABA","commandID":"AAAAAAAAAAAAAAAAAAAAAg","ceremonyID":"AAAAAAAAAAAAAAAAAAAAAw","response":{}}`

// Registration completion reaches native mutation only with this user's own
// five-minute ceremony source, and delivers nothing the native owner did not
// verify for this exact command.
func TestRegistrationVerifyRefusesEveryForeignSourceAndResult(t *testing.T) {
	original := passkey.CeremonyRateSource{CeremonyID: "AAAAAAAAAAAAAAAAAAAAAw", Kind: passkey.RateSourceUser, UserID: "user-a", Lifetime: 5 * time.Minute}
	for name, tc := range map[string]struct {
		source      func(*passkey.CeremonyRateSource)
		registerErr error
		status      int
		completions int
	}{
		"other ceremony":    {func(s *passkey.CeremonyRateSource) { s.CeremonyID = "AAAAAAAAAAAAAAAAAAAABA" }, nil, 503, 0},
		"anonymous source":  {func(s *passkey.CeremonyRateSource) { s.Kind = passkey.RateSourceAnonymousFlow }, nil, 503, 0},
		"other user":        {func(s *passkey.CeremonyRateSource) { s.UserID = "user-b" }, nil, 503, 0},
		"identifier":        {func(s *passkey.CeremonyRateSource) { s.Identifier = "person@example.test" }, nil, 503, 0},
		"anonymous flow":    {func(s *passkey.CeremonyRateSource) { s.AnonymousFlowID = "flow" }, nil, 503, 0},
		"other lifetime":    {func(s *passkey.CeremonyRateSource) { s.Lifetime = time.Minute }, nil, 503, 0},
		"native denial":     {nil, identity.ForbiddenError{}, 403, 1},
		"native unknown":    {nil, identity.UnknownCommitError{CommandID: "AAAAAAAAAAAAAAAAAAAAAg"}, 503, 1},
		"unverified result": {nil, nil, 503, 1},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, cookie, device, csrf := scriptedRegistrationFixture(t)
			owner.proof.Action = "identity.passkey.register-verify"
			owner.proof.Proof.ID = "AAAAAAAAAAAAAAAAAAAABA"
			source := original
			if tc.source != nil {
				tc.source(&source)
			}
			owner.source = &source
			owner.register, owner.registerErr = &webauthn.VerifiedRegistration{}, tc.registerErr
			h, err := NewRegistrationVerifyHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, registrationRequest("register-verify", registrationVerifyWire, cookie, device, csrf))
			if w.Code != tc.status || owner.sources != 1 || owner.completions != tc.completions || strings.Contains(w.Body.String(), "registered") {
				t.Fatal("registration completion delivered the wrong outcome", w.Code, owner.completions, w.Body.String())
			}
		})
	}
}

// Session, rate and device refusals in authentication stop before the proof
// lookup and before native options.
func TestRegistrationOptionsRefusesUnusableSessionRateAndDevice(t *testing.T) {
	for name, tc := range map[string]struct {
		config    func(*RegistrationConfig)
		closeRate bool
		session   func(*observedSession, time.Time)
		request   func(*http.Request)
		status    int
	}{
		"closed options rate": {closeRate: true, status: 503},
		"absent session":      {session: func(o *observedSession, _ time.Time) { o.observation = session.SessionObservation{} }, status: 401},
		"lapsed session read": {session: func(o *observedSession, now time.Time) { o.observation.ValidUntil = now.Add(-time.Second) }, status: 503},
		"other audience":      {config: func(c *RegistrationConfig) { c.Audience = "other-audience" }, status: 503},
		"unknown device": {request: func(r *http.Request) {
			r.Header.Set("Cookie", sessionCookieHeader(r)+"; __Host-identity_device="+strings.Repeat("A", 43))
		}, status: 403},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, reader, cookie, device, csrf := scriptedRegistrationFixture(t)
			if tc.config != nil {
				tc.config(&c)
			}
			if tc.session != nil {
				tc.session(reader, c.Now())
			}
			h, err := NewRegistrationOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			if tc.closeRate {
				if err := c.OptionsRate.Close(); err != nil {
					t.Fatal(err)
				}
			}
			r := registrationRequest("register-options", registrationOptionsWire, cookie, device, csrf)
			if tc.request != nil {
				tc.request(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || owner.proofReads != 0 || owner.deniedEnrollment.options != 0 {
				t.Fatal("an unusable session, rate or device reached the proof or native options", w.Code, owner.proofReads, w.Body.String())
			}
		})
	}
}
