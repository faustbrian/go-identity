package mfahttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
	webauthn "github.com/faustbrian/go-webauthn"
)

const securityKeyTestCommand identity.CommandID = "AAAAAAAAAAAAAAAAAAAABA"

// This port tests transport conservation, not WebAuthn or SQL atomicity.
type securityKeyOwner struct {
	last   mfa.SecurityKeyOptionsRequest
	result mfa.SecurityKeyOptionsResult
	err    error
	calls  int
}

func (o *securityKeyOwner) BeginEnrollment(ctx context.Context, r mfa.SecurityKeyOptionsRequest) (mfa.SecurityKeyOptionsResult, error) {
	o.calls++
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded enrollment")
	}
	o.last = r
	return o.result, o.err
}

func (*securityKeyOwner) VerifyEnrollment(context.Context, mfa.SecurityKeyVerifyRequest) (mfa.SecurityKeyVerifyResult, error) {
	panic("unused")
}

type securityKeyCeremonyStore struct {
	webauthn.Store
	now time.Time
}

func (s securityKeyCeremonyStore) CreateCeremony(ctx context.Context, creation webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	record, challenge, err := creation.Generate(ctx, s.now)
	return record, challenge, identity.CommitOutcomeCommitted, err
}

func securityKeyRegistrationOptions(t *testing.T, now time.Time, command identity.CommandID, user identity.UserID) webauthn.RegistrationOptions {
	t.Helper()
	return securityKeyRegistrationOptionsActor(t, now, command, user, identity.ActorID(user))
}

func securityKeyRegistrationOptionsActor(t *testing.T, now time.Time, command identity.CommandID, user identity.UserID, actor identity.ActorID) webauthn.RegistrationOptions {
	t.Helper()
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	protocol, err := webauthn.New(webauthn.Config{TenantID: "tenant-a", RelyingParty: webauthn.RelyingParty{ID: "tenant.example", Name: "Example", Origins: []string{"https://tenant.example"}, Version: 1}, ChallengeKey: key, MaximumDuration: time.Second}, webauthn.Dependencies{Store: securityKeyCeremonyStore{now: now}})
	if err != nil {
		t.Fatal(err)
	}
	options, err := protocol.BeginRegistration(t.Context(), webauthn.BeginRegistrationRequest{Context: webauthn.CeremonyContext{CommandID: command, TenantID: "tenant-a", UserID: user, ActorID: actor, CorrelationID: string(command)}, Origin: "https://tenant.example", UserHandle: bytes.Repeat([]byte{5}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	return options
}

func securityKeyOptionsFixture(t *testing.T) (SecurityKeyOptionsConfig, *securityKeyOwner, *enableOwner, *enableReader, *enableClock, *http.Request) {
	t.Helper()
	base, proofs, reader, clock, r := enableFixture(t)
	owner := &securityKeyOwner{}
	proofs.proof.Action = securityKeyOptionsOperation
	c := SecurityKeyOptionsConfig{Network: base.Network, Sessions: base.Sessions, Proofs: proofs, Enrollment: owner, Rate: base.Rate, Cookie: base.Cookie, Origin: "https://tenant.example", PolicyRevision: 1, Now: base.Now, MaximumDuration: time.Second}
	owner.result = mfa.SecurityKeyOptionsResult{CommandID: securityKeyTestCommand, Outcome: identity.CommitOutcomeCommitted, FactorID: "factor-a", ExpiresAt: clock.now.Add(5 * time.Minute), Options: securityKeyRegistrationOptions(t, clock.now, securityKeyTestCommand, "user-a")}
	r.URL.Path = "/v1/mfa/security-key-register-options"
	r.RequestURI = r.URL.RequestURI()
	return c, owner, proofs, reader, clock, r
}

func serveSecurityKeyOptions(t *testing.T, c SecurityKeyOptionsConfig, r *http.Request) (*httptest.ResponseRecorder, map[string]json.RawMessage) {
	t.Helper()
	h, err := NewSecurityKeyOptionsHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	w.Header().Set("Set-Cookie", "injected")
	h.ServeHTTP(w, r)
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("credential or cache boundary escaped")
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("response not JSON", w.Body.String())
	}
	return w, out
}

func TestSecurityKeyOptionsHTTPRequiresNativeComposition(t *testing.T) {
	if handler, err := NewSecurityKeyOptionsHandler(SecurityKeyOptionsConfig{}); err == nil || handler != nil {
		t.Fatal("unconfigured security-key options acquired mutation authority")
	}
}

func TestSecurityKeyOptionsHTTPFeatureSharesEnrollmentSession(t *testing.T) {
	c, owner, _, _, _, r := securityKeyOptionsFixture(t)
	enable, _, _, _, _ := enableFixture(t)
	enable.Sessions, enable.Cookie = c.Sessions, c.Cookie
	for name, config := range map[string]FeatureConfig{"alone": {SecurityKeyOptions: &c}, "with enable": {SecurityKeyOptions: &c, Enable: &enable}} {
		t.Run(name, func(t *testing.T) {
			f, err := NewFeature(config)
			if err != nil {
				t.Fatal(err)
			}
			operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, op := range operations {
				if op.Record.OperationID == securityKeyOptionsOperation {
					found = true
				}
			}
			want := 1
			if config.Enable != nil {
				want = 2
			}
			if !found || len(operations) != want {
				t.Fatal("selection exposed missing or unrelated routes")
			}
		})
	}
	h, err := NewSecurityKeyOptionsHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || owner.calls != 1 {
		t.Fatal("selected handler did not execute enrollment", w.Code)
	}
}

func TestSecurityKeyOptionsHTTPDeliversFreshOptionsOnly(t *testing.T) {
	for _, mode := range []string{"fresh", "replay", "replay-with-options", "foreign-ceremony", "foreign-actor", "expired-ceremony", "missing-options"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, _, _, clock, r := securityKeyOptionsFixture(t)
			switch mode {
			case "replay":
				owner.result.Replayed, owner.result.Options = true, webauthn.RegistrationOptions{}
			case "replay-with-options":
				owner.result.Replayed = true
			case "foreign-ceremony":
				owner.result.Options = securityKeyRegistrationOptions(t, clock.now, "AAAAAAAAAAAAAAAAAAAACA", "user-a")
			case "foreign-actor":
				owner.result.Options = securityKeyRegistrationOptionsActor(t, clock.now, securityKeyTestCommand, "user-a", "actor-b")
			case "expired-ceremony":
				owner.result.Options = securityKeyRegistrationOptions(t, clock.now.Add(-time.Hour), securityKeyTestCommand, "user-a")
			case "missing-options":
				owner.result.Options = webauthn.RegistrationOptions{}
			}
			w, out := serveSecurityKeyOptions(t, c, r)
			if owner.calls != 1 {
				t.Fatal("owner not called once")
			}
			l := owner.last
			if l.TenantID != "tenant-a" || l.IdempotencyKey == (identity.IdempotencyKey{}) || l.Session.Token() == "" || l.CSRFToken == (session.CSRFToken{}) || l.Proof.Action != securityKeyOptionsOperation || l.Proof.Proof.ID != "abcdefghijklmnopqrstuv" || string(l.Caller.Request.Action) != securityKeyOptionsOperation || string(l.Caller.Request.Subject.ID) != "user-a" || l.Origin != "https://tenant.example" || l.Network != "198.51.100.7" {
				t.Fatal("native cookie custody not conserved")
			}
			_, options := out["options"]
			switch mode {
			case "fresh":
				if w.Code != 200 || !options || string(out["commandID"]) != `"`+string(securityKeyTestCommand)+`"` || string(out["factorID"]) != `"factor-a"` || string(out["replayed"]) != "false" {
					t.Fatal("fresh options not delivered", w.Code, w.Body.String())
				}
				var creation struct {
					PublicKey map[string]json.RawMessage `json:"publicKey"`
				}
				if json.Unmarshal(out["options"], &creation) != nil || creation.PublicKey["challenge"] == nil {
					t.Fatal("options are not creation options JSON", w.Body.String())
				}
			case "replay":
				if w.Code != 200 || options || string(out["replayed"]) != "true" {
					t.Fatal("retry redelivered options or lost metadata", w.Code)
				}
			default:
				// One terminal answer: the command committed but its options
				// cannot be delivered; start again with a new key and proof.
				if w.Code != http.StatusConflict || options || string(out["error"]) != `"options_unavailable"` || string(out["commitOutcome"]) != `"committed"` || string(out["commandID"]) != `"`+string(securityKeyTestCommand)+`"` || string(out["factorID"]) != `"factor-a"` || len(out["expiresAt"]) == 0 {
					t.Fatal("undeliverable options not answered with options_unavailable", w.Code, w.Body.String())
				}
			}
		})
	}
}

func TestSecurityKeyOptionsHTTPMapsOwnerOutcomes(t *testing.T) {
	id := securityKeyTestCommand
	for name, tc := range map[string]struct {
		result  mfa.SecurityKeyOptionsResult
		err     error
		status  int
		outcome string
		command bool
		retry   bool
	}{
		"refused before admission":  {err: identity.ForbiddenError{}, status: 403, outcome: "none"},
		"refused retry of original": {result: mfa.SecurityKeyOptionsResult{CommandID: id}, err: identity.ForbiddenError{}, status: 403, outcome: "none", command: true},
		"rate limited":              {result: mfa.SecurityKeyOptionsResult{CommandID: id, Outcome: identity.CommitOutcomeNotCommitted}, err: identity.ForbiddenError{}, status: 403, outcome: "not_committed", command: true},
		"proof denied":              {err: identity.ProofDeniedError{}, status: 403, outcome: "none"},
		"invalid":                   {err: identity.InvalidInputError{Field: "x"}, status: 400, outcome: "none"},
		"conflict":                  {result: mfa.SecurityKeyOptionsResult{CommandID: id}, err: identity.ConflictError{CommandID: id}, status: 409, outcome: "conflict", command: true},
		"in progress":               {result: mfa.SecurityKeyOptionsResult{CommandID: id, Outcome: identity.CommitOutcomeUnknown}, err: identity.InProgressError{CommandID: id, RetryAfter: 2 * time.Second}, status: 202, outcome: "in_progress", command: true, retry: true},
		"unknown commit":            {result: mfa.SecurityKeyOptionsResult{CommandID: id, Outcome: identity.CommitOutcomeUnknown}, err: identity.UnknownCommitError{CommandID: id}, status: 202, outcome: "unknown", command: true},
		"journaled abort":           {result: mfa.SecurityKeyOptionsResult{CommandID: id, Outcome: identity.CommitOutcomeNotCommitted}, err: identity.UnavailableError{}, status: 503, outcome: "not_committed", command: true},
		"replayed not committed":    {result: mfa.SecurityKeyOptionsResult{CommandID: id, Outcome: identity.CommitOutcomeNotCommitted, Replayed: true}, status: 503, outcome: "not_committed", command: true},
		"outage before admission":   {err: identity.UnavailableError{}, status: 503, outcome: "none"},
		"outage after admission":    {result: mfa.SecurityKeyOptionsResult{CommandID: id, Outcome: identity.CommitOutcomeUnknown}, err: identity.UnavailableError{}, status: 202, outcome: "unknown", command: true},
		"untyped unknown result":    {result: mfa.SecurityKeyOptionsResult{CommandID: id, Outcome: identity.CommitOutcomeUnknown}, status: 202, outcome: "unknown", command: true},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, _, _, r := securityKeyOptionsFixture(t)
			owner.result, owner.err = tc.result, tc.err
			w, out := serveSecurityKeyOptions(t, c, r)
			if w.Code != tc.status || string(out["commitOutcome"]) != `"`+tc.outcome+`"` {
				t.Fatal("owner outcome mapped wrongly", w.Code, w.Body.String())
			}
			if _, has := out["commandID"]; has != tc.command {
				t.Fatal("command locator presence wrong", w.Body.String())
			}
			if _, has := out["options"]; has {
				t.Fatal("refused outcome delivered options")
			}
			if (w.Header().Get("Retry-After") != "") != tc.retry {
				t.Fatal("Retry-After presence wrong")
			}
		})
	}
}

func TestSecurityKeyOptionsHTTPRefusesInvalidEvidenceBeforeMutation(t *testing.T) {
	for _, mode := range []string{"stale", "foreign-proof", "unknown-proof", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, proofs, _, clock, r := securityKeyOptionsFixture(t)
			switch mode {
			case "stale":
				proofs.after = func() { clock.now = clock.now.Add(21 * time.Second) }
			case "foreign-proof":
				proofs.proof.Proof.Subject = "foreign"
			case "unknown-proof":
				proofs.proof.Proof.ID = "zzzzzzzzzzzzzzzzzzzzzz"
			case "cancel":
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				r = r.WithContext(ctx)
				proofs.after = cancel
			}
			h, err := NewSecurityKeyOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == 200 || owner.calls != 0 || strings.Contains(w.Body.String(), "options") {
				t.Fatal("invalid original evidence reached mutation", w.Code)
			}
		})
	}
}

func TestSecurityKeyOptionsHTTPRejectsHostileInputBeforeOwners(t *testing.T) {
	for _, mode := range []string{"origin", "authorization", "csrf", "key", "cookie", "duplicate-cookie", "unknown-field", "duplicate-field", "null", "query", "escaped-path", "method", "tenant", "http"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, proofs, reader, _, r := securityKeyOptionsFixture(t)
			switch mode {
			case "origin":
				r.Header.Set("Origin", "https://foreign.example")
			case "authorization":
				r.Header.Set("Authorization", "Bearer forbidden")
			case "csrf":
				r.Header.Del("X-CSRF-Token")
			case "key":
				r.Header.Del("Idempotency-Key")
			case "cookie":
				r.Header.Del("Cookie")
			case "duplicate-cookie":
				r.AddCookie(r.Cookies()[0])
			case "unknown-field":
				r.Body = ioBody(`{"proofID":"abcdefghijklmnopqrstuv","userID":"foreign"}`)
			case "duplicate-field":
				r.Body = ioBody(`{"proofID":"abcdefghijklmnopqrstuv","proofID":"abcdefghijklmnopqrstuv"}`)
			case "null":
				r.Body = ioBody(`{"proofID":null}`)
			case "query":
				r.URL.RawQuery = "x=1"
			case "escaped-path":
				r.URL.RawPath = "/v1/mfa/security-key-register-%6Fptions"
			case "method":
				r.Method = http.MethodGet
			case "tenant":
				r.Host = "foreign.example"
			case "http":
				r.URL.Scheme, r.TLS = "http", nil
			}
			h, err := NewSecurityKeyOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == 200 || reader.calls != 0 || proofs.reads != 0 || owner.calls != 0 {
				t.Fatal("hostile input reached owner", mode, w.Code)
			}
		})
	}
}
