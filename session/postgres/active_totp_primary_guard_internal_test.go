package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// The request fixtures mirror mfa's own valid-request fixtures; each is
// checked valid before use so a drift in mfa's rules fails loudly here.
func activeTOTPRegeneration(t *testing.T) mfa.RecoveryRegenerateRequest {
	t.Helper()
	at := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	r := mfa.RecoveryRegenerateRequest{
		TenantID: "tenant-a", CommandID: "AAAAAAAAAAAAAAAAAAAAAQ",
		FactorProof: auth.Proof{ID: "AAAAAAAAAAAAAAAAAAAAAg", Tenant: "tenant-a", Subject: "user-a", Method: "totp", Assurance: auth.AssuranceMultiFactor, Purpose: "identity.mfa.recovery-regenerate", Audience: "backend", IssuedAt: at, ExpiresAt: at.Add(time.Minute)},
		Session:     bearerauth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))),
		Caller:      authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: "tenant-a", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user-a"}, Action: "identity.mfa.recovery-regenerate", Resource: authorization.Resource{Type: "identity.user", ID: "user-a"}}},
		Origin:      "https://app.example", Network: "192.0.2.1",
	}
	if err := r.Validate(); err != nil {
		t.Fatal("regeneration fixture is invalid", err)
	}
	return r
}

func activeTOTPCSRF(t *testing.T) session.CSRFToken {
	t.Helper()
	csrf, err := session.ParseCSRFToken(strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	return csrf
}

func activeTOTPFactorUpdate(t *testing.T) mfa.FactorUpdateRequest {
	t.Helper()
	r := activeTOTPRegeneration(t)
	r.FactorProof.Purpose = "identity.mfa.factor-update"
	r.Caller.Request.Action = "identity.mfa.factor-update"
	key, err := identity.NewIdempotencyKey([]byte("factor-management-fixture"))
	if err != nil {
		t.Fatal(err)
	}
	u := mfa.FactorUpdateRequest{TenantID: r.TenantID, CommandID: r.CommandID, FactorID: "AAAAAAAAAAAAAAAAAAAABA", Action: mfa.Rename, Name: "work phone", ExpectedVersion: 3, FactorProof: r.FactorProof, Session: r.Session, Caller: r.Caller, Origin: r.Origin, Network: r.Network, IdempotencyKey: key}
	if err := u.Validate(); err != nil {
		t.Fatal("factor update fixture is invalid", err)
	}
	return u
}

func activeTOTPDisable(t *testing.T) mfa.DisableRequest {
	t.Helper()
	r := activeTOTPFactorUpdate(t)
	r.FactorProof.Purpose = "identity.mfa.disable"
	r.Caller.Request.Action = "identity.mfa.disable"
	d := mfa.DisableRequest{TenantID: r.TenantID, CommandID: r.CommandID, Target: mfa.OneFactor, FactorID: r.FactorID, FactorProof: r.FactorProof, Session: r.Session, CSRFToken: r.CSRFToken, Caller: r.Caller, Origin: r.Origin, Network: r.Network, IdempotencyKey: r.IdempotencyKey}
	if err := d.Validate(); err != nil {
		t.Fatal("disable fixture is invalid", err)
	}
	return d
}

func activeTOTPTrustedDeviceRevoke(t *testing.T) mfa.TrustedDeviceRevokeRequest {
	t.Helper()
	r := activeTOTPRegeneration(t)
	r.FactorProof.Purpose = "identity.mfa.trusted-device-revoke"
	r.Caller.Request.Action = "identity.mfa.trusted-device-revoke"
	v := mfa.TrustedDeviceRevokeRequest{TenantID: r.TenantID, CommandID: r.CommandID, DeviceID: "AAAAAAAAAAAAAAAAAAAABA", FactorProof: r.FactorProof, Session: r.Session, CSRFToken: activeTOTPCSRF(t), Caller: r.Caller, Origin: r.Origin, Network: r.Network}
	if err := v.Validate(); err != nil {
		t.Fatal("trusted-device revoke fixture is invalid", err)
	}
	return v
}

func activeTOTPStepUp(t *testing.T) mfa.TotpVerifyRequest {
	t.Helper()
	r := activeTOTPRegeneration(t)
	code, err := auth.NewOneTimeCode("123456")
	if err != nil {
		t.Fatal(err)
	}
	caller := r.Caller.Clone()
	caller.Request.Action = "identity.mfa.totp-verify"
	v := mfa.TotpVerifyRequest{TenantID: r.TenantID, CommandID: "AAAAAAAAAAAAAAAAAAAAAw", FactorID: "AAAAAAAAAAAAAAAAAAAABA", Code: code, Caller: caller, Origin: r.Origin, Network: r.Network, StepUp: &mfa.TOTPAuthenticatedStepUp{Session: r.Session, CSRFToken: activeTOTPCSRF(t), Purpose: "identity.mfa.recovery-regenerate"}}
	if err := v.Validate(); err != nil {
		t.Fatal("step-up fixture is invalid", err)
	}
	return v
}

func activeTOTPEnrollment(t *testing.T) mfa.TotpVerifyRequest {
	t.Helper()
	v := activeTOTPStepUp(t)
	v.Enrollment = &mfa.TOTPEnrollmentConfirmation{Session: v.StepUp.Session, CSRFToken: v.StepUp.CSRFToken}
	v.StepUp = nil
	if err := v.Validate(); err != nil {
		t.Fatal("enrollment fixture is invalid", err)
	}
	return v
}

func activeTOTPURI(t *testing.T) mfa.TotpUriRequest {
	t.Helper()
	r := activeTOTPRegeneration(t)
	caller := r.Caller.Clone()
	caller.Request.Action = "identity.mfa.totp-uri"
	v := mfa.TotpUriRequest{TenantID: r.TenantID, EnrollmentID: "AAAAAAAAAAAAAAAAAAAAAQ", CommandID: "AAAAAAAAAAAAAAAAAAAAAg", Session: r.Session, CSRFToken: activeTOTPCSRF(t), Origin: r.Origin, Network: r.Network, Caller: caller}
	if err := v.Validate(); err != nil {
		t.Fatal("URI fixture is invalid", err)
	}
	return v
}

func activeTOTPConfig(t *testing.T, keys ...session.CSRFKey) PasswordActiveTOTPPrimaryConfig {
	t.Helper()
	lookup, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	profile := IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	return PasswordActiveTOTPPrimaryConfig{
		Session: SessionServiceConfig{
			Repository: Config{Schema: "session_store", MaximumDuration: time.Second},
			Profile:    profile,
			Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "service-a", Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}},
		},
		CSRFKeys: keys,
	}
}

func activeTOTPCSRFKeys(t *testing.T, versions ...uint32) []session.CSRFKey {
	t.Helper()
	keys := make([]session.CSRFKey, 0, len(versions))
	for _, version := range versions {
		key, err := session.NewCSRFKey(version, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	return keys
}

func TestActiveTOTPPrimarySourceBoundsItsSynchronizerKeys(t *testing.T) {
	versions := func(n int) []uint32 {
		out := make([]uint32, n)
		for i := range out {
			out[i] = uint32(i + 1)
		}
		return out
	}
	for _, test := range []struct {
		name string
		keys []session.CSRFKey
		ok   bool
	}{
		{name: "no key", keys: nil},
		{name: "one key", keys: activeTOTPCSRFKeys(t, 1), ok: true},
		{name: "two distinct keys", keys: activeTOTPCSRFKeys(t, 1, 2), ok: true},
		{name: "sixty-four keys", keys: activeTOTPCSRFKeys(t, versions(64)...), ok: true},
		{name: "sixty-five keys", keys: activeTOTPCSRFKeys(t, versions(65)...)},
		{name: "unversioned key first", keys: append([]session.CSRFKey{{}}, activeTOTPCSRFKeys(t, 1)...)},
		{name: "unversioned key last", keys: append(activeTOTPCSRFKeys(t, 1), session.CSRFKey{})},
		{name: "repeated version", keys: activeTOTPCSRFKeys(t, 1, 2, 1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The pool has no connection, so a key set that passes every
			// key and guard check is refused only by the session store's own
			// pool check, which no key check returns.
			source, err := NewPasswordActiveTOTPPrimarySource(&database.Pool{}, activeTOTPConfig(t, test.keys...))
			if test.ok {
				if err != (identity.InvalidInputError{Field: "session_postgres_configuration"}) || source != nil {
					t.Fatal("a bounded distinct key set did not reach the session store", err)
				}
				return
			}
			if err != session.ErrInvalidSessionCommand || source != nil {
				t.Fatal("an unbounded, unversioned or repeated key set built a source", err)
			}
		})
	}
}

func TestActiveTOTPPrimarySourceRefusesOwnersItCannotBuild(t *testing.T) {
	keys := activeTOTPCSRFKeys(t, 1)
	badGuard := activeTOTPConfig(t, keys...)
	badGuard.Session.Profile.AuthenticationMethod = "otp"
	if source, err := NewPasswordActiveTOTPPrimarySource(&database.Pool{}, badGuard); err != session.ErrInvalidSessionCommand || source != nil {
		t.Fatal("a non-password guard profile built a source", err)
	}
	badSessions := activeTOTPConfig(t, keys...)
	badSessions.Session.Validation.Audience = "service-b"
	if source, err := NewPasswordActiveTOTPPrimarySource(&database.Pool{}, badSessions); err != session.ErrInvalidInput || source != nil {
		t.Fatal("a session reader for another audience built a source", err)
	}
	for _, selected := range []bool{false, true} {
		c := activeTOTPConfig(t, keys...)
		c.TrustedDeviceSelfRevoke = selected
		if source, err := NewPasswordActiveTOTPPrimarySource(&database.Pool{}, c); err != (identity.InvalidInputError{Field: "session_postgres_configuration"}) || source != nil {
			t.Fatal("a valid profile did not reach the session store", selected, err)
		}
	}
}

// activeTOTPReader is a source whose native reader exists but is unconfigured,
// so a request that passes every structural check reaches the session read and
// gets its ErrInvalidInput, which no structural refusal returns.
func activeTOTPReader() *PasswordActiveTOTPPrimarySource {
	return &PasswordActiveTOTPPrimarySource{sessions: &session.SessionService{}}
}

func TestActiveTOTPPrimaryPreparationChecksStructureBeforeTheSessionRead(t *testing.T) {
	stepUp, regeneration, update, disable, revoke := activeTOTPStepUp(t), activeTOTPRegeneration(t), activeTOTPFactorUpdate(t), activeTOTPDisable(t), activeTOTPTrustedDeviceRevoke(t)
	enrollment := activeTOTPEnrollment(t)
	invalidRegeneration := regeneration
	invalidRegeneration.Origin = "http://app.example"
	invalidUpdate := update
	invalidUpdate.Origin = "http://app.example"
	invalidDisable := disable
	invalidDisable.Origin = "http://app.example"
	invalidRevoke := revoke
	invalidRevoke.Origin = "http://app.example"
	invalidStepUp := stepUp
	invalidStepUp.Origin = "http://app.example"
	unkeyedUpdate, unkeyedDisable := update, disable
	unkeyedUpdate.CommandID, unkeyedDisable.CommandID = "", ""
	other := identity.CommandID("AAAAAAAAAAAAAAAAAAAACA")
	type row struct {
		name string
		call func(context.Context, *PasswordActiveTOTPPrimarySource) (any, session.GetResult, error)
	}
	stepUpCall := func(r mfa.TotpVerifyRequest) func(context.Context, *PasswordActiveTOTPPrimarySource) (any, session.GetResult, error) {
		return func(ctx context.Context, s *PasswordActiveTOTPPrimarySource) (any, session.GetResult, error) {
			p, g, err := s.PrepareStepUp(ctx, r)
			return p, g, err
		}
	}
	regenerationCall := func(r mfa.RecoveryRegenerateRequest) func(context.Context, *PasswordActiveTOTPPrimarySource) (any, session.GetResult, error) {
		return func(ctx context.Context, s *PasswordActiveTOTPPrimarySource) (any, session.GetResult, error) {
			p, g, err := s.PrepareRegeneration(ctx, r)
			return p, g, err
		}
	}
	updateCall := func(r mfa.FactorUpdateRequest, c identity.CommandID) func(context.Context, *PasswordActiveTOTPPrimarySource) (any, session.GetResult, error) {
		return func(ctx context.Context, s *PasswordActiveTOTPPrimarySource) (any, session.GetResult, error) {
			p, g, err := s.PrepareFactorUpdate(ctx, r, c)
			return p, g, err
		}
	}
	disableCall := func(r mfa.DisableRequest, c identity.CommandID) func(context.Context, *PasswordActiveTOTPPrimarySource) (any, session.GetResult, error) {
		return func(ctx context.Context, s *PasswordActiveTOTPPrimarySource) (any, session.GetResult, error) {
			p, g, err := s.PrepareDisable(ctx, r, c)
			return p, g, err
		}
	}
	revokeCall := func(r mfa.TrustedDeviceRevokeRequest) func(context.Context, *PasswordActiveTOTPPrimarySource) (any, session.GetResult, error) {
		return func(ctx context.Context, s *PasswordActiveTOTPPrimarySource) (any, session.GetResult, error) {
			p, g, err := s.PrepareTrustedDeviceRevoke(ctx, r)
			return p, g, err
		}
	}
	valid := []row{
		{"step-up", stepUpCall(stepUp)},
		{"regeneration", regenerationCall(regeneration)},
		{"factor update", updateCall(update, update.CommandID)},
		{"factor update without its own command", updateCall(unkeyedUpdate, other)},
		{"disable", disableCall(disable, disable.CommandID)},
		{"disable without its own command", disableCall(unkeyedDisable, other)},
		{"trusted-device revoke", revokeCall(revoke)},
	}
	invalid := []row{
		{"step-up given an enrollment confirmation", stepUpCall(enrollment)},
		{"malformed step-up", stepUpCall(invalidStepUp)},
		{"malformed regeneration", regenerationCall(invalidRegeneration)},
		{"malformed factor update", updateCall(invalidUpdate, update.CommandID)},
		{"factor update with no command", updateCall(update, "")},
		{"factor update for another command", updateCall(update, other)},
		{"malformed disable", disableCall(invalidDisable, disable.CommandID)},
		{"disable with no command", disableCall(disable, "")},
		{"disable for another command", disableCall(disable, other)},
		{"malformed trusted-device revoke", revokeCall(invalidRevoke)},
	}
	refused := func(t *testing.T, p any, g session.GetResult, err error, want error) {
		t.Helper()
		if err != want || p != nil || g.Authenticated {
			t.Fatal("preparation returned", err, "instead of", want)
		}
	}
	for _, test := range valid {
		t.Run(test.name, func(t *testing.T) {
			p, g, err := test.call(t.Context(), activeTOTPReader())
			refused(t, p, g, err, session.ErrInvalidInput)
			for name, source := range map[string]*PasswordActiveTOTPPrimarySource{"nil source": nil, "source without a reader": {}} {
				p, g, err = test.call(t.Context(), source)
				if err != session.ErrInvalidSessionCommand || p != nil || g.Authenticated {
					t.Fatal(name, "was not refused before the read", err)
				}
			}
			//glippy:ignore nil-context -- this test proves a nil context is rejected.
			p, g, err = test.call(nil, activeTOTPReader())
			refused(t, p, g, err, session.ErrInvalidSessionCommand)
		})
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			p, g, err := test.call(t.Context(), activeTOTPReader())
			refused(t, p, g, err, session.ErrInvalidSessionCommand)
		})
	}
}

func TestActiveTOTPPrimaryRestorationBoundsTheSnapshotBeforeDecoding(t *testing.T) {
	stepUp, regeneration, update, disable, revoke, uri, enrollment := activeTOTPStepUp(t), activeTOTPRegeneration(t), activeTOTPFactorUpdate(t), activeTOTPDisable(t), activeTOTPTrustedDeviceRevoke(t), activeTOTPURI(t), activeTOTPEnrollment(t)
	ceiling := time.Date(2026, 10, 12, 12, 5, 0, 0, time.UTC)
	other := identity.CommandID("AAAAAAAAAAAAAAAAAAAACA")
	type restore func(context.Context, *PasswordActiveTOTPPrimarySource, []byte) (any, error)
	lift := func(p any, err error) (any, error) { return p, err }
	calls := map[string]restore{
		"step-up": func(ctx context.Context, s *PasswordActiveTOTPPrimarySource, w []byte) (any, error) {
			p, err := s.RestoreStepUp(ctx, stepUp, w)
			return lift(p, err)
		},
		"regeneration": func(ctx context.Context, s *PasswordActiveTOTPPrimarySource, w []byte) (any, error) {
			p, err := s.RestoreRegeneration(ctx, regeneration, w)
			return lift(p, err)
		},
		"factor update": func(ctx context.Context, s *PasswordActiveTOTPPrimarySource, w []byte) (any, error) {
			p, err := s.RestoreFactorUpdate(ctx, update, update.CommandID, w)
			return lift(p, err)
		},
		"disable": func(ctx context.Context, s *PasswordActiveTOTPPrimarySource, w []byte) (any, error) {
			p, err := s.RestoreDisable(ctx, disable, disable.CommandID, w)
			return lift(p, err)
		},
		"trusted-device revoke": func(ctx context.Context, s *PasswordActiveTOTPPrimarySource, w []byte) (any, error) {
			p, err := s.RestoreTrustedDeviceRevoke(ctx, revoke, w)
			return lift(p, err)
		},
		"replacement for URI": func(ctx context.Context, s *PasswordActiveTOTPPrimarySource, w []byte) (any, error) {
			p, err := s.RestoreReplacementForURI(ctx, uri, w, ceiling)
			return lift(p, err)
		},
		"replacement for confirmation": func(ctx context.Context, s *PasswordActiveTOTPPrimarySource, w []byte) (any, error) {
			p, err := s.RestoreReplacementForConfirmation(ctx, enrollment, w, ceiling)
			return lift(p, err)
		},
	}
	// One byte and 32 KiB both pass the size bound and fail only the decode,
	// which is ForbiddenError; an empty or larger snapshot is refused first.
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			for _, size := range []int{1, 32768} {
				if p, err := call(t.Context(), activeTOTPReader(), []byte(strings.Repeat("x", size))); err != (identity.ForbiddenError{}) || p != nil {
					t.Fatal("a bounded undecodable snapshot was not forbidden", size, err)
				}
			}
			for _, wire := range [][]byte{nil, {}, []byte(strings.Repeat("x", 32769))} {
				if p, err := call(t.Context(), activeTOTPReader(), wire); err != session.ErrInvalidSessionCommand || p != nil {
					t.Fatal("an empty or oversized snapshot reached decoding", len(wire), err)
				}
			}
			for source, s := range map[string]*PasswordActiveTOTPPrimarySource{"nil source": nil, "source without a reader": {}} {
				if p, err := call(t.Context(), s, []byte("x")); err != session.ErrInvalidSessionCommand || p != nil {
					t.Fatal(source, "reached decoding", err)
				}
			}
			if p, err := call(nil, activeTOTPReader(), []byte("x")); err != session.ErrInvalidSessionCommand || p != nil {
				t.Fatal("a nil context reached decoding", err)
			}
			cancelled, cancel := context.WithCancel(t.Context())
			cancel()
			if p, err := call(cancelled, activeTOTPReader(), []byte("x")); err != context.Canceled || p != nil {
				t.Fatal("a cancelled restoration reached decoding", err)
			}
		})
	}
	invalidStepUp, invalidRegeneration, invalidUpdate, invalidDisable, invalidRevoke, invalidURI, invalidEnrollment := stepUp, regeneration, update, disable, revoke, uri, enrollment
	invalidStepUp.Origin, invalidRegeneration.Origin, invalidUpdate.Origin, invalidDisable.Origin, invalidRevoke.Origin, invalidURI.Origin, invalidEnrollment.Origin = "http://a", "http://a", "http://a", "http://a", "http://a", "http://a", "http://a"
	wire := []byte("x")
	s := activeTOTPReader()
	for name, refused := range map[string]func() (any, error){
		"malformed step-up":           func() (any, error) { return lift(s.RestoreStepUp(t.Context(), invalidStepUp, wire)) },
		"step-up given an enrollment": func() (any, error) { return lift(s.RestoreStepUp(t.Context(), enrollment, wire)) },
		"malformed regeneration":      func() (any, error) { return lift(s.RestoreRegeneration(t.Context(), invalidRegeneration, wire)) },
		"malformed factor update": func() (any, error) {
			return lift(s.RestoreFactorUpdate(t.Context(), invalidUpdate, update.CommandID, wire))
		},
		"factor update with no command":     func() (any, error) { return lift(s.RestoreFactorUpdate(t.Context(), update, "", wire)) },
		"factor update for another command": func() (any, error) { return lift(s.RestoreFactorUpdate(t.Context(), update, other, wire)) },
		"malformed disable": func() (any, error) {
			return lift(s.RestoreDisable(t.Context(), invalidDisable, disable.CommandID, wire))
		},
		"disable with no command":         func() (any, error) { return lift(s.RestoreDisable(t.Context(), disable, "", wire)) },
		"disable for another command":     func() (any, error) { return lift(s.RestoreDisable(t.Context(), disable, other, wire)) },
		"malformed trusted-device revoke": func() (any, error) { return lift(s.RestoreTrustedDeviceRevoke(t.Context(), invalidRevoke, wire)) },
		"malformed URI":                   func() (any, error) { return lift(s.RestoreReplacementForURI(t.Context(), invalidURI, wire, ceiling)) },
		"URI without a ceiling":           func() (any, error) { return lift(s.RestoreReplacementForURI(t.Context(), uri, wire, time.Time{})) },
		"malformed confirmation": func() (any, error) {
			return lift(s.RestoreReplacementForConfirmation(t.Context(), invalidEnrollment, wire, ceiling))
		},
		"confirmation given a step-up": func() (any, error) {
			return lift(s.RestoreReplacementForConfirmation(t.Context(), stepUp, wire, ceiling))
		},
		"confirmation without a ceiling": func() (any, error) {
			return lift(s.RestoreReplacementForConfirmation(t.Context(), enrollment, wire, time.Time{}))
		},
	} {
		if p, err := refused(); err != session.ErrInvalidSessionCommand || p != nil {
			t.Fatal(name, "reached decoding", err)
		}
	}
	unkeyedUpdate, unkeyedDisable := update, disable
	unkeyedUpdate.CommandID, unkeyedDisable.CommandID = "", ""
	for name, reached := range map[string]func() (any, error){
		"factor update without its own command": func() (any, error) { return lift(s.RestoreFactorUpdate(t.Context(), unkeyedUpdate, other, wire)) },
		"disable without its own command":       func() (any, error) { return lift(s.RestoreDisable(t.Context(), unkeyedDisable, other, wire)) },
	} {
		if p, err := reached(); err != (identity.ForbiddenError{}) || p != nil {
			t.Fatal(name, "did not reach decoding", err)
		}
	}
}

func TestActiveTOTPPrimaryRefusesWithoutItsSource(t *testing.T) {
	var absent *passwordActiveTOTPPrimary
	sourceless := &passwordActiveTOTPPrimary{until: time.Unix(1, 0)}
	for name, p := range map[string]*passwordActiveTOTPPrimary{"nil primary": absent, "primary without a source": sourceless} {
		if _, err := p.Original(); err != (identity.ForbiddenError{}) {
			t.Fatal(name, "returned its original", err)
		}
		if wire, err := p.Snapshot(); err != (identity.ForbiddenError{}) || wire != nil {
			t.Fatal(name, "returned a snapshot", err)
		}
		if c, err := p.Command(identity.CommandBinding{}, nil); err != (identity.ForbiddenError{}) || c != (identity.Command{}) {
			t.Fatal(name, "built a command", err)
		}
		if err := p.Admit(t.Context(), kernel.Work{}, nil, identity.Command{}); err != (identity.ForbiddenError{}) {
			t.Fatal(name, "admitted", err)
		}
		if err := p.Check(t.Context(), kernel.Work{}, nil, identity.Command{}); err != (identity.ForbiddenError{}) {
			t.Fatal(name, "checked", err)
		}
		if err := p.ReadCurrent(t.Context()); err != (identity.ForbiddenError{}) {
			t.Fatal(name, "read the current session", err)
		}
	}
	if _, err := absent.Deadline(); err != (identity.ForbiddenError{}) {
		t.Fatal("a nil primary returned a deadline", err)
	}
	if _, err := (&passwordActiveTOTPPrimary{}).Deadline(); err != (identity.ForbiddenError{}) {
		t.Fatal("a primary without a deadline returned one", err)
	}
	if got, err := sourceless.Deadline(); err != nil || !got.Equal(time.Unix(1, 0)) {
		t.Fatal("a first observation did not keep its deadline", got, err)
	}
	if _, err := (&passwordActiveTOTPPrimary{until: time.Unix(1, 0), continuation: true}).Deadline(); err != (identity.ForbiddenError{}) {
		t.Fatal("an unobserved continuation returned a deadline", err)
	}
}

func TestActiveTOTPPrimaryContinuationKeepsItsOriginalDeadline(t *testing.T) {
	original := time.Unix(1, 0)
	for name, p := range map[string]*passwordActiveTOTPPrimary{
		"nil primary":                     nil,
		"first observation":               {originalUntil: original},
		"continuation without a deadline": {continuation: true},
	} {
		if _, err := p.OriginalDeadline(); err != (identity.ForbiddenError{}) {
			t.Fatal(name, "returned an original deadline", err)
		}
	}
	if got, err := (&passwordActiveTOTPPrimary{continuation: true, originalUntil: original}).OriginalDeadline(); err != nil || !got.Equal(original) {
		t.Fatal("a continuation lost its original deadline", got, err)
	}
}

func TestActiveTOTPPrimaryCurrentReadIsOneGenuineObservation(t *testing.T) {
	request := activeSessionRequest{TenantID: "tenant-a", Session: activeTOTPRegeneration(t).Session}
	source := activeTOTPReader()
	if err := (&passwordActiveTOTPPrimary{source: source, request: request}).ReadCurrent(t.Context()); err != (identity.ForbiddenError{}) {
		t.Fatal("a first observation read the current session", err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if err := (&passwordActiveTOTPPrimary{source: source, request: request, continuation: true}).ReadCurrent(nil); err != (identity.ForbiddenError{}) {
		t.Fatal("a nil context read the current session", err)
	}
	malformed := request
	malformed.Session = bearerauth.NewBearerCredential("not a token")
	if err := (&passwordActiveTOTPPrimary{source: source, request: malformed, continuation: true}).ReadCurrent(t.Context()); err != (identity.ForbiddenError{}) {
		t.Fatal("a malformed cookie read the current session", err)
	}
	if err := (&passwordActiveTOTPPrimary{source: source, request: request, continuation: true}).ReadCurrent(t.Context()); err != session.ErrInvalidInput {
		t.Fatal("a well-formed cookie did not reach the session read", err)
	}
	// A second call answers from the retained observation, never a new read:
	// the unconfigured reader would have said ErrInvalidInput instead.
	observed := &passwordActiveTOTPPrimary{source: source, request: request, continuation: true, observed: true}
	want := observed.observation.ValidateAt(time.Now().UTC())
	if want == nil || errors.Is(want, session.ErrInvalidInput) {
		t.Fatal("the empty observation does not separate the two answers", want)
	}
	if err := observed.ReadCurrent(t.Context()); err == nil || errors.Is(err, session.ErrInvalidInput) || err.Error() != want.Error() {
		t.Fatal("a retained observation was read again", err)
	}
}
