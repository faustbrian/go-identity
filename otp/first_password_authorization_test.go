package otp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

func firstPasswordOriginal(t *testing.T, csrf bool) (session.Session, session.OTPAuthenticationSpec) {
	t.Helper()
	s := originalSessionSpec(t)
	s.IssuedAt, s.LastActivityAt = s.IssuedAt.Truncate(time.Microsecond), s.LastActivityAt.Truncate(time.Microsecond)
	s.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationOTP}
	p := session.OTPAuthenticationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "original-challenge", AttemptID: "AwMDAwMDAwMDAwMDAwMDAw", IdentifierID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentifierKind: identity.IdentifierEmail, IdentifierVersion: 11, VerificationVersion: 12, AuthenticatedAt: s.IssuedAt.Add(-time.Minute), ValidUntil: s.IssuedAt.Add(time.Minute)}
	return firstPasswordRecord(t, s, p, csrf), p
}

func firstPasswordRecord(t *testing.T, s session.SessionSpec, p session.OTPAuthenticationSpec, csrf bool) session.Session {
	t.Helper()
	metadata, err := session.NewOTPAuthentication(p)
	if err != nil {
		t.Fatal(err)
	}
	var record session.Session
	if csrf {
		state, e := session.NewCSRFState(session.CSRFStateSpec{Binding: session.CSRFBinding{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: s.Version}, KeyVersion: 3, Digest: [32]byte{9}})
		if e != nil {
			t.Fatal(e)
		}
		record, err = session.NewSessionWithOTPAndCSRF(s, metadata, state)
	} else {
		record, err = session.NewSessionWithOTP(s, metadata)
	}
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func firstPasswordBinding(t *testing.T, record session.Session) otp.OTPFirstPasswordBinding {
	t.Helper()
	s, _ := record.Bindings()
	at := s.IssuedAt.Add(2 * time.Minute)
	return otp.OTPFirstPasswordBinding{ActorID: identity.ActorID(s.UserID), ActorKind: authorization.SubjectUser, TargetID: "first-password-target", PolicyID: "password-policy", PolicyVersion: 3, IssuedAt: at, ExpiresAt: at.Add(2 * time.Minute)}
}

func firstPasswordContinuation(t *testing.T, record session.Session, b otp.OTPFirstPasswordBinding) otp.Continuation {
	t.Helper()
	flow, err := otp.NewOTPFirstPasswordAuthorization(record, b)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := record.Bindings()
	scope := digestScopeSpec(t)
	scope.AuthorizationBinding, scope.Purpose, scope.Channel = [32]byte{}, otp.PurposeStepUp, otp.ChannelEmail
	scope.TenantID, scope.SubjectID, scope.TargetID, scope.PolicyVersion = string(s.TenantID), string(s.UserID), b.TargetID, b.PolicyVersion
	c, err := otp.NewContinuation(scope, flow, session.RememberPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestOTPFirstPasswordAuthorizationIsExplicitOriginalCustody(t *testing.T) {
	for _, csrf := range []bool{false, true} {
		record, p := firstPasswordOriginal(t, csrf)
		b := firstPasswordBinding(t, record)
		flow, err := otp.NewOTPFirstPasswordAuthorization(record, b)
		if err != nil {
			t.Fatal(err)
		}
		retained, original, ok := flow.OTPFirstPasswordSession()
		if !ok || retained != record || original != b {
			t.Fatal("original OTP source or action deadline changed")
		}
		if _, ordinary := flow.AuthenticatedSession(); ordinary {
			t.Fatal("OTP first-password custody widened ordinary session admission")
		}
		if _, ordinary := flow.PreAuthTransaction(); ordinary {
			t.Fatal("OTP source became a pending pre-auth flow")
		}
		if _, _, ordinary := flow.MFAContinuation(); ordinary {
			t.Fatal("OTP source became MFA continuation authority")
		}
		if _, err := otp.NewBoundSessionAuthorization(record); !errors.Is(err, otp.ErrInvalidAuthorization) {
			t.Fatal("existing verified-session constructor silently upgraded OTP")
		}
		c := firstPasswordContinuation(t, record, b)
		cb, _ := c.Bindings()
		if cb.Scope.Purpose != otp.PurposeStepUp || cb.Scope.TargetID != b.TargetID || cb.Scope.PolicyVersion != b.PolicyVersion || !b.IssuedAt.After(p.ValidUntil) {
			t.Fatal("new action borrowed login challenge lifetime or changed scope")
		}
		// Accessor projections are caller-owned, not a mutable authority object.
		original.TargetID = "other"
		_, again, _ := flow.OTPFirstPasswordSession()
		if again != b {
			t.Fatal("caller changed retained original binding")
		}
		for _, value := range []any{b, flow} {
			if _, err := json.Marshal(value); !errors.Is(err, otp.ErrSensitiveSerialization) {
				t.Fatal("implicit custody serialization allowed")
			}
			if got := fmt.Sprintf("%#v", value); got != "otp.OTPFirstPasswordBinding(redacted)" && got != "otp.FlowAuthorization(redacted)" {
				t.Fatal("custody diagnostics disclosed original scope")
			}
		}
	}
}

func TestOTPFirstPasswordAuthorizationRejectsForeignRoleAndInvalidCeiling(t *testing.T) {
	record, _ := firstPasswordOriginal(t, false)
	b := firstPasswordBinding(t, record)
	s, _ := record.Bindings()
	life, _ := record.Lifetime(b.IssuedAt)
	for _, test := range []struct {
		name string
		edit func(*otp.OTPFirstPasswordBinding)
	}{
		{"other-actor", func(b *otp.OTPFirstPasswordBinding) { b.ActorID = "other" }},
		{"service-account", func(b *otp.OTPFirstPasswordBinding) { b.ActorKind = authorization.SubjectServiceAccount }},
		{"api-key", func(b *otp.OTPFirstPasswordBinding) { b.ActorKind = authorization.SubjectAPIKey }},
		{"empty-actor", func(b *otp.OTPFirstPasswordBinding) { b.ActorID, b.ActorKind = "", "" }},
		{"empty-target", func(b *otp.OTPFirstPasswordBinding) { b.TargetID = "" }},
		{"malformed-target", func(b *otp.OTPFirstPasswordBinding) { b.TargetID = "target\n" }},
		{"empty-policy", func(b *otp.OTPFirstPasswordBinding) { b.PolicyID = "" }},
		{"malformed-policy", func(b *otp.OTPFirstPasswordBinding) { b.PolicyID = "policy\n" }},
		{"empty-action-epoch", func(b *otp.OTPFirstPasswordBinding) { b.PolicyVersion = 0 }},
		{"zero-issued", func(b *otp.OTPFirstPasswordBinding) { b.IssuedAt = time.Time{} }},
		{"before-source", func(b *otp.OTPFirstPasswordBinding) { b.IssuedAt = s.IssuedAt.Add(-time.Microsecond) }},
		{"source-expired", func(b *otp.OTPFirstPasswordBinding) {
			b.IssuedAt, b.ExpiresAt = life.ExpiresAt, life.ExpiresAt.Add(time.Minute)
		}},
		{"zero-deadline", func(b *otp.OTPFirstPasswordBinding) { b.ExpiresAt = time.Time{} }},
		{"empty-lifetime", func(b *otp.OTPFirstPasswordBinding) { b.ExpiresAt = b.IssuedAt }},
		{"past-source-deadline", func(b *otp.OTPFirstPasswordBinding) { b.ExpiresAt = life.ExpiresAt.Add(time.Microsecond) }},
		{"noncanonical-time", func(b *otp.OTPFirstPasswordBinding) { b.ExpiresAt = b.ExpiresAt.Add(time.Nanosecond) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			other := b
			test.edit(&other)
			if _, err := otp.NewOTPFirstPasswordAuthorization(record, other); !errors.Is(err, otp.ErrInvalidAuthorization) {
				t.Fatal("invalid first-password action custody admitted", err)
			}
		})
	}
	verified, _ := session.NewSession(originalSessionSpec(t))
	for _, original := range []session.Session{{}, verified} {
		if _, err := otp.NewOTPFirstPasswordAuthorization(original, b); !errors.Is(err, otp.ErrInvalidAuthorization) {
			t.Fatal("unselected source method admitted", err)
		}
	}
	if _, err := otp.NewFlowAuthorization(otp.FlowAuthorizationSpec{Kind: otp.FlowAuthorizationOTPFirstPassword, AuthenticatedSessionID: s.SessionID}); !errors.Is(err, otp.ErrInvalidAuthorization) {
		t.Fatal("scalar session possession manufactured complete action custody")
	}
}

func TestOTPFirstPasswordAuthorizationRejectsPhoneOrigin(t *testing.T) {
	for _, csrf := range []bool{false, true} {
		original, provenance := firstPasswordOriginal(t, csrf)
		s, _ := original.Bindings()
		provenance.IdentifierKind = identity.IdentifierPhone
		phone := firstPasswordRecord(t, s, provenance, csrf)
		if _, err := otp.NewOTPFirstPasswordAuthorization(phone, firstPasswordBinding(t, phone)); !errors.Is(err, otp.ErrInvalidAuthorization) {
			t.Fatal("phone-origin session entered the selected email-origin first-password profile", err)
		}
	}
}

func firstPasswordCommandScope(b otp.OTPFirstPasswordBinding) (identity.CommandBinding, identity.FeatureOperation) {
	// This is an explicitly test-only Password schema, not a declared native
	// Password implementation. The actual consumer must select its own schema.
	op := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set-test-only", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	command := identity.CommandBinding{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", TenantID: "tenant", UserID: "subject", ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: op.OperationID, PolicyID: b.PolicyID, PolicyVersion: b.PolicyVersion, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: "first-password", RecordID: b.TargetID}
	return command, op
}

func TestOTPFirstPasswordAttemptIsOnlyExactConsumingAction(t *testing.T) {
	record, _ := firstPasswordOriginal(t, false)
	b := firstPasswordBinding(t, record)
	c := firstPasswordContinuation(t, record, b)
	issuer, _ := otp.NewAttemptIssuer(7, [32]byte{9})
	code, _ := auth.NewOneTimeCode("123456")
	command, operation := firstPasswordCommandScope(b)
	a, err := issuer.PrepareForCommand(t.Context(), command, operation, c, otp.AttemptModeConsume, 1, code)
	if err != nil {
		t.Fatal("exact first-password consuming submission denied", err)
	}
	sealed, err := issuer.SealForCommand(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.RestoreForCommand(sealed, code); err != nil {
		t.Fatal("exact sealed custody could not restore", err)
	}
	if _, err := issuer.Prepare(context.Background(), c, otp.AttemptModeConsume, 1, code); !errors.Is(err, otp.ErrInvalidAttempt) {
		t.Fatal("unbound preparation borrowed first-password custody")
	}
	if _, err := issuer.PrepareForCommand(t.Context(), command, operation, c, otp.AttemptModeCheck, 1, code); !errors.Is(err, otp.ErrInvalidAttempt) {
		t.Fatal("nonconsuming check borrowed first-password custody")
	}
	for _, change := range []struct {
		name string
		edit func(*identity.CommandBinding, *identity.FeatureOperation)
	}{
		{"other-action", func(b *identity.CommandBinding, op *identity.FeatureOperation) {
			b.OperationID, op.OperationID = "identity.password.change", "identity.password.change"
		}},
		{"other-owner", func(_ *identity.CommandBinding, op *identity.FeatureOperation) { op.Owner = "identity/mfa" }},
		{"other-tenant", func(b *identity.CommandBinding, _ *identity.FeatureOperation) { b.TenantID = "other" }},
		{"other-user", func(b *identity.CommandBinding, _ *identity.FeatureOperation) { b.UserID, b.ActorID = "other", "other" }},
		{"other-actor", func(b *identity.CommandBinding, _ *identity.FeatureOperation) { b.ActorID = "other" }},
		{"non-user-role", func(b *identity.CommandBinding, _ *identity.FeatureOperation) {
			b.ActorKind = authorization.SubjectServiceAccount
		}},
		{"other-target", func(b *identity.CommandBinding, _ *identity.FeatureOperation) { b.RecordID = "other" }},
		{"other-policy", func(b *identity.CommandBinding, _ *identity.FeatureOperation) { b.PolicyID = "other" }},
		{"other-policy-epoch", func(b *identity.CommandBinding, _ *identity.FeatureOperation) { b.PolicyVersion++ }},
		{"omitted-target", func(b *identity.CommandBinding, op *identity.FeatureOperation) {
			b.RecordID, op.RecordRequirement = "", identity.FeatureRecordOmitted
		}},
	} {
		t.Run(change.name, func(t *testing.T) {
			b, op := command, operation
			change.edit(&b, &op)
			if _, err := issuer.PrepareForCommand(t.Context(), b, op, c, otp.AttemptModeConsume, 1, code); !errors.Is(err, otp.ErrInvalidAttempt) {
				t.Fatal("alien action borrowed first-password submission", err)
			}
		})
	}
}

func TestOTPFirstPasswordSealedRecordBindsOperationVersionPolicy(t *testing.T) {
	original, _ := firstPasswordOriginal(t, false)
	binding := firstPasswordBinding(t, original)
	continuation := firstPasswordContinuation(t, original, binding)
	command, operation := firstPasswordCommandScope(binding)
	issuer, _ := otp.NewAttemptIssuer(7, [32]byte{9})
	code, _ := auth.NewOneTimeCode("123456")
	policies := []identity.FeatureVersionPolicy{identity.FeatureVersionSequential, identity.FeatureVersionSnapshotImport, identity.FeatureVersionSequentialOrUnchanged}
	fingerprints := make(map[otp.AttemptFingerprint]bool)
	for _, policy := range policies {
		operation.VersionPolicy = policy
		attempt, err := issuer.PrepareForCommand(t.Context(), command, operation, continuation, otp.AttemptModeConsume, 1, code)
		if err != nil {
			t.Fatal("structurally valid version policy was replaced by a guessed Password policy", err)
		}
		sealed, err := issuer.SealForCommand(attempt)
		if err != nil {
			t.Fatal(err)
		}
		if err := issuer.VerifyCommandRecord(sealed); err != nil {
			t.Fatal("original exact operation could not verify", err)
		}
		if _, err := issuer.RestoreForCommand(sealed, code); err != nil {
			t.Fatal("original exact operation could not restore", err)
		}
		prepared, _ := attempt.Bindings()
		if fingerprints[prepared.Fingerprint] {
			t.Fatal("different operation version policies shared a first-password fingerprint")
		}
		fingerprints[prepared.Fingerprint] = true
		for _, replacement := range policies {
			if replacement == policy {
				continue
			}
			changed := sealed
			changed.Operation.VersionPolicy = replacement
			if err := issuer.VerifyCommandRecord(changed); !errors.Is(err, otp.ErrInvalidAttempt) {
				t.Fatal("sealed first-password record accepted changed operation version policy", err)
			}
			if _, err := issuer.RestoreForCommand(changed, code); !errors.Is(err, otp.ErrInvalidAttempt) {
				t.Fatal("first-password restoration accepted changed operation version policy", err)
			}
		}
	}
}

func TestOTPFirstPasswordContinuationRejectsOtherPurposeSubjectAndTarget(t *testing.T) {
	record, _ := firstPasswordOriginal(t, false)
	b := firstPasswordBinding(t, record)
	flow, err := otp.NewOTPFirstPasswordAuthorization(record, b)
	if err != nil {
		t.Fatal(err)
	}
	base, _ := firstPasswordContinuation(t, record, b).Bindings()
	base.Scope.AuthorizationBinding = [32]byte{}
	for _, change := range []struct {
		name string
		edit func(*otp.DigestScopeSpec)
	}{
		{"other-tenant", func(s *otp.DigestScopeSpec) { s.TenantID = "other" }},
		{"other-subject", func(s *otp.DigestScopeSpec) { s.SubjectID = "other" }},
		{"empty-subject", func(s *otp.DigestScopeSpec) { s.SubjectID = "" }},
		{"other-target", func(s *otp.DigestScopeSpec) { s.TargetID = "other" }},
		{"other-action-epoch", func(s *otp.DigestScopeSpec) { s.PolicyVersion++ }},
		{"sms", func(s *otp.DigestScopeSpec) { s.Channel = otp.ChannelSMS }},
	} {
		t.Run(change.name, func(t *testing.T) {
			scope := base.Scope
			change.edit(&scope)
			if _, err := otp.NewContinuation(scope, flow, session.RememberPolicy{}); !errors.Is(err, otp.ErrInvalidAuthorization) {
				t.Fatal("foreign first-password continuation admitted", err)
			}
		})
	}
	for _, purpose := range []otp.Purpose{otp.PurposeSignin, otp.PurposeMFA, otp.PurposePasswordReset, otp.PurposeEmailChange, otp.PurposeEmailVerification, otp.PurposePhoneVerification} {
		scope := base.Scope
		scope.Purpose = purpose
		if _, err := otp.NewContinuation(scope, flow, session.RememberPolicy{}); !errors.Is(err, otp.ErrInvalidAuthorization) {
			t.Fatal("other purpose borrowed first-password custody", err)
		}
	}
	if _, err := otp.NewContinuation(base.Scope, flow, rememberPolicy(t)); !errors.Is(err, otp.ErrInvalidAuthorization) {
		t.Fatal("step-up acquired a session remember choice")
	}
}

func TestOTPFirstPasswordDigestAndSealCommitCompleteOriginalProvenance(t *testing.T) {
	original, provenance := firstPasswordOriginal(t, false)
	s, _ := original.Bindings()
	b := firstPasswordBinding(t, original)
	c := firstPasswordContinuation(t, original, b)
	cb, _ := c.Bindings()
	verifier, _ := otp.NewVerifier(7, map[uint32][32]byte{7: {9}})
	code, _ := auth.NewOneTimeCode("123456")
	scope, _ := c.DigestScope()
	digest, _ := verifier.Digest(scope, code)
	issuer, _ := otp.NewAttemptIssuer(7, [32]byte{9})
	command, operation := firstPasswordCommandScope(b)
	attempt, err := issuer.PrepareForCommand(t.Context(), command, operation, c, otp.AttemptModeConsume, 1, code)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := issuer.SealForCommand(attempt)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct {
		name string
		edit func(*session.SessionSpec, *session.OTPAuthenticationSpec, *otp.OTPFirstPasswordBinding)
	}{
		{"source-session", func(s *session.SessionSpec, _ *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			s.SessionID = "other"
		}},
		{"source-family", func(s *session.SessionSpec, _ *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			s.FamilyID = "other"
		}},
		{"source-audience", func(s *session.SessionSpec, _ *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			s.Audience = "other"
		}},
		{"lookup-key", func(s *session.SessionSpec, _ *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			s.Lookup.KeyVersion++
		}},
		{"lookup-digest", func(s *session.SessionSpec, _ *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			s.Lookup.Sum[1]++
		}},
		{"session-issued", func(s *session.SessionSpec, _ *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			s.IssuedAt = s.IssuedAt.Add(-time.Microsecond)
		}},
		{"session-activity", func(s *session.SessionSpec, _ *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			s.LastActivityAt = s.LastActivityAt.Add(time.Microsecond)
		}},
		{"login-command", func(_ *session.SessionSpec, p *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			p.CommandID = "BAQEBAQEBAQEBAQEBAQEBA"
		}},
		{"login-send", func(_ *session.SessionSpec, p *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			p.SendCommandID = "BAQEBAQEBAQEBAQEBAQEBA"
		}},
		{"login-challenge", func(_ *session.SessionSpec, p *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			p.ChallengeID = "other"
		}},
		{"login-attempt", func(_ *session.SessionSpec, p *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			p.AttemptID = "BAQEBAQEBAQEBAQEBAQEBA"
		}},
		{"login-identifier", func(_ *session.SessionSpec, p *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			p.IdentifierID = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
		}},
		{"login-identifier-version", func(_ *session.SessionSpec, p *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			p.IdentifierVersion++
		}},
		{"login-verification-version", func(_ *session.SessionSpec, p *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			p.VerificationVersion++
		}},
		{"login-authenticated", func(_ *session.SessionSpec, p *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			p.AuthenticatedAt = p.AuthenticatedAt.Add(-time.Microsecond)
		}},
		{"login-expiry", func(_ *session.SessionSpec, p *session.OTPAuthenticationSpec, _ *otp.OTPFirstPasswordBinding) {
			p.ValidUntil = p.ValidUntil.Add(time.Microsecond)
		}},
		{"action-target", func(_ *session.SessionSpec, _ *session.OTPAuthenticationSpec, b *otp.OTPFirstPasswordBinding) {
			b.TargetID = "other"
		}},
		{"action-policy", func(_ *session.SessionSpec, _ *session.OTPAuthenticationSpec, b *otp.OTPFirstPasswordBinding) {
			b.PolicyID = "other"
		}},
		{"action-policy-epoch", func(_ *session.SessionSpec, _ *session.OTPAuthenticationSpec, b *otp.OTPFirstPasswordBinding) {
			b.PolicyVersion++
		}},
		{"action-issued", func(_ *session.SessionSpec, _ *session.OTPAuthenticationSpec, b *otp.OTPFirstPasswordBinding) {
			b.IssuedAt = b.IssuedAt.Add(-time.Microsecond)
		}},
		{"action-deadline", func(_ *session.SessionSpec, _ *session.OTPAuthenticationSpec, b *otp.OTPFirstPasswordBinding) {
			b.ExpiresAt = b.ExpiresAt.Add(-time.Microsecond)
		}},
	} {
		t.Run(change.name, func(t *testing.T) {
			otherSource, p, binding := s, provenance, b
			change.edit(&otherSource, &p, &binding)
			other := firstPasswordContinuation(t, firstPasswordRecord(t, otherSource, p, false), binding)
			otherBinding, _ := other.Bindings()
			otherScope, _ := other.DigestScope()
			otherDigest, err := verifier.Digest(otherScope, code)
			if err != nil || otherBinding.Scope.AuthorizationBinding == cb.Scope.AuthorizationBinding || otherDigest.Storage() == digest.Storage() {
				t.Fatal("changed original source/action shared authorization or code digest", err)
			}
			changedSeal := sealed
			changedSeal.Attempt.Continuation = other
			if err := issuer.VerifyCommandRecord(changedSeal); !errors.Is(err, otp.ErrInvalidAttempt) {
				t.Fatal("sealed submission accepted changed source/action", err)
			}
		})
	}
	for i, dimension := range []string{"global", "tenant", "user", "identifier", "credential", "family", "session", "authorization"} {
		for _, keyChange := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/key-%t", dimension, keyChange), func(t *testing.T) {
				other := s
				a, _ := other.Authority.Bindings()
				fields := []*session.AuthorityBinding{&a.Global, &a.Tenant, &a.User, &a.Identifier, &a.Credential, &a.SessionFamily, &a.Session, &a.Authorization}
				if keyChange {
					fields[i].ScopeKey += ":other"
				} else {
					fields[i].Version++
					if i == 5 {
						other.FamilyVersion++
					}
					if i == 6 {
						other.Version++
					}
				}
				other.Authority, _ = session.NewAuthoritySnapshot(a)
				changed := firstPasswordContinuation(t, firstPasswordRecord(t, other, provenance, false), b)
				bindings, _ := changed.Bindings()
				if bindings.Scope.AuthorizationBinding == cb.Scope.AuthorizationBinding {
					t.Fatal("changed source authority key/epoch shared commitment")
				}
			})
		}
	}
	withCSRF, _ := firstPasswordOriginal(t, true)
	csrfBindings, _ := firstPasswordContinuation(t, withCSRF, b).Bindings()
	if csrfBindings.Scope.AuthorizationBinding == cb.Scope.AuthorizationBinding {
		t.Fatal("CSRF presence shared tokenless first-password domain")
	}
	for _, change := range []session.CSRFStateSpec{
		{Binding: session.CSRFBinding{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: s.Version}, KeyVersion: 4, Digest: [32]byte{9}},
		{Binding: session.CSRFBinding{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: s.Version}, KeyVersion: 3, Digest: [32]byte{10}},
	} {
		state, err := session.NewCSRFState(change)
		if err != nil {
			t.Fatal(err)
		}
		changed, err := session.NewSessionWithOTPAndCSRF(s, withCSRF.OTPAuthentication(), state)
		if err != nil {
			t.Fatal(err)
		}
		bindings, _ := firstPasswordContinuation(t, changed, b).Bindings()
		if bindings.Scope.AuthorizationBinding == csrfBindings.Scope.AuthorizationBinding {
			t.Fatal("changed original synchronizer shared first-password commitment")
		}
	}
}

func TestOTPFirstPasswordChallengeKeepsOriginalDeadlineAndExistingOneUsePolicy(t *testing.T) {
	record, _ := firstPasswordOriginal(t, false)
	b := firstPasswordBinding(t, record)
	c := firstPasswordContinuation(t, record, b)
	profile, err := otp.NewCodeProfile(otp.CodeProfileSpec{Purpose: otp.PurposeStepUp, Alphabet: "0123456789", Length: 6, TTL: 5 * time.Minute, ResendInterval: time.Minute, MaximumSends: 5, Attempts: 5, Replacement: otp.ReplacePrevious})
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := otp.NewAttemptPolicy(profile, otp.CheckPolicySpec{LockoutAfter: time.Minute})
	verifier, _ := otp.NewVerifier(7, map[uint32][32]byte{7: {9}})
	code, _ := auth.NewOneTimeCode("123456")
	scope, _ := c.DigestScope()
	digest, err := verifier.Digest(scope, code)
	if err != nil {
		t.Fatal(err)
	}
	spec := otp.ChallengeSpec{Continuation: c, Policy: policy, Digest: digest.Storage(), IssuedAt: b.IssuedAt, ExpiresAt: b.ExpiresAt, State: otp.ChallengeIssued, Version: 1}
	challenge, err := otp.NewChallenge(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*otp.ChallengeSpec)
	}{
		{"before-original-sample", func(s *otp.ChallengeSpec) { s.IssuedAt = b.IssuedAt.Add(-time.Microsecond) }},
		{"renewed-original-deadline", func(s *otp.ChallengeSpec) { s.ExpiresAt = b.ExpiresAt.Add(time.Microsecond) }},
		{"enabled-metered-checks", func(s *otp.ChallengeSpec) {
			s.Policy, _ = otp.NewAttemptPolicy(profile, otp.CheckPolicySpec{Enabled: true, MaximumChecks: 1, LockoutAfter: time.Minute})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := spec
			test.edit(&changed)
			if _, err := otp.NewChallenge(changed); !errors.Is(err, otp.ErrInvalidChallenge) {
				t.Fatal("first-password challenge exceeded original custody", err)
			}
		})
	}
	issuer, _ := otp.NewAttemptIssuer(7, [32]byte{9})
	command, operation := firstPasswordCommandScope(b)
	attempt, err := issuer.PrepareForCommand(t.Context(), command, operation, c, otp.AttemptModeConsume, 1, code)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := verifier.EvaluateAttempt(challenge, attempt, b.IssuedAt.Add(time.Second))
	if err != nil || decision.Outcome != otp.AttemptReserved || decision.State != otp.ChallengeReserved || decision.UsedAttempts != 1 || decision.Checks != 0 {
		t.Fatal("existing consuming policy did not propose the sole reservation", err)
	}
	// This is an immutable policy proposal, not a durable replay receipt. The
	// native owner must commit it and consult its existing journal before retry.
	spec.State, spec.Version, spec.UsedAttempts = decision.State, decision.Version, decision.UsedAttempts
	reserved, err := otp.NewChallenge(spec)
	if err != nil {
		t.Fatal(err)
	}
	command.CommandID = "BQUFBQUFBQUFBQUFBQUFBQ"
	second, err := issuer.PrepareForCommand(t.Context(), command, operation, c, otp.AttemptModeConsume, spec.Version, code)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := verifier.EvaluateAttempt(reserved, second, b.IssuedAt.Add(2*time.Second))
	if err != nil || denied.Outcome != otp.AttemptDenied || denied.State != otp.ChallengeReserved || denied.UsedAttempts != 1 {
		t.Fatal("reserved challenge admitted a second consuming attempt", err)
	}
	expired, err := verifier.EvaluateAttempt(challenge, attempt, b.ExpiresAt)
	if err != nil || expired.Outcome != otp.AttemptExpired {
		t.Fatal("exclusive original action deadline did not expire", err)
	}
}
