package otp_test

import (
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

func TestPhoneSignupAttemptRequiresOriginalFlowAndDistinctConsumingCommand(t *testing.T) {
	scope, spec := phoneSignupAuthorizationFixture(t)
	scope.ChallengeID = "AgICAgICAgICAgICAgICAg"
	original := phoneSignupOriginal(t, spec)
	continuation, err := otp.NewPhoneSignupContinuation(scope, original, spec.Binding.Intent.Remember)
	if err != nil {
		t.Fatal(err)
	}
	operation := identity.FeatureOperation{
		Owner: "identity/phone", OperationID: "identity.phone.verify",
		SchemaID: "identity.phone.verify.signup.native-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow,
	}
	binding := identity.CommandBinding{
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: spec.Binding.Intent.TenantID,
		AnonymousFlowID: string(spec.Binding.ID), ActorID: "service", ActorKind: authorization.SubjectServiceAccount,
		OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		PolicyID: "policy", PolicyVersion: scope.PolicyVersion, CorrelationID: "correlation",
		RecordID: "AQEBAQEBAQEBAQEBAQEBAQ",
	}
	issuer, err := otp.NewAttemptIssuer(1, [32]byte{8})
	if err != nil {
		t.Fatal(err)
	}
	code, _ := auth.NewOneTimeCode("123456")
	prepare := func(b identity.CommandBinding, op identity.FeatureOperation, mode otp.AttemptMode) error {
		_, err := issuer.PrepareForCommand(context.Background(), b, op, continuation, mode, 1, code)
		return err
	}
	if err := prepare(binding, operation, otp.AttemptModeConsume); err != nil {
		t.Errorf("original signup Verify: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*identity.CommandBinding, *identity.FeatureOperation, *otp.AttemptMode)
	}{
		{"wrong original flow", func(b *identity.CommandBinding, _ *identity.FeatureOperation, _ *otp.AttemptMode) {
			b.AnonymousFlowID = "AgICAgICAgICAgICAgICAg"
		}},
		{"original send command", func(b *identity.CommandBinding, _ *identity.FeatureOperation, _ *otp.AttemptMode) {
			b.CommandID, b.RecordID = identity.CommandID(scope.ChallengeID), scope.ChallengeID
		}},
		{"workflow target instead of command record", func(b *identity.CommandBinding, _ *identity.FeatureOperation, _ *otp.AttemptMode) {
			b.RecordID = scope.TargetID
		}},
		{"ordinary phone verification", func(b *identity.CommandBinding, op *identity.FeatureOperation, _ *otp.AttemptMode) {
			op.SchemaID = "identity.phone.verify.native-v1"
			b.SchemaID, b.RecordID = op.SchemaID, scope.TargetID
		}},
		{"policy mismatch", func(b *identity.CommandBinding, _ *identity.FeatureOperation, _ *otp.AttemptMode) { b.PolicyVersion++ }},
		{"check mode", func(_ *identity.CommandBinding, _ *identity.FeatureOperation, mode *otp.AttemptMode) {
			*mode = otp.AttemptModeCheck
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, op, mode := binding, operation, otp.AttemptModeConsume
			tc.change(&b, &op, &mode)
			if err := prepare(b, op, mode); !errors.Is(err, otp.ErrInvalidAttempt) {
				t.Fatalf("mismatched signup accepted: %v", err)
			}
		})
	}
}

func phoneSignupAuthorizationFixture(t *testing.T) (otp.DigestScopeSpec, session.PreAuthTransactionSpec) {
	t.Helper()
	original := boundPreAuthSpec(t)
	original.Binding.Intent.Action = "identity.phone.verify"
	original.Binding.Intent.IdentifierBinding = [32]byte{17}
	scope := digestScopeSpec(t)
	scope.AuthorizationBinding = [32]byte{}
	scope.Purpose, scope.Channel, scope.SubjectID = otp.PurposePhoneVerification, otp.ChannelSMS, ""
	scope.TargetID = original.Binding.Intent.Action
	scope.PolicyVersion = original.Binding.Intent.PolicyVersion
	destination, err := otp.NewDestinationInput("+358401234567")
	if err != nil {
		t.Fatal(err)
	}
	scope.Destination = destination
	return scope, original
}

func phoneSignupOriginal(t *testing.T, spec session.PreAuthTransactionSpec) session.PreAuthTransaction {
	t.Helper()
	original, err := session.NewPreAuthTransaction(spec)
	if err != nil {
		t.Fatal("original pre-auth fixture", err)
	}
	return original
}

func TestPhoneSignupContinuationConservesOriginalPreAuthAndRemember(t *testing.T) {
	for _, choice := range []session.RememberChoice{session.BrowserSession, session.PersistentSession} {
		t.Run(fmt.Sprint(choice), func(t *testing.T) {
			scope, spec := phoneSignupAuthorizationFixture(t)
			policy, err := spec.Binding.Intent.Remember.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			policy.Choice = choice
			spec.Binding.Intent.Remember, err = session.NewRememberPolicy(policy)
			if err != nil {
				t.Fatal(err)
			}
			original := phoneSignupOriginal(t, spec)
			continuation, err := otp.NewPhoneSignupContinuation(scope, original, spec.Binding.Intent.Remember)
			if err != nil {
				t.Fatal("explicit public phone signup denied", err)
			}
			bound, err := continuation.Bindings()
			if err != nil || bound.RememberPolicy != spec.Binding.Intent.Remember || bound.Scope.AuthorizationBinding == ([32]byte{}) {
				t.Fatal("original remember custody lost", err)
			}
			retained, ok := bound.Authorization.PreAuthTransaction()
			if !ok || retained != original {
				t.Fatal("complete original pre-auth custody lost")
			}
			flow, err := bound.Authorization.Bindings()
			if err != nil || flow.Kind != otp.FlowAuthorizationPreAuthTransaction || flow.PreAuthTransactionID != spec.Binding.ID || flow.AuthenticatedSessionID != "" {
				t.Fatal("signup acquired another authorization kind", err)
			}
			unbound := bound.Scope
			unbound.AuthorizationBinding = [32]byte{}
			if unbound != scope {
				t.Fatal("original OTP scope changed")
			}
			if digest, err := continuation.DigestScope(); err != nil || digest == (otp.DigestScope{}) {
				t.Fatal("signup has no complete digest scope", err)
			}
			bound.Scope.TargetID = "other"
			again, _ := continuation.Bindings()
			if again.Scope.TargetID != scope.TargetID {
				t.Fatal("returned projection mutated frozen signup custody")
			}
		})
	}
}

func TestPhoneSignupContinuationRejectsWrongScopeAndRemember(t *testing.T) {
	scope, spec := phoneSignupAuthorizationFixture(t)
	original := phoneSignupOriginal(t, spec)
	for name, change := range map[string]func(*otp.DigestScopeSpec){
		"foreign tenant":              func(s *otp.DigestScopeSpec) { s.TenantID = "foreign" },
		"existing subject":            func(s *otp.DigestScopeSpec) { s.SubjectID = "user" },
		"signin purpose":              func(s *otp.DigestScopeSpec) { s.Purpose = otp.PurposeSignin },
		"email verification purpose":  func(s *otp.DigestScopeSpec) { s.Purpose = otp.PurposeEmailVerification },
		"reset purpose":               func(s *otp.DigestScopeSpec) { s.Purpose = otp.PurposePasswordReset },
		"MFA purpose":                 func(s *otp.DigestScopeSpec) { s.Purpose = otp.PurposeMFA },
		"email channel":               func(s *otp.DigestScopeSpec) { s.Channel = otp.ChannelEmail },
		"send target":                 func(s *otp.DigestScopeSpec) { s.TargetID = "identity.phone.send-verification" },
		"another target":              func(s *otp.DigestScopeSpec) { s.TargetID = "phone" },
		"policy version":              func(s *otp.DigestScopeSpec) { s.PolicyVersion++ },
		"caller authorization digest": func(s *otp.DigestScopeSpec) { s.AuthorizationBinding = [32]byte{1} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := scope
			change(&changed)
			if _, err := otp.NewPhoneSignupContinuation(changed, original, spec.Binding.Intent.Remember); !errors.Is(err, otp.ErrInvalidAuthorization) {
				t.Fatal("signup accepted mismatched scope", err)
			}
		})
	}
	if _, err := otp.NewPhoneSignupContinuation(scope, session.PreAuthTransaction{}, spec.Binding.Intent.Remember); !errors.Is(err, otp.ErrInvalidAuthorization) {
		t.Fatal("zero original pre-auth accepted", err)
	}
	policy, _ := spec.Binding.Intent.Remember.Bindings()
	for name, change := range map[string]func(*session.RememberPolicySpec){
		"choice":            func(p *session.RememberPolicySpec) { p.Choice = session.PersistentSession },
		"absolute lifetime": func(p *session.RememberPolicySpec) { p.AbsoluteTTL -= time.Second },
		"idle lifetime":     func(p *session.RememberPolicySpec) { p.IdleTTL -= time.Second },
		"refresh":           func(p *session.RememberPolicySpec) { p.RefreshAfter -= time.Second },
		"freshness":         func(p *session.RememberPolicySpec) { p.FreshFor += time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			changed := policy
			change(&changed)
			remember, err := session.NewRememberPolicy(changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = otp.NewPhoneSignupContinuation(scope, original, remember); !errors.Is(err, otp.ErrInvalidAuthorization) {
				t.Fatal("signup changed original remember policy", err)
			}
		})
	}
	if _, err := otp.NewPhoneSignupContinuation(scope, original, session.RememberPolicy{}); !errors.Is(err, otp.ErrInvalidAuthorization) {
		t.Fatal("signup omitted original remember policy", err)
	}
	for name, change := range map[string]func(*session.PreAuthTransactionSpec){
		"unbound number": func(p *session.PreAuthTransactionSpec) { p.Binding.Intent.IdentifierBinding = [32]byte{} },
		"signin action":  func(p *session.PreAuthTransactionSpec) { p.Binding.Intent.Action = "identity.phone.signin" },
		"send action":    func(p *session.PreAuthTransactionSpec) { p.Binding.Intent.Action = "identity.phone.send-verification" },
		"recovery purpose": func(p *session.PreAuthTransactionSpec) {
			p.Binding.Intent.Purpose = session.PreAuthPhonePasswordRecovery
			p.Binding.Intent.Action = "identity.phone.password-reset-request"
			p.Binding.Intent.Remember = session.RememberPolicy{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := spec
			change(&changed)
			if _, err := otp.NewPhoneSignupContinuation(scope, phoneSignupOriginal(t, changed), changed.Binding.Intent.Remember); !errors.Is(err, otp.ErrInvalidAuthorization) {
				t.Fatal("signup accepted another original profile", err)
			}
		})
	}
}

func TestPhoneSignupContinuationCommitsCompleteOriginalAndScope(t *testing.T) {
	scope, original := phoneSignupAuthorizationFixture(t)
	verifier, err := otp.NewVerifier(1, map[uint32][32]byte{1: {7}})
	if err != nil {
		t.Fatal(err)
	}
	code, err := auth.NewOneTimeCode("123456")
	if err != nil {
		t.Fatal(err)
	}
	digest := func(s otp.DigestScopeSpec, p session.PreAuthTransactionSpec) otp.StoredCodeDigest {
		t.Helper()
		continuation, err := otp.NewPhoneSignupContinuation(s, phoneSignupOriginal(t, p), p.Binding.Intent.Remember)
		if err != nil {
			t.Fatal(err)
		}
		scoped, err := continuation.DigestScope()
		if err != nil {
			t.Fatal(err)
		}
		result, err := verifier.Digest(scoped, code)
		if err != nil {
			t.Fatal(err)
		}
		return result.Storage()
	}
	want := digest(scope, original)
	for name, change := range map[string]func(*session.PreAuthTransactionSpec){
		"pre-auth ID":       func(p *session.PreAuthTransactionSpec) { p.Binding.ID = "AgICAgICAgICAgICAgICAg" },
		"tenant":            func(p *session.PreAuthTransactionSpec) { p.Binding.Intent.TenantID = "foreign" },
		"number commitment": func(p *session.PreAuthTransactionSpec) { p.Binding.Intent.IdentifierBinding[1]++ },
		"origin":            func(p *session.PreAuthTransactionSpec) { p.Binding.Intent.Origin = "https://other.test" },
		"callback":          func(p *session.PreAuthTransactionSpec) { p.Binding.Intent.CallbackURL = "" },
		"nonce":             func(p *session.PreAuthTransactionSpec) { p.Binding.Intent.Nonce[1]++ },
		"policy ID":         func(p *session.PreAuthTransactionSpec) { p.Binding.Intent.PolicyID = "other" },
		"policy version":    func(p *session.PreAuthTransactionSpec) { p.Binding.Intent.PolicyVersion++ },
		"issued time":       func(p *session.PreAuthTransactionSpec) { p.Binding.IssuedAt = p.Binding.IssuedAt.Add(time.Nanosecond) },
		"expiry": func(p *session.PreAuthTransactionSpec) {
			p.Binding.ExpiresAt = p.Binding.ExpiresAt.Add(time.Nanosecond)
		},
		"cookie key version": func(p *session.PreAuthTransactionSpec) { p.Cookie.KeyVersion++ },
		"cookie digest":      func(p *session.PreAuthTransactionSpec) { p.Cookie.Sum[1]++ },
		"record version":     func(p *session.PreAuthTransactionSpec) { p.Version++ },
		"remember": func(p *session.PreAuthTransactionSpec) {
			spec, _ := p.Binding.Intent.Remember.Bindings()
			spec.Choice = session.PersistentSession
			p.Binding.Intent.Remember, _ = session.NewRememberPolicy(spec)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := original
			change(&changed)
			selected := scope
			selected.TenantID = string(changed.Binding.Intent.TenantID)
			selected.PolicyVersion = changed.Binding.Intent.PolicyVersion
			if digest(selected, changed) == want {
				t.Fatal("changed original pre-auth reused signup code digest")
			}
		})
	}
	for name, change := range map[string]func(*otp.DigestScopeSpec){
		"destination": func(s *otp.DigestScopeSpec) { s.Destination, _ = otp.NewDestinationInput("+358409876543") },
		"challenge":   func(s *otp.DigestScopeSpec) { s.ChallengeID = "other" },
		"generation":  func(s *otp.DigestScopeSpec) { s.Generation++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := scope
			change(&changed)
			if digest(changed, original) == want {
				t.Fatal("changed OTP scope reused signup code digest")
			}
		})
	}
}

func TestPhoneSignupContinuationAuthorizationVector(t *testing.T) {
	scope, spec := phoneSignupAuthorizationFixture(t)
	continuation, err := otp.NewPhoneSignupContinuation(scope, phoneSignupOriginal(t, spec), spec.Binding.Intent.Remember)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := continuation.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	// Independent Ruby SHA-256 over the literal v11 frame, using network-order
	// length/version fields and the fixture's exact original pre-auth values.
	if fmt.Sprintf("%x", bound.Scope.AuthorizationBinding) != "bc4667caf6d8a6b9086ab3180fd2bd9941c6b4b184a2eaed9b374daad1264070" {
		t.Fatal("phone signup authorization framing changed")
	}
	for name, change := range map[string]func(*otp.DigestScopeSpec){
		"missing destination": func(s *otp.DigestScopeSpec) { s.Destination = otp.DestinationInput{} },
		"missing challenge":   func(s *otp.DigestScopeSpec) { s.ChallengeID = "" },
		"zero generation":     func(s *otp.DigestScopeSpec) { s.Generation = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := scope
			change(&changed)
			if _, err := otp.NewPhoneSignupContinuation(changed, phoneSignupOriginal(t, spec), spec.Binding.Intent.Remember); !errors.Is(err, otp.ErrInvalidDigest) {
				t.Fatal("signup skipped ordinary OTP scope validation", err)
			}
		})
	}
}

func TestPhoneSignupContinuationDoesNotUpgradeLegacyOrEnrollment(t *testing.T) {
	scope, spec := phoneSignupAuthorizationFixture(t)
	original := phoneSignupOriginal(t, spec)
	signup, err := otp.NewPhoneSignupContinuation(scope, original, spec.Binding.Intent.Remember)
	if err != nil {
		t.Fatal(err)
	}
	selected, _ := signup.Bindings()
	bound, _ := otp.NewBoundPreAuthAuthorization(original)
	legacy, _ := otp.NewFlowAuthorization(otp.FlowAuthorizationSpec{Kind: otp.FlowAuthorizationPreAuthTransaction, PreAuthTransactionID: spec.Binding.ID})
	for _, authorization := range []otp.FlowAuthorization{bound, legacy} {
		if _, err := otp.NewContinuation(scope, authorization, spec.Binding.Intent.Remember); !errors.Is(err, otp.ErrInvalidAuthorization) {
			t.Fatal("ordinary constructor implicitly enabled public phone signup", err)
		}
		enrollment, err := otp.NewContinuation(scope, authorization, session.RememberPolicy{})
		if err != nil {
			t.Fatal("ordinary zero-remember behavior changed", err)
		}
		other, _ := enrollment.Bindings()
		if other.Scope.AuthorizationBinding == selected.Scope.AuthorizationBinding {
			t.Fatal("signup borrowed an ordinary authorization digest profile")
		}
	}
	for _, value := range []any{signup, selected, selected.Authorization} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%q", "%x"} {
			if !strings.Contains(fmt.Sprintf(verb, value), "redacted") {
				t.Fatal("signup diagnostic disclosed custody")
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, otp.ErrSensitiveSerialization) {
			t.Fatal("signup JSON disclosed custody", err)
		}
		if _, err := value.(encoding.TextMarshaler).MarshalText(); !errors.Is(err, otp.ErrSensitiveSerialization) {
			t.Fatal("signup text disclosed custody", err)
		}
	}
}
