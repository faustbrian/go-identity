package reference

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
)

// mfaStepSkew is the database clock's offset from the application clock that
// stamped the continuation and pre-auth flow: trailing, leading, and
// trailing beyond identity.MaximumStampLead.
var mfaStepSkew = []struct {
	name     string
	database time.Duration
	admitted bool
}{
	{"database trails by 2s", -2 * time.Second, true},
	{"database leads by 100ms", 100 * time.Millisecond, true},
	{"database trails beyond the maximum lead", -identity.MaximumStampLead - time.Second, false},
}

// admittedNativeTOTPPhase is the native TOTP step with protected risk
// custody admitted and its continuation stamped at issuedAt.
func admittedNativeTOTPPhase(t *testing.T, issuedAt time.Time) *magicTOTPPhase {
	t.Helper()
	r := nativeTOTPRequest(t)
	policy, counterKeys := routerPolicy(t)
	coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Keys: counterKeys, Clock: time.Now, Timeout: time.Second, Store: routedCounterStore(func(context.Context, risk.CounterCommand) (risk.CounterResult, error) {
		t.Fatal("MFA provider preparation dispatched nontransactional counters")
		return risk.CounterResult{}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	evaluation, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Clock: time.Now, Timeout: time.Second, Counters: &coordinator})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := risk.NewEvidenceKey(1, bytes.Repeat([]byte{71}, 32), bytes.Repeat([]byte{72}, 32))
	cfg := risk.ProtectedProviderAdmissionCustodyConfig{Evaluation: evaluation, ConfigurationID: "mfa-risk-v1", Keys: []risk.EvidenceKey{key}}
	custody, err := risk.NewProtectedProviderAdmissionCustody(cfg)
	if err != nil {
		t.Fatal(err)
	}
	counters, err := riskpg.NewRepository(riskpg.Config{Schema: "risk", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"test": bytes.Repeat([]byte{73}, 32)}, CurrentEnvelopeKey: "test", CommandCounters: &risk.CommandCounterPolicyConfig{Policy: policy, Keys: counterKeys}})
	if err != nil {
		t.Fatal(err)
	}
	state := &magicLinkTOTPState{config: MagicLinkTOTPCompletionConfig{ConfigurationID: "native-totp-v1", PolicyID: "magic-login", ComparisonKeyVersion: 1, Risk: cfg, Coordinator: kernel.CoordinatorConfig{AdmissionPolicy: &kernel.CommandQueryPolicy{PolicyVersion: 9}}}, custody: custody, counters: counters}
	command, err := state.originalCommand(r, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	remember, _ := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	continuation, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: mfa.ContinuationID(r.ChallengeID), PrimaryProofID: "primary", PrimaryProofDigest: [32]byte{1}, PrimaryProofExpiresAt: issuedAt.Add(2 * time.Minute), TenantID: r.TenantID, SubjectID: "subject", SourcePreAuthID: r.PreAuthID, Origin: r.Origin, AllowedMethods: []string{"totp"}, PolicyVersion: 9, FactorVersion: 7, RememberPolicy: remember, Purpose: "identity.mfa.complete", Audience: "identity", IssuedAt: issuedAt, ExpiresAt: issuedAt.Add(time.Minute), MaxAttempts: 3, AttemptsRemaining: 3, State: mfa.Pending, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	scope, _ := continuation.Bindings()
	p := &magicTOTPPhase{state: state, input: &magicTOTPInput{request: r, command: command, continuation: continuation, scope: scope, recipient: kernel.RecipientRecord{User: identity.User{ID: "subject"}}, child: kernel.CapabilityPlan{CapabilityID: string(r.ChallengeID), Purpose: "identity.mfa.complete", MaxUses: 1}}}
	if err := p.admitRisk(t.Context()); err != nil {
		t.Fatal("native protected provider admission unavailable", err)
	}
	return p
}

// The TOTP and recovery-code step reads database time in kernel work and
// judges a continuation the password primary stamped on the application
// clock.
func TestNativeTOTPCheckAcrossClocks(t *testing.T) {
	stamped := time.Now().UTC().Truncate(time.Second)
	p := admittedNativeTOTPPhase(t, stamped)
	for _, tc := range mfaStepSkew {
		err := p.check(t.Context(), stamped.Add(tc.database))
		if tc.admitted && err != nil || !tc.admitted && !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal(tc.name, err)
		}
	}
	if err := p.check(t.Context(), stamped.Add(time.Minute)); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("expired continuation admitted", err)
	}
}

// mfaOTPFixture is a password-primary pre-auth flow stamped at stamped and
// the native MFA OTP continuation bound to it.
type mfaOTPFixture struct {
	key        session.DigestKey
	cookie     auth.BearerCredential
	flow       session.PreAuthTransaction
	binding    otp.MFAFlowBinding
	native     otp.Continuation
	stamped    time.Time
	continueID mfa.ContinuationID
}

func newMFAOTPFixture(t *testing.T, stamped time.Time) mfaOTPFixture {
	t.Helper()
	const raw = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"
	token, err := session.ParseToken(raw)
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(7, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 10 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	pre := session.PreAuthBinding{ID: "AQEBAQEBAQEBAQEBAQEBAQ", Intent: session.PreAuthIntent{TenantID: "tenant", Action: "identity.password.signin", Origin: "https://identity.test", CallbackURL: "https://app.test/return", Nonce: [32]byte{1}, Remember: remember, PolicyID: "login-policy", PolicyVersion: 3}, IssuedAt: stamped, ExpiresAt: stamped.Add(5 * time.Minute)}
	digest, err := token.PreAuthDigest(key, pre)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: pre, Cookie: digest, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	binding := otp.MFAFlowBinding{PrimaryCommandID: "AgICAgICAgICAgICAgICAg", ContinuationID: "AwMDAwMDAwMDAwMDAwMDAw", ScopeDigest: [32]byte{1}, SubjectID: "subject"}
	authorization, err := otp.NewMFAFlowAuthorization(flow, binding)
	if err != nil {
		t.Fatal(err)
	}
	destination, err := otp.NewDestinationInput("user@example.test")
	if err != nil {
		t.Fatal(err)
	}
	native, err := otp.NewContinuation(otp.DigestScopeSpec{TenantID: "tenant", Purpose: otp.PurposeMFA, SubjectID: string(binding.SubjectID), Channel: otp.ChannelEmail, Destination: destination, ChallengeID: "challenge", TargetID: string(binding.ContinuationID), PolicyVersion: 3, Generation: 4}, authorization, remember)
	if err != nil {
		t.Fatal(err)
	}
	return mfaOTPFixture{key: key, cookie: auth.NewBearerCredential(raw), flow: flow, binding: binding, native: native, stamped: stamped, continueID: mfa.ContinuationID(binding.ContinuationID)}
}

// The password OTP send step judges the application-stamped child and the
// database-stamped native send window, reading database time in kernel work.
func TestPasswordOTPSendBrowserAcrossClocks(t *testing.T) {
	stamped := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	f := newMFAOTPFixture(t, stamped)
	p := &passwordOTPSendPhase{
		request:       mfa.OtpSendRequest{ContinuationID: f.continueID, PreAuthID: "AQEBAQEBAQEBAQEBAQEBAQ"},
		input:         &passwordOTPSendInput{Factor: otpSendStoredFactor(mfapg.OTPFactorMetadata{ScopeDigest: f.binding.ScopeDigest}), ChildIssuedAt: stamped, ChildExpiresAt: stamped.Add(time.Minute), Origin: "https://identity.test", Callback: "https://app.test/return"},
		native:        otppg.MFALoginSendInput{Continuation: f.native, IssuedAt: stamped, ExpiresAt: stamped.Add(time.Minute)},
		observedUntil: time.Now().Add(time.Hour),
	}
	for _, tc := range mfaStepSkew {
		err := p.browser(stamped.Add(tc.database))
		if tc.admitted && err != nil || !tc.admitted && !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal(tc.name, err)
		}
	}
	if err := p.browser(stamped.Add(time.Minute)); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("expired child admitted", err)
	}
}

// The password OTP completion step judges the application-stamped
// continuation and pre-auth flow on database time in kernel work.
func TestPasswordOTPCompletionBrowserAcrossClocks(t *testing.T) {
	stamped := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	f := newMFAOTPFixture(t, stamped)
	remember, _ := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 10 * time.Minute, FreshFor: 15 * time.Minute})
	continuation, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: f.continueID, PrimaryProofID: "primary", PrimaryProofDigest: [32]byte{1}, PrimaryProofExpiresAt: stamped.Add(2 * time.Minute), TenantID: "tenant", SubjectID: "subject", SourcePreAuthID: "AQEBAQEBAQEBAQEBAQEBAQ", Origin: "https://identity.test", AllowedMethods: []string{"otp"}, PolicyVersion: 3, FactorVersion: 7, RememberPolicy: remember, Purpose: "identity.mfa.complete", Audience: "identity", IssuedAt: stamped, ExpiresAt: stamped.Add(time.Minute), MaxAttempts: 3, AttemptsRemaining: 3, State: mfa.Pending, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	p := &passwordOTPCompletionPhase{
		state:         &passwordOTPCompletionState{sender: &passwordOTPSendState{config: PasswordOTPLoginSendConfig{CookieKeys: map[uint32]session.DigestKey{7: f.key}}}},
		request:       mfa.OtpVerifyRequest{Cookie: f.cookie},
		source:        &passwordOTPCompletionSource{native: otppg.MFALoginSendInput{Continuation: f.native}, primary: passwordpg.MFAPasswordPrimary{CommandID: f.binding.PrimaryCommandID}, continuation: continuation},
		observedUntil: stamped.Add(time.Hour),
	}
	for _, tc := range mfaStepSkew {
		err := p.browser(t.Context(), stamped.Add(tc.database))
		if tc.admitted && err != nil || !tc.admitted && !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal(tc.name, err)
		}
	}
	if err := p.browser(t.Context(), stamped.Add(time.Minute)); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("expired continuation admitted", err)
	}
}

// The security-key completion step judges the application-stamped
// password-primary continuation on database time in kernel work.
func TestSecurityKeyCompletionBrowserAcrossClocks(t *testing.T) {
	stamped := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	remember, _ := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 10 * time.Minute, FreshFor: 15 * time.Minute})
	continuation, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: "AwMDAwMDAwMDAwMDAwMDAw", PrimaryProofID: "primary", PrimaryProofDigest: [32]byte{1}, PrimaryProofExpiresAt: stamped.Add(2 * time.Minute), TenantID: "tenant", SubjectID: "subject", SourcePreAuthID: "AQEBAQEBAQEBAQEBAQEBAQ", Origin: "https://identity.test", AllowedMethods: []string{"security-key"}, PolicyVersion: 3, FactorVersion: 7, RememberPolicy: remember, Purpose: "identity.mfa.complete", Audience: "identity", IssuedAt: stamped, ExpiresAt: stamped.Add(time.Minute), MaxAttempts: 3, AttemptsRemaining: 3, State: mfa.Pending, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	p := &securityKeyCompletionPhase{continuation: &passwordSecurityKeyContinuation{continuation: continuation}, observedUntil: stamped.Add(time.Hour)}
	for _, tc := range mfaStepSkew {
		err := p.browser(stamped.Add(tc.database))
		if tc.admitted && err != nil || !tc.admitted && !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal(tc.name, err)
		}
	}
	if err := p.browser(stamped.Add(time.Minute)); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("expired continuation admitted", err)
	}
}
