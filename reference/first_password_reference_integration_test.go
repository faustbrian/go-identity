//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	authcode "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestReferencePostgresFirstPasswordComposition(t *testing.T) {
	for _, selected := range []bool{false, true} {
		name := "unselected"
		if selected {
			name = "selected"
		}
		t.Run(name, func(t *testing.T) {
			var configured bool
			var screens *atomic.Int32
			fixture := &referenceFirstPasswordSourceFixture{afterSignin: func(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, source referenceFirstPasswordSource) {
				owner, err := features.FirstPassword()
				if !selected {
					if f.config.FirstPassword != nil || owner != nil || err == nil {
						t.Fatal("default graph unexpectedly exposed a first-password owner")
					}
					return
				}
				if !configured || screens == nil || f.config.FirstPassword == nil || err != nil || owner == nil {
					t.Fatal("selected initialized graph did not expose its configured native first-password owner", err)
				}
				proveReferenceComposedFirstPassword(t, ctx, f, features, workers, messages, source, owner, screens)
			}}
			if selected {
				fixture.configure = func(t *testing.T, c *reference.StoreConfiguration, _ *reference.ReferenceDependencies) {
					screens = configureReferenceFirstPassword(t, c)
					configured = true
				}
			}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, firstPasswordSource: fixture}, false, true, false, false, true, false)
			if !fixture.proven {
				t.Fatal("composed first-password proof did not reach the genuine original Email OTP source")
			}
		})
	}
}

// First-password authority is self-only for the actual canonical user and
// selected tenant/action. All pre-existing legitimate fixture operations retain
// their original policy; the native owners still authenticate source and OTP.
type referenceComposedFirstPasswordPolicy struct{ original authorization.Service }

func (p *referenceComposedFirstPasswordPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	user := string(dc.Request.Subject.ID)
	_, userErr := identity.ParseSubjectID(user)
	if userErr == nil && dc.PolicyRevision == 9 && dc.Request.Tenant == otpTenant && dc.Request.Subject.Kind == authorization.SubjectUser && (dc.Request.Action == "identity.password.set" || dc.Request.Action == "identity.password.set.recover") {
		self := dc.Request.Resource.Type == "identity.user" && string(dc.Request.Resource.ID) == user
		admission := dc.Request.Action == "identity.password.set" && dc.Request.Resource.Type == "identity.request-admission" && dc.Request.Resource.ID == "identity.password.set"
		if self || admission {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return p.original.Decide(ctx, dc)
}

func configureReferenceFirstPassword(t *testing.T, c *reference.StoreConfiguration) *atomic.Int32 {
	t.Helper()
	if c.FirstPassword != nil || c.OTP == nil || c.OTP.Signin == nil || c.Session == nil || c.PasswordSignin == nil || c.PasswordSignup == nil || c.MagicLink == nil || c.DurableAdmission == nil {
		t.Fatal("first-password selection requires the existing original OTP/passwordless graph")
	}
	query := c.OTP.RequestKeys.Policy
	query.Authorization = &referenceComposedFirstPasswordPolicy{original: query.Authorization}
	bind := func(coordinator *kernel.CoordinatorConfig) {
		coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	}
	c.OTP.RequestKeys.Policy = query
	bind(&c.OTP.Coordinator)
	bind(&c.OTP.Signin.Coordinator)
	bind(&c.PasswordSignin.Native.Coordinator)
	bind(&c.PasswordSignup.Native.Coordinator)
	c.PasswordSignup.Native.RequestKeys.Policy = query
	bind(&c.MagicLink.Request.Coordinator)
	c.MagicLink.Request.RequestKeys.Policy = query
	bind(&c.Session.Native.Execution.Coordinator)
	c.Session.Native.Execution.Authorization = query.Authorization

	profile, checks, err := c.OTP.Policy.Bindings()
	if err != nil {
		t.Fatal("selected native OTP code policy unavailable", err)
	}
	profile.Purpose = otp.PurposeStepUp
	codeProfile, err := otp.NewCodeProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	codePolicy, err := otp.NewAttemptPolicy(codeProfile, otp.CheckPolicySpec{LockoutAfter: checks.LockoutAfter})
	if err != nil {
		t.Fatal(err)
	}
	sendKeys, err := kernel.NewRequestKeyConfig("reference-first-password-send", [32]byte{0x74}, query)
	if err != nil {
		t.Fatal(err)
	}
	setKeys, err := kernel.NewRequestKeyConfig("reference-first-password-set", [32]byte{0x75}, query)
	if err != nil {
		t.Fatal(err)
	}
	keyed, err := passwordpg.NewKeyedFirstPasswordConfig(setKeys, [32]byte{0x73}, c.PasswordSignup.Native.ActiveEnvelopeKeyID)
	if err != nil {
		t.Fatal(err)
	}
	screening := c.PasswordSignup.Native.Screening
	screeningConfig := registrationRiskPolicyConfig(3, false)
	screeningConfig.HIBP = risk.HIBPPolicy{CacheTTL: time.Hour, Operations: []risk.Action{"identity.password.set"}}
	screening.Policy, err = risk.NewPolicy(screeningConfig)
	if err != nil {
		t.Fatal(err)
	}
	collect, screens := registrationScreening(t, screening.Policy, "identity.password.set")
	screening.Collect, screening.Now = collect, nil
	counters := c.PasswordSignup.Counters
	commandCounters := *counters.CommandCounters
	// selectDurableReferenceAdmission has already cleared Velocity. Keep the
	// actual graph's unchanged immutable policy, shared by its counter owners.
	commandCounters.Policy = c.DurableAdmission.Policy
	admission, err := commandCounters.Policy.Admit("identity.password.set")
	if err != nil {
		t.Fatal(err)
	}
	counters.PolicyVersion = admission.PolicyVersion
	counters.CommandCounters = &commandCounters
	c.FirstPassword = &reference.FirstPasswordConfiguration{
		CodePolicy: codePolicy, RequestKeys: sendKeys,
		// configureReferenceSignin owns this exact retained fixture key. The
		// production selector compares it to the actual issuer and session reader.
		RetainedTokenKeys: map[uint32][]byte{11: bytes.Repeat([]byte{0x79}, 32)}, FreshnessLimit: 15 * time.Minute,
		Native: passwordpg.FirstPasswordConfig{Repository: c.PasswordSignin.Native.Repository, Coordinator: c.OTP.Signin.Coordinator, Screening: screening,
			CredentialID: "password", PolicyID: "reference-first-password", AttemptKeyVersion: c.OTP.Signin.CurrentAttemptKeyVersion},
		Keyed: keyed, Counters: counters,
	}
	return screens
}

func proveReferenceComposedFirstPassword(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, source referenceFirstPasswordSource, owner *reference.FirstPasswordService, screens *atomic.Int32) {
	t.Helper()
	originalSession := firstPasswordOriginalSessionSnapshot(t, ctx, f, source)
	destination, err := otp.NewDestinationInput("passwordless-new@example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	sendKey, err := identity.NewIdempotencyKey([]byte("reference-graph-original-first-password-step-up"))
	if err != nil {
		t.Fatal(err)
	}
	sent, err := owner.Send(ctx, otp.SendRequest{TenantID: otpTenant, UserID: source.user, Caller: source.caller, Flow: source.flow, Channel: otp.ChannelEmail, Destination: destination, Purpose: otp.PurposeStepUp, TargetID: "password", IdempotencyKey: sendKey, Network: "127.0.0.1", Device: "reference-first-password"})
	if err != nil || sent.Outcome != identity.CommitOutcomeCommitted || screens.Load() != 0 {
		t.Fatal("selected graph did not issue original native first-password step-up", err, sent.Outcome)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("composed worker did not deliver original step-up", err)
	}
	var delivered string
	select {
	case delivered = <-messages:
	case <-ctx.Done():
		t.Fatal("configured native sender did not receive original step-up code")
	}
	code, err := authcode.NewOneTimeCode(delivered)
	if err != nil {
		t.Fatal("native step-up capture did not contain one original code")
	}
	const candidate = "synthetic-composed-first-password"
	secret, err := primitive.NewSecret([]byte(candidate))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secret.Destroy)
	setKey, err := identity.NewIdempotencyKey([]byte("reference-graph-original-first-password-set"))
	if err != nil {
		t.Fatal(err)
	}
	var transport password.KeyedFirstPasswordService = owner
	out, err := transport.SetFirstPassword(ctx, password.KeyedFirstPasswordRequest{TenantID: otpTenant, UserID: source.user, SendCommandID: sent.CommandID, Flow: source.flow, Code: code, Password: secret, Caller: source.caller, Network: "127.0.0.1", IdempotencyKey: setKey})
	secret.Destroy()
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.CredentialVersion != 1 {
		t.Fatal("composed original first-password Set did not commit initial version one", err, out.Outcome)
	}
	if _, err := identity.ParseCommandID(string(out.CommandID)); err != nil {
		t.Fatal("composed Set omitted its original server-owned command")
	}
	firstPasswordAssertMaterial(t, ctx, f, source.user, true)
	originalVerifier := firstPasswordKeyedVerifier(t, ctx, f, source.user, true)
	originalAttempt := firstPasswordKeyedAttempt(t, ctx, f, sent.CommandID)
	if originalAttempt.used != 1 || originalAttempt.failed != 0 || originalAttempt.state != "finalized" || screens.Load() != 1 || firstPasswordOriginalSessionSnapshot(t, ctx, f, source) != originalSession {
		t.Fatal("composed first-password changed original OTP accounting, screening or source session")
	}
	query := identity.RecoveryQuery{CommandID: out.CommandID, TenantID: otpTenant, UserID: source.user, RecordID: "password", ActorID: identity.ActorID(source.user), ActorKind: authorization.SubjectUser, OperationID: "identity.password.set"}
	history, err := transport.RecoverFirstPassword(ctx, query, source.caller)
	if err != nil || history != out || screens.Load() != 1 || firstPasswordKeyedAttempt(t, ctx, f, sent.CommandID) != originalAttempt || firstPasswordKeyedVerifier(t, ctx, f, source.user, true) != originalVerifier || firstPasswordOriginalSessionSnapshot(t, ctx, f, source) != originalSession {
		t.Fatal("composed secret-free Recover changed original metadata, material or source session", err)
	}
	nativeHistory, err := owner.Recover(ctx, query, source.caller)
	if err != nil || password.KeyedFirstPasswordResult(nativeHistory) != out || screens.Load() != 1 {
		t.Fatal("the native and portable surfaces must recover the same original command", err)
	}
	firstPasswordAssertMaterial(t, ctx, f, source.user, true)
	login, err := primitive.NewSecret([]byte(candidate))
	if err != nil {
		t.Fatal(err)
	}
	defer login.Destroy()
	firstPasswordProvePasswordSignin(t, ctx, f, features, firstPasswordNativeEvaluation(t, f), source.user, login)
}
