//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"testing"
	"time"

	audit "github.com/faustbrian/go-audit"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
)

// skewedClock is an application clock offset from the host clock, which the
// PostgreSQL fixture shares. A positive offset is a database clock trailing
// the application; a negative one is a database clock leading it.
type skewedClock struct{ offset time.Duration }

func (c skewedClock) Now() time.Time { return time.Now().Add(c.offset).UTC() }

func TestNativeSigninAcrossClocksIntegration(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "public native across clocks")
}

// testPublicNativeSigninAcrossClocks signs in through the public native
// service with the application clock ahead of and behind PostgreSQL. The
// application clock stamps the browser flow, the signed primary proof and
// the session, and the commit judges them on database time. Within
// identity.MaximumStampLead the sign-in authenticates in both directions;
// with the stamps further ahead it is refused.
func testPublicNativeSigninAcrossClocks(t *testing.T, ctx context.Context, pool *database.Pool, policy primitive.Policy, crypto *primitive.Service, hash primitive.EncodedHash, storage sessionpg.Config, profile sessionpg.IdentifierAdmissionConfig) {
	t.Helper()
	for _, tc := range []struct {
		name          string
		offset        time.Duration
		authenticated bool
	}{
		// Two seconds is far beyond any host-to-database offset or runner
		// delay while staying well inside the bound, so a reverted fix fails.
		{"database 2s behind the application", 2 * time.Second, true},
		{"database 100ms ahead of the application", -100 * time.Millisecond, true},
		{"application beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, c := publicSigninFixture(t, pool, policy, crypto, hash, storage, profile)
			clock := skewedClock{offset: tc.offset}
			// Every application clock shares the offset, as on one host.
			c.Issuance.Clock = clock
			c.Verifier.Now = clock.Now
			c.Risk = signinSkewedRisk(t, clock.Now)
			query := *c.Coordinator.QueryPolicy
			query.Clock = clock
			c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &query
			service, err := NewSigninService(pool, c)
			if err != nil {
				t.Fatal(err)
			}
			r, _, _, _ := nativeSigninFlow(t)
			r.TenantID, r.Caller.Request.Tenant, r.Caller.Request.Subject.ID = signinTestTenant, signinTestTenant, signinTestActor
			r.Device = "synthetic-device"
			r.Identifier = "person@EXAMPLE.test"
			r.PreAuthID, _ = identity.NewPreAuthTransactionID()
			now := clock.Now().Truncate(time.Microsecond)
			b := session.PreAuthBinding{ID: r.PreAuthID, Intent: session.PreAuthIntent{TenantID: r.TenantID, Action: "identity.password.signin", Origin: r.Origin, CallbackURL: r.CallbackURL, Nonce: [32]byte{2}, Remember: r.Remember, PolicyID: c.PolicyID, PolicyVersion: 3}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
			token, _ := session.ParseToken(r.Cookie.Token())
			digest, _ := token.PreAuthDigest(c.FlowKeys[0], b)
			flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: b, Cookie: digest, Version: 1})
			if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, storage, flow) != nil {
				t.Fatal("original flow fixture", err)
			}
			var sessionsBefore int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM signin_sessions.sessions`).Scan(&sessionsBefore); err != nil {
				t.Fatal(err)
			}
			result, err := service.Signin(ctx, r)
			var sessionsAfter int
			if e := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM signin_sessions.sessions`).Scan(&sessionsAfter); e != nil {
				t.Fatal(e)
			}
			if tc.authenticated && (err != nil || result.State != auth.SignInStateAuthenticated || sessionsAfter != sessionsBefore+1) {
				t.Fatal("sign-in within the maximum stamp lead was refused", tc.offset, result.State, err)
			}
			if !tc.authenticated && (result.State == auth.SignInStateAuthenticated || sessionsAfter != sessionsBefore) {
				t.Fatal("sign-in beyond the maximum stamp lead authenticated", tc.offset)
			}
		})
	}
}

// signinSkewedRisk is signinTestRisk with the evaluator and the counters on
// the given application clock.
func signinSkewedRisk(t *testing.T, now func() time.Time) risk.AuthenticationAdmissionCustodyConfig {
	t.Helper()
	config := signinTestRiskObservations(t, now, 30*time.Second)
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"status", "velocity"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{71}, 32))
	counters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Store: signinRiskBoundary{}, Clock: now, Timeout: time.Second, Keys: []risk.CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	policyID, _ := identity.NewCommandID()
	evaluator, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Clock: now, Timeout: time.Second, Counters: &counters, Sources: []risk.Source{{Name: "status", Version: "signin-test-v1", Timeout: time.Second, Read: func(_ context.Context, c risk.Context) (risk.Signal, error) {
		return risk.Signal{Tenant: c.Tenant, Operation: c.Operation, Attempt: c.Attempt, Name: "status", State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: c.Now, ExpiresAt: c.Now.Add(30 * time.Second)}, nil
	}}}, DecisionAudit: &risk.DecisionAuditConfig{PolicyID: string(policyID), Timeout: time.Second, Delivery: audit.RecorderConfig{Sink: signinRiskBoundary{}, Mode: audit.DeliveryFailClosed}, OnLoss: func(context.Context, risk.DecisionDelivery) error { return nil }}})
	if err != nil {
		t.Fatal(err)
	}
	config.Evaluation = evaluator
	return config
}
