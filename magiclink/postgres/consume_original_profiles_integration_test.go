//go:build integration

package magiclinkpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	identifier "github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/magiclink"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

func TestNativeMagicLinkOriginalCallbackPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, nativeMagicLinkTestDSN(t, "postgres"))
	if err != nil {
		t.Fatal("isolated primary unavailable")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := admin.Close(cleanup); err != nil {
			t.Error("fixture admin cleanup failed")
		}
	})
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("fixture identity unavailable")
	}
	name := "magiclink_original_callback_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("cannot create owned callback fixture database")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("owned callback fixture database cleanup failed")
		}
	})
	testNativeMagicLinkRequestPostgres(t, name, exerciseOriginalCallbackPolicy)
}

type originalCallbackQueryPolicy struct{ allow *atomic.Bool }

func (p originalCallbackQueryPolicy) Decide(_ context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	outcome := authorization.Deny
	if p.allow.Load() {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: c.PolicyRevision}, nil
}

func exerciseOriginalCallbackPolicy(t *testing.T, ctx context.Context, pool *database.Pool, base RequestConfig, keys *keyring.Provider, crypto *envelope.Service, flowKey session.DigestKey, normalization identifier.NormalizationProfile) {
	t.Helper()
	identifierHistory := kernel.IdentifierMutationMigrationSource{Base: kernel.MigrationSource{}, Version: 17}
	registrationHistory := kernel.PasswordRegistrationMigrationSource{Base: identifierHistory, Version: 18}
	acceptanceHistory := kernel.PasswordSignupAcceptanceMigrationSource{Base: registrationHistory, Version: 19}
	history, err := (kernel.MagicLinkRegistrationMigrationSource{Base: acceptanceHistory, Version: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() >= 17 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("original signup history", err)
			}
		}
	}
	factors, err := (mfapg.MagicLinkSignupMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range factors {
		if migration.Version() == 2 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("original signup factor history", err)
			}
		}
	}
	originalConfig := base
	originalConfig.ConfigurationID += "-original-signup"
	originalConfig.Signup = &SignupConfig{SchemaID: "signup-fields", SchemaVersion: 1, Domain: kernel.MagicLinkRegistrationDomainConfig{
		ComparisonProfile: "magic-email", EmailPossessionPolicyVersion: 9, CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {104}},
	}}
	originalConfig.Possession, err = email.NewMagicLinkPossessionPolicy(email.MagicLinkPossessionConfig{
		Address: email.AddressPolicy{MaximumBytes: 512, Canonicalization: normalization}, Issuer: base.IssuerURL,
		Audience: base.Issuer.Audience, MaximumLifetime: base.Lifetime, Callbacks: base.Callbacks, Version: 9,
	})
	if err != nil {
		t.Fatal(err)
	}
	originalConfig.Issuer.Crypto.Limits.MaxCaveats = 18
	original, err := NewRequestService(pool, originalConfig, keys)
	if err != nil {
		t.Fatal(err)
	}
	flow, cookie := originalCallbackFlow(t, ctx, pool, base.Session, flowKey)
	request := originalCallbackRequest(t, flow, cookie, "original-profile@example.test", magiclink.SignupIfAllowed)
	issued, err := original.Request(ctx, request)
	if err != nil || !issued.Accepted || issued.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original public signup request did not commit", err)
	}
	proof := captureMagicLinkDeliveryFor(t, ctx, pool, originalConfig, crypto, string(request.Email), false)
	grant, _, _, _, err := original.issuer.ReadMagicLinkOrigin(ctx, pool, proof)
	if err != nil {
		t.Fatal("original issued capability unavailable", err)
	}
	currentConfig := originalConfig
	currentConfig.ConfigurationID += "-signup-disabled"
	currentConfig.Signup, currentConfig.Possession = nil, nil
	queryAllowed := &atomic.Bool{}
	queryAllowed.Store(true)
	query := *base.Coordinator.QueryPolicy
	query.Authorization = originalCallbackQueryPolicy{allow: queryAllowed}
	currentConfig.Coordinator.QueryPolicy = &query
	current, err := NewRequestService(pool, currentConfig, keys)
	if err != nil {
		t.Fatal(err)
	}
	consumeConfig := originalCallbackConsumeConfig(t)
	plain, err := NewConsumeService(current, consumeConfig)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := plain.WithOriginalRequestProfiles(original)
	if err != nil {
		t.Fatal(err)
	}
	input := originalCallbackInput(t, request, proof)
	for name, changed := range map[string]func(*magiclink.ConsumeRequest){
		"foreign-browser": func(r *magiclink.ConsumeRequest) {
			r.Cookie = bearerauth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{113}, 32)))
		},
		"foreign-tenant": func(r *magiclink.ConsumeRequest) {
			r.TenantID = "BBBBBBBBBBBBBBBBBBBBBQ"
			r.Caller.Request.Tenant = authorization.TenantID(r.TenantID)
		},
		"foreign-callback": func(r *magiclink.ConsumeRequest) { r.Callback += "?foreign=1" },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := input
			changed(&foreign)
			assertOriginalCallbackNotClassified(t, ctx, selected, foreign)
		})
	}
	t.Run("retained-owner-required", func(t *testing.T) {
		assertOriginalCallbackNotClassified(t, ctx, plain, input)
	})
	t.Run("current-query-authority", func(t *testing.T) {
		queryAllowed.Store(false)
		defer queryAllowed.Store(true)
		assertOriginalCallbackNotClassified(t, ctx, selected, input)
	})
	for attempt := range 2 {
		user, challenge, lifetime, err := selected.ConsumeRateSource(ctx, input)
		var disabled magiclink.SignupDisabledError
		if !errors.As(err, &disabled) || user != "" || challenge != "" || lifetime != 0 {
			t.Fatal("authenticated original did not receive credential-free signup refusal", attempt, err)
		}
		out, err := selected.Consume(ctx, input)
		if !errors.As(err, &disabled) || !reflect.DeepEqual(out, magiclink.ConsumeResult{}) {
			t.Fatal("disabled original entered consumption or lost its classification", attempt, err)
		}
	}
	assertOriginalCallbackNoEffects(t, ctx, pool, input, grant.Payload(), true)

	// This separate current profile reaches the real fresh evaluator; retained
	// configuration is not used to make or renew a risk decision.
	riskDenied := &atomic.Bool{}
	riskReads := &atomic.Int32{}
	riskConfig := base
	riskConfig.ConfigurationID += "-fresh-risk"
	riskConfig.Risk = originalCallbackRisk(t, riskDenied, riskReads)
	fresh, err := NewRequestService(pool, riskConfig, keys)
	if err != nil {
		t.Fatal(err)
	}
	freshFlow, freshCookie := originalCallbackFlow(t, ctx, pool, base.Session, flowKey)
	freshRequest := originalCallbackRequest(t, freshFlow, freshCookie, "person@example.test", magiclink.SignInOnly)
	if out, err := fresh.Request(ctx, freshRequest); err != nil || !out.Accepted {
		t.Fatal("fresh original signin request failed", err)
	}
	freshProof := captureMagicLinkDeliveryFor(t, ctx, pool, riskConfig, crypto, string(freshRequest.Email), true)
	freshGrant, _, _, _, err := fresh.issuer.ReadMagicLinkOrigin(ctx, pool, freshProof)
	if err != nil {
		t.Fatal(err)
	}
	freshConsume, err := NewConsumeService(fresh, consumeConfig)
	if err != nil {
		t.Fatal(err)
	}
	riskDenied.Store(true)
	freshInput := originalCallbackInput(t, freshRequest, freshProof)
	if user, challenge, lifetime, err := freshConsume.ConsumeRateSource(ctx, freshInput); err != nil || user != requestTestUser || challenge == "" || lifetime != riskConfig.Lifetime {
		t.Fatal("fresh risk original failed signature/browser/current-query scope before evaluation", err)
	}
	out, err := freshConsume.Consume(ctx, freshInput)
	var denied magiclink.RiskDeniedError
	if !errors.As(err, &denied) || riskReads.Load() != 1 || out.Outcome == identity.CommitOutcomeCommitted || out.Session.Token != (session.Token{}) || out.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("fresh native risk refusal was not distinguished without credentials", "consume risk reads", riskReads.Load(), err)
	}
	assertOriginalCallbackNoEffects(t, ctx, pool, freshInput, freshGrant.Payload(), false)
}

func originalCallbackFlow(t *testing.T, ctx context.Context, pool *database.Pool, config sessionpg.Config, key session.DigestKey) (session.PreAuthTransaction, bearerauth.BearerCredential) {
	t.Helper()
	id, _ := identity.NewPreAuthTransactionID()
	raw := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{111}, 32))
	token, _ := session.ParseToken(raw)
	remember, _ := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := session.PreAuthBinding{ID: id, Intent: session.PreAuthIntent{TenantID: requestTestTenant, Action: "identity.magic-link.consume", Origin: "https://app.test", CallbackURL: "https://app.test/login", Nonce: [32]byte{1}, Remember: remember, PolicyID: "login", PolicyVersion: 3}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	digest, _ := token.PreAuthDigest(key, binding)
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := sessionpg.InsertPreAuth(ctx, requestTestTx{pool}, config, flow); err != nil {
		t.Fatal(err)
	}
	return flow, bearerauth.NewBearerCredential(raw)
}

func originalCallbackRequest(t *testing.T, flow session.PreAuthTransaction, cookie bearerauth.BearerCredential, address string, intent magiclink.Intent) magiclink.RequestRequest {
	t.Helper()
	f, _ := flow.Bindings()
	id, _ := identity.NewCommandID()
	key, _ := identity.NewIdempotencyKey([]byte("original-callback-" + string(id)))
	return magiclink.RequestRequest{TenantID: requestTestTenant, CommandID: id, Email: email.AddressInput(address), Intent: intent, Callback: f.Binding.Intent.CallbackURL,
		IdempotencyKey: key, PreAuthID: f.Binding.ID, Cookie: cookie, Origin: f.Binding.Intent.Origin, Network: "192.0.2.1", Device: "original-callback",
		Caller: authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Tenant: requestTestTenant, Action: "identity.magic-link.request", Subject: authorization.Subject{ID: "ingress", Kind: authorization.SubjectServiceAccount}}}}
}

func originalCallbackInput(t *testing.T, request magiclink.RequestRequest, proof capability.Proof) magiclink.ConsumeRequest {
	t.Helper()
	id, _ := identity.NewCommandID()
	caller := request.Caller.Clone()
	caller.Request.Action = "identity.magic-link.consume"
	return magiclink.ConsumeRequest{TenantID: request.TenantID, CommandID: id, PreAuthID: request.PreAuthID, Token: proof, Callback: request.Callback,
		Cookie: request.Cookie, Origin: request.Origin, Network: request.Network, Device: request.Device, Caller: caller}
}

func originalCallbackConsumeConfig(t *testing.T) ConsumeConfig {
	t.Helper()
	lookup, _ := session.NewDigestKey(1, bytes.Repeat([]byte{106}, 32))
	csrf, _ := session.NewCSRFKey(1, bytes.Repeat([]byte{107}, 32))
	cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-original-callback", SameSite: http.SameSiteLaxMode})
	return ConsumeConfig{ConfigurationID: "original-callback-v1", PolicyNamespace: "users", Issuer: session.IssuerConfig{Clock: clock.System{}, MaximumDuration: 2 * time.Second, LookupKey: lookup, TokenSize: 32, Cookie: cookie}, CSRF: csrf}
}

func assertOriginalCallbackNotClassified(t *testing.T, ctx context.Context, service *ConsumeService, input magiclink.ConsumeRequest) {
	t.Helper()
	var disabled magiclink.SignupDisabledError
	var riskDenied magiclink.RiskDeniedError
	user, challenge, lifetime, err := service.ConsumeRateSource(ctx, input)
	if err == nil || errors.As(err, &disabled) || errors.As(err, &riskDenied) || user != "" || challenge != "" || lifetime != 0 {
		t.Fatal("unadmitted original disclosed a policy classification or metadata", err)
	}
	out, err := service.Consume(ctx, input)
	if err == nil || errors.As(err, &disabled) || errors.As(err, &riskDenied) || !reflect.DeepEqual(out, magiclink.ConsumeResult{}) {
		t.Fatal("unadmitted original reached policy refusal or consumption", err)
	}
}

func assertOriginalCallbackNoEffects(t *testing.T, ctx context.Context, pool *database.Pool, input magiclink.ConsumeRequest, payload capability.Payload, prospective bool) {
	t.Helper()
	var uses, sessions, users int
	wantUsers := 1
	if prospective {
		wantUsers = 0
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT uses FROM capability_identity_one_use WHERE capability_id=$1), (SELECT count(*) FROM magic_sessions.session_issuances WHERE command_id=$2), (SELECT count(*) FROM identity.users WHERE tenant_id=$3 AND user_id=$4)`, payload.ID, mustCommandBytes(t, input.CommandID), input.TenantID, payload.Subject).Scan(&uses, &sessions, &users); err != nil || uses != 0 || sessions != 0 || users != wantUsers {
		t.Fatal("policy refusal retained use/session/account effects", err)
	}
}

func originalCallbackRisk(t *testing.T, denied *atomic.Bool, consumeReads *atomic.Int32) risk.AuthenticationAdmissionCustodyConfig {
	t.Helper()
	profiles := []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"status", "velocity"}},
	}
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: profiles})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{71}, 32))
	counters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Store: requestTestSignals{}, Clock: time.Now, Timeout: time.Second, Keys: []risk.CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	policyID, _ := identity.NewCommandID()
	evaluation, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Clock: time.Now, Timeout: time.Second, Counters: &counters,
		Sources: []risk.Source{{Name: "status", Version: "original-callback-v1", Timeout: time.Second, Read: func(_ context.Context, c risk.Context) (risk.Signal, error) {
			state := risk.SignalClean
			if c.Operation == "identity.magic-link.consume" {
				consumeReads.Add(1)
				if denied.Load() {
					state = risk.SignalDeny
				}
			}
			return risk.Signal{Tenant: c.Tenant, Operation: c.Operation, Attempt: c.Attempt, Name: "status", State: state, Trust: risk.ServerVerified, ObservedAt: c.Now, ExpiresAt: c.Now.Add(30 * time.Second)}, nil
		}}}, DecisionAudit: &risk.DecisionAuditConfig{PolicyID: string(policyID), Timeout: time.Second, Delivery: audit.RecorderConfig{Sink: requestTestSignals{}, Mode: audit.DeliveryFailClosed}, OnLoss: func(context.Context, risk.DecisionDelivery) error { return nil }}})
	if err != nil {
		t.Fatal(err)
	}
	evidence, _ := risk.NewEvidenceKey(1, bytes.Repeat([]byte{72}, 32), bytes.Repeat([]byte{73}, 32))
	return risk.AuthenticationAdmissionCustodyConfig{Evaluation: evaluation, ConfigurationID: "original-callback-risk-v1", Keys: []risk.EvidenceKey{evidence}}
}
