//go:build integration

package reference_test

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

func TestReferencePasswordTrustedDeviceUseInstalledThenDisabledPostgres(t *testing.T) {
	fixture := &referenceTrustedDeviceUseFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
		trustedDeviceUse:          fixture,
	}, true)
	if !fixture.completed || fixture.configuration == nil || fixture.configuration.PasswordSignin.TrustedDeviceUse == nil {
		t.Fatal("runtime opt-out requires the actually installed and exercised M14 graph")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	configuration := *fixture.configuration
	password := *configuration.PasswordSignin
	password.TrustedDeviceUse = nil
	configuration.PasswordSignin = &password
	stores := liveStores{pool: fixture.dependencies.PostgreSQL}
	lineage := referenceDisabledDeviceUseLineage(t, ctx, stores)
	devices := referenceDeviceUseDeviceState(t, ctx, stores)
	graph, err := reference.ComposeStores(configuration, fixture.dependencies)
	if err != nil {
		t.Fatal("disabled runtime could not retain the actual installed lineage", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := graph.Close(bounded); err != nil {
			t.Error("disabled runtime graph cleanup failed", err)
		}
	})
	providers, err := reference.ComposeProviders(graph)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(graph, providers, fixture.worker)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(graph, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(referenceDisabledDeviceUseServerConfiguration(configuration), fixture.dependencies, features)
	if err != nil {
		t.Fatal("disabled runtime server could not compose over installed M14", err)
	}
	// This is the populated original database. Initialization must discover its
	// retained successors without applying migrations or restoring predecessors.
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("disabled runtime rejected retained native M14 history", err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("installed-then-disabled M14 made ordinary authentication unready", ready.Failures)
	}
	if owner, err := features.PasswordTrustedDeviceUse(); err == nil || owner != nil {
		t.Fatal("retaining installed M14 history activated disabled native device-use admission")
	}
	if owner, err := features.PasswordSignin(); err != nil || owner == nil {
		t.Fatal("runtime device-use opt-out removed the ordinary password owner", err)
	}
	totp, err := features.PasswordTOTP()
	if err != nil || totp == nil {
		t.Fatal("runtime device-use opt-out removed ordinary password/TOTP completion", err)
	}
	if referenceDisabledDeviceUseLineage(t, ctx, stores) != lineage || referenceDeviceUseDeviceState(t, ctx, stores) != devices {
		t.Fatal("disabled runtime initialization changed installed history or existing device custody")
	}
	listener := httptest.NewTLSServer(server.Handler())
	t.Cleanup(listener.Close)
	client := listener.Client()
	client.Timeout = 5 * time.Second
	fixture.mu.Lock()
	device := fixture.device
	user := fixture.authorizationOwner
	fixture.mu.Unlock()
	origin := configuration.PasswordSignin.PreAuth.Origin
	deployment, err := url.Parse(origin)
	if err != nil || deployment.Host == "" {
		t.Fatal("retained password deployment origin unavailable")
	}
	client.Transport = referenceDisabledDeviceUseAuthorityTransport{next: client.Transport, authority: deployment.Host}
	request := referenceDeviceUsePasswordPrimary(t, ctx, client, listener.URL, origin, device)
	var factor mfa.FactorID
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=2`, otpTenant, string(user)).Scan(&factor); err != nil {
		t.Fatal("actual original enrolled factor unavailable after runtime opt-out", err)
	}
	secret := referenceDisabledDeviceUseFactorSecret(t, ctx, fixture, configuration, request, factor, origin)
	defer clear(secret)
	code, err := auth.NewOneTimeCode(referenceTrustedDeviceRevokeNextCode(t, ctx, stores, factor, secret))
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	caller := request.Caller.Clone()
	caller.Request.Action = "identity.mfa.totp-verify"
	caller.Request.Resource = authorization.Resource{Type: "identity.mfa-continuation", ID: authorization.ResourceID(request.ContinuationID)}
	completed, err := totp.TotpVerify(ctx, mfa.TotpVerifyRequest{
		TenantID: otpTenant, CommandID: command, ChallengeID: mfa.ChallengeID(request.ContinuationID), FactorID: factor,
		Proof: request.Proof, Code: code, PreAuthID: request.PreAuthID, Cookie: request.Cookie, Caller: caller,
		Origin: origin, Callback: request.Callback, Network: request.Network,
	})
	if err != nil || completed.Outcome != identity.CommitOutcomeCommitted || completed.Session.Replayed || completed.Session.Token == (session.Token{}) || completed.CSRFToken == (session.CSRFToken{}) || completed.TrustedDevice != (mfa.TrustedDeviceCredential{}) {
		t.Fatal("disabled device-use graph did not complete ordinary genuine password/TOTP", err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, completed.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated || current.Session.MFAAuthentication() == (session.MFAAuthentication{}) || current.Session.TrustedDeviceAuthentication() != (session.TrustedDeviceAuthentication{}) {
		t.Fatal("ordinary TOTP after opt-out did not create an accepted fresh-factor session", err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("ordinary password/TOTP changed readiness after device-use opt-out", ready.Failures)
	}
	if owner, err := features.PasswordTrustedDeviceUse(); err == nil || owner != nil {
		t.Fatal("ordinary password/TOTP completion reactivated disabled device use")
	}
	if referenceDisabledDeviceUseLineage(t, ctx, stores) != lineage || referenceDeviceUseDeviceState(t, ctx, stores) != devices {
		t.Fatal("ordinary password/TOTP changed retained M14 lineage or original trusted-device expiry")
	}
}

type referenceDisabledDeviceUseAuthorityTransport struct {
	next      http.RoundTripper
	authority string
}

func (p referenceDisabledDeviceUseAuthorityTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	// The new listener is an in-test restart of the same deployment. Preserve
	// its original HTTPS authority, including its port, for the native origin
	// guard while connecting to the replacement disposable listener.
	request = request.Clone(request.Context())
	request.Host = p.authority
	return p.next.RoundTrip(request)
}

func referenceDisabledDeviceUseFactorSecret(t *testing.T, ctx context.Context, fixture *referenceTrustedDeviceUseFixture, configuration reference.StoreConfiguration, request reference.MFATrustedDeviceUseRequest, factor mfa.FactorID, origin string) []byte {
	t.Helper()
	issuer := configuration.PasswordSignin.MFA.Issuer
	verifier, err := capability.NewService(issuer.Crypto)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := verifier.Verify(ctx, request.Proof, "identity.mfa.complete", issuer.Audience)
	if err != nil {
		t.Fatal("disabled-graph password primary did not issue an authentic original child", err)
	}
	reader, err := mfapg.NewTOTPFactorReader(fixture.dependencies.PostgreSQL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := reader.Read(ctx, grant, origin, string(factor))
	if err != nil {
		t.Fatal("original signed child could not read native encrypted enrolled-factor custody", err)
	}
	sealed, err := snapshot.Envelope()
	if err != nil {
		t.Fatal(err)
	}
	binding, err := snapshot.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(fixture.dependencies.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: binding})
	if err != nil {
		clear(secret)
		t.Fatal("actual native factor envelope could not be decrypted under its retained binding", err)
	}
	return secret
}

func referenceDisabledDeviceUseLineage(t *testing.T, ctx context.Context, stores liveStores) [32]byte {
	t.Helper()
	var retained string
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.version) FROM public.golib_migrations_identity_mfa_trusted_device_use m),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.version) FROM public.golib_migrations_identity_session_trusted_device_record m),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.version) FROM public.golib_migrations_identity_session_trusted_device_completion m),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.version) FROM public.golib_migrations_identity_mfa_trusted_device_use_counters m))::text`).Scan(&retained); err != nil {
		t.Fatal("exact installed M14 native migration lineage unavailable", err)
	}
	return sha256.Sum256([]byte(retained))
}

func referenceDisabledDeviceUseServerConfiguration(configuration reference.StoreConfiguration) reference.ReferenceConfig {
	policies := identity.PolicySet{
		Authorize:  configuration.OTP.RequestKeys.Policy.Authorization,
		AssessRisk: func(context.Context, identity.RiskPolicyInput) (identity.RiskPolicyDecision, error) { panic("unused") },
		MapClaims: func(context.Context, identity.ClaimsPolicyInput) (identity.ClaimsPolicyDecision, error) {
			panic("unused")
		},
		DecideRetention: func(context.Context, identity.RetentionPolicyInput) (identity.RetentionPolicyDecision, error) {
			panic("unused")
		},
		Redact: func(context.Context, identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			panic("unused")
		},
	}
	return reference.ReferenceConfig{
		Profile: reference.PostgresOnly, Policies: policies,
		HTTP: identityhttp.TransportPolicy{
			Network: identityhttp.NetworkConfig{
				Limits:               identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 4096, MaximumBodyBytes: 16384, MaximumDecodedBytes: 16384, MaximumFields: 64, MaximumDepth: 8},
				MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "127.0.0.1", TenantID: otpTenant}}, PublicHosts: []string{"localhost"},
			},
			HandlerTimeout: 4 * time.Second, Document: identityhttp.DocumentConfig{Title: "Disabled device-use reference", Version: "1"},
		},
		Migration: reference.MigrationPolicy{LockTimeout: time.Second, CommandRetention: time.Hour},
		Workers:   reference.WorkerPolicy{MaxConcurrency: 1, LeaseDuration: time.Minute, DrainTimeout: time.Second},
		Tenant:    reference.TenantPolicy{Resolver: &nativeServerTenant{}},
	}
}
