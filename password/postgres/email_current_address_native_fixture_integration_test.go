//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identifier "github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	email "github.com/faustbrian/go-identity/email"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type nativeCurrentAddressFixture struct {
	ctx                 context.Context
	pool                *database.Pool
	service             *EmailManagementService
	proofOwner          *ReauthenticationService
	target              ReauthenticationTarget
	caller              authorization.DecisionContext
	tenant              identity.TenantID
	user                identity.UserID
	previous, candidate identity.IdentifierID
	callback            string
	registration        password.SignupRequest
	bearer              bearer.BearerCredential
}

func withNativeCurrentAddressChange(t *testing.T, run func(*nativeCurrentAddressFixture)) {
	t.Helper()
	testNativeSigninPhaseIntegration(t, "native signup prepared input", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
		counted := phoneNativeAuthenticationRisk(t, ctx, pool, nil)
		signup.AuthorizationNamespace = "users"
		signup.ConfigurationID = "current-address-starting-account"
		signup.Risk = counted
		owner, err := NewSignupService(pool, signup, keys)
		if err != nil {
			t.Fatal(err)
		}
		registration := fresh("current-old@example.test", 'c')
		created, err := owner.Signup(ctx, registration)
		if err != nil || created.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine starting signup", err)
		}
		q, _, err := created.Recovery.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		var user string
		if err := pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.registration_bindings WHERE tenant_id=$1 AND command_id=$2`, string(registration.TenantID), nativeCurrentCommandBytes(t, q.CommandID)).Scan(&user); err != nil {
			t.Fatal(err)
		}
		// Only starting address verification is seeded, as explicit native test
		// data. Known-empty MFA and authorization provenance come from Signup.
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.identifiers SET verified=true,is_primary=true,verification_state=2,verified_at=clock_timestamp() WHERE tenant_id=$1 AND user_id=$2`, string(registration.TenantID), user); err != nil {
			t.Fatal(err)
		}
		mfa := mfapg.OTPFactorMigrationSource{Base: mfapg.FactorReferenceMigrationSource{Base: mfapg.RecoveryMigrationSource{Base: mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 1010}, Version: 1011}, Version: 1012}, Version: 1013}, Version: 1014}
		// The outer default installs admission profiles 1/2 only. Selected
		// counters retain their immutable declaration under public profile 4.
		preparation := kernel.CounterPreparationMigrationSource{Base: kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 21}, Version: 22}, Version: 1000}
		workerHistory := deliverypg.MigrationSource{Base: kernel.MigrationSource{}, Version: 20, WorkerVersion: 1003, PolicyVersion: 1004, KeyedVersion: 1005, StateVersion: 1006}
		for _, source := range []migrations.Source{preparation, mfa, kernel.EmailVerificationMigrationSource{Base: kernel.MigrationSource{}, Version: 1001}, kernel.IdentifierNormalizationMigrationSource{Base: kernel.MigrationSource{}, Version: 1002}, workerHistory, EmailReauthenticationMigrationSource{}} {
			history, err := source.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range history {
				_, emailProofHistory := source.(EmailReauthenticationMigrationSource)
				if emailProofHistory && m.Version() != 9 || !emailProofHistory && m.Version() < 1000 {
					continue
				}
				if _, err := pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
					t.Fatal("selected current-address history", m.Name(), err)
				}
			}
		}
		profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "signin-deployment", PolicyNamespace: "users", Audience: "backend", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
		signin, sc := publicSigninFixture(t, pool, signup.Repository.HashPolicy, signup.Screening.Primitive, signup.Screening.DummyHash, signup.Session, profile)
		sc.Risk = counted
		sc.Coordinator.LeaseDuration = sc.Coordinator.MaximumDuration
		signin, err = NewSigninService(pool, sc)
		if err != nil {
			t.Fatal(err)
		}
		r, _, _, _ := nativeSigninFlow(t)
		r.TenantID = registration.TenantID
		r.Caller.Request.Tenant = authorization.TenantID(r.TenantID)
		r.Identifier = identifier.Input(registration.Email)
		r.Password = registration.Password
		r.Device = "current-address-browser"
		r.PreAuthID, _ = identity.NewPreAuthTransactionID()
		at := time.Now().UTC().Truncate(time.Microsecond)
		b := session.PreAuthBinding{ID: r.PreAuthID, Intent: session.PreAuthIntent{TenantID: r.TenantID, Action: "identity.password.signin", Origin: r.Origin, CallbackURL: r.CallbackURL, Nonce: [32]byte{0xc1}, Remember: r.Remember, PolicyID: sc.PolicyID, PolicyVersion: 3}, IssuedAt: at, ExpiresAt: at.Add(5 * time.Minute)}
		token, _ := session.ParseToken(r.Cookie.Token())
		digest, err := token.PreAuthDigest(sc.FlowKeys[0], b)
		if err != nil {
			t.Fatal(err)
		}
		flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: b, Cookie: digest, Version: 1})
		if err != nil {
			t.Fatal(err)
		}
		if err := sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, sc.Session, flow); err != nil {
			t.Fatal(err)
		}
		authenticated, err := signin.Signin(ctx, r)
		if err != nil || authenticated.State != auth.SignInStateAuthenticated {
			t.Fatal("genuine current-address session", err)
		}
		wire, err := authenticated.Issuance.Token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		signing, err := NewReauthenticationSigningKey("current-address-proof", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xc2}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		keyID, public := signing.public()
		target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: "identity.email.change-request", Audience: "current-address"}
		proofOwner, err := NewReauthenticationService(pool, ReauthenticationConfig{Repository: sc.Repository, Verifier: sc.Verifier, Session: sc.Session, Profile: sc.Profile, LookupKeys: []session.DigestKey{sc.Issuance.LookupKey}, Risk: counted, Coordinator: sc.Coordinator, SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{keyID: public}, Issuer: sc.Issuer, Environment: sc.Environment, Targets: []ReauthenticationTarget{target}, TTL: time.Minute, IdentifierKey: bytes.Repeat([]byte{0xc3}, 32)})
		if err != nil {
			t.Fatal(err)
		}
		primary, err := NewEmailPrimarySource(proofOwner, EmailPrimaryConfig{Action: target.Action, Audience: target.Audience, MaximumAge: 2 * time.Minute, Transport: session.CredentialBearer})
		if err != nil {
			t.Fatal(err)
		}
		c := nativeCurrentAddressConfig(t, ctx, pool, signup, keys, counted)
		old := c.Delivery
		old.Endpoint = "https://current.example.test/old"
		old.TemplateID = "current-old-link"
		service, err := NewEmailCurrentAddressChangeService(primary, c, EmailCurrentAddressConfig{Delivery: old}, keys)
		if err != nil {
			t.Fatal("selected current-address composition", err)
		}
		var previous string
		if err := pool.Raw().QueryRow(ctx, `SELECT identifier_id FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND is_primary AND verified`, string(registration.TenantID), user).Scan(&previous); err != nil {
			t.Fatal(err)
		}
		caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Tenant: authorization.TenantID(registration.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: authorization.Action(target.Action), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}
		f := &nativeCurrentAddressFixture{ctx: ctx, pool: pool, service: service, proofOwner: proofOwner, target: target, caller: caller, tenant: registration.TenantID, user: identity.UserID(user), previous: identity.IdentifierID(previous), candidate: "current-candidate", callback: "https://current.example.test/done", registration: registration, bearer: bearer.NewBearerCredential(wire)}
		run(f)
	})
}

func (f *nativeCurrentAddressFixture) request(t *testing.T) EmailManagementRequest {
	t.Helper()
	proof, err := f.proofOwner.Verify(f.ctx, ReauthenticationRequest{TenantID: f.tenant, Session: f.bearer, Password: f.registration.Password, Target: f.target, Caller: f.caller, Network: "192.0.2.11", Device: "current-address-browser"})
	if err != nil || proof.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine fresh current-address action proof", err)
	}
	id, _ := identity.NewCommandID()
	return EmailManagementRequest{Primary: EmailPrimaryRequest{TenantID: f.tenant, CommandID: id, AddressID: f.candidate, Session: f.bearer, Proof: proof.Proof, Caller: f.caller}, Address: "current-new@example.test", CallbackURL: f.callback, Network: "192.0.2.11"}
}

func nativeCurrentAddressConfig(t *testing.T, ctx context.Context, pool *database.Pool, signup SignupConfig, keys *keyring.Provider, counted risk.AuthenticationAdmissionCustodyConfig) EmailManagementConfig {
	t.Helper()
	counterConfig, protected := phoneChangeCounterConfig(t, ctx, pool, counted, time.Second, func(ctx context.Context) error { return ctx.Err() })
	for _, source := range []migrations.Source{riskpg.VerificationCounterMigrationSource{Schema: counterConfig.Schema, Version: 6}, riskpg.EmailChangeCounterMigrationSource{Schema: counterConfig.Schema, Version: 7}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range history {
			if _, err := pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
				t.Fatal("current-address completion counters", err)
			}
		}
	}
	counters, err := riskpg.NewRepository(counterConfig)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://current.example.test"
	templates := nativeCurrentAddressTemplates()
	renderer, err := delivery.NewTemplateRenderer(templates)
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := deliverypg.NewContributor(nativeCurrentAddressDeliveryCustody(signup.ActiveEnvelopeKeyID), crypto)
	if err != nil {
		t.Fatal(err)
	}
	material := bytes.Repeat([]byte{0xc5}, 32)
	signer, err := capability.NewHMACSHA256Signer("current-address", material)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(material)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := capability.NewKeySet([]capability.Key{{Issuer: origin, ID: "current-address", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	normalization, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "current-mail", Version: 1, Unicode: identifier.UnicodeNormalizationNFC, MaximumBytes: 254})
	if err != nil {
		t.Fatal(err)
	}
	return EmailManagementConfig{PolicyID: "current-address", ConfigurationID: "native-current-address-v1", MaximumDuration: 10 * time.Second, Lifetime: time.Minute, Change: &email.ChangeProfile{CurrentAddress: email.RequirePrimaryAddress, Sessions: email.InvalidateIdentifierSessions}, ChangeNotification: &EmailChangeNotificationConfig{Renderer: renderer, TemplateID: "current-old-notice", TemplateVersion: 1, ProviderVersion: 1, Locales: []string{"en"}, ScopeKey: [32]byte{0xc6}, Timeout: time.Second}, Verification: email.RegistrationVerificationConfig{Address: email.AddressPolicy{MaximumBytes: 254, Canonicalization: normalization, PreserveDisplay: true}, Issuer: origin, Audience: "current-address", MaximumLifetime: time.Minute, Redirects: []string{origin + "/done"}, CurrentBindingKeyVersion: 1, RetainedBindingKeys: map[uint32][32]byte{1: {0xc7}}}, Issuer: issuerpg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: origin, Signer: signer, Resolver: resolver, Clock: time.Now, Limits: capability.DefaultLimits()}, Audience: "current-address", CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {0xc8}}, PreparationTimeout: time.Second}, IssuanceCustody: issuerpg.IssuancePreparationConfig{Deployment: "native-current-address", ActiveEnvelopeKey: "current-address-issuer", EnvelopeKeys: map[string][]byte{"current-address-issuer": bytes.Repeat([]byte{0xc9}, 32)}, VerificationKeys: []issuerpg.PreparationVerificationKey{{ID: "current-address", HMAC: material}}, Clock: time.Now}, Delivery: SignupDeliveryConfig{Owner: owner, Renderer: renderer, Resolver: resolver, Endpoint: origin + "/new", TemplateID: "current-new-link", TemplateVersion: 1, ProviderVersion: 1, Locales: []string{"en"}, ScopeKey: [32]byte{0xca}, Timeout: time.Second}, Domain: kernel.EmailAttachmentDomainConfig{ComparisonProfile: signup.RegistrationDomain.ComparisonProfile, CurrentIdentifierKeyVersion: signup.RegistrationDomain.CurrentIdentifierKeyVersion, RetainedIdentifierKeys: signup.RegistrationDomain.RetainedIdentifierKeys}, Risk: protected, CounterPolicy: counterConfig.CommandCounters.Policy, Counters: counters, ActiveEnvelopeKeyID: signup.ActiveEnvelopeKeyID}
}

func nativeCurrentAddressDeliveryCustody(key string) deliverypg.ContributorConfig {
	return deliverypg.ContributorConfig{Deployment: "native-current-address", CurrentDigestKeyVersion: 1, RetainedDigestKeys: map[uint32][32]byte{1: {0xc4}}, ActiveEnvelopeKeyID: key, PreparationTimeout: time.Second, ProviderProfiles: map[uint64]deliverypg.ProviderProfile{1: {Provider: "synthetic-mail", PolicyVersion: 1}}}
}

func nativeCurrentAddressTemplates() []delivery.Template {
	const origin = "https://current.example.test"
	return []delivery.Template{
		{ID: "current-new-link", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "{{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{origin}, MaxRenderedBytes: 4096},
		{ID: "current-old-link", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "{{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{origin}, MaxRenderedBytes: 4096},
		{ID: "current-old-notice", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "Your primary email address was changed.", ContentType: "text/plain", MaxRenderedBytes: 4096},
	}
}
