//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func assertRequiredSSOMigrationStatus(t *testing.T, ctx context.Context, stores reference.StoreSet, want reference.MigrationCompatibility) {
	t.Helper()
	modules := []reference.ModuleID{"identity/session/postgres", "organization/postgres", "sso/postgres"}
	checked, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil || len(checked.Statuses) != len(modules) {
		t.Fatal("required SSO operator Check did not observe its selected owners", err)
	}
	for i, status := range checked.Statuses {
		if status.Module != string(modules[i]) || status.Compatibility != want {
			t.Fatalf("required SSO operator Check: %s compatibility=%d, want %d", status.Module, status.Compatibility, want)
		}
	}
}

func assertRequiredSSOMigrationPlan(t *testing.T, plan reference.MigrationPlan) {
	t.Helper()
	want := []string{"1_sso_provider_enforcement_policies", "2_sso_required_enforcement_recovery", "1_identity_session_sso_recovery", "2_identity_session_sso_recovery_use"}
	var selected []string
	for _, step := range plan.Steps {
		if slices.Contains(want, step.ID) {
			selected = append(selected, step.ID)
		}
	}
	if !slices.Equal(selected, want) {
		t.Fatal("required SSO operator Plan omitted, duplicated or misordered an owned history", selected)
	}
}

func TestReferenceNativeEnforcementActivationFromRealPasswordTOTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		enforcementAdminAdmission: true, enforcementActivation: true,
	}, true)
}

func TestReferenceRequiredRecoveryOwnerCanSignInWhileRequired(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		enforcementAdminAdmission: true, enforcementActivation: true, enforcementRecoveryOwnerSignin: true,
	}, true)
}

type referenceEnforcementActivationFixture struct {
	dependencies        reference.ReferenceDependencies
	features            reference.FeatureSet
	provider            sso.ProviderID
	domain              string
	recipient           identity.UserID
	crossover           *referenceEnforcementCrossoverFixture
	recoveryOwnerSignin bool
	afterRequired       func()
	deactivation        bool
	// second is a second enabled OIDC provider with its own verified domain,
	// registered for the deactivation path's multi-domain v1 proof.
	second      *referenceEnforcementActivationFixture
	httpsUpdate func(context.Context, liveStores, []*http.Cookie, string)
}

// Observe the actual selected policy at the genuine primary boundary; no test
// decision substitutes for the native organization and policy reads.
type referenceEnforcementSigninWitness struct {
	owner  identity.UserID
	policy passwordpg.PasswordSigninPolicy
	denied atomic.Bool
}

func (w *referenceEnforcementSigninWitness) CheckPasswordSignin(ctx context.Context, tx passwordpg.PasswordSigninPolicyWork, tenant identity.TenantID, user identity.UserID) error {
	err := w.policy.CheckPasswordSignin(ctx, tx, tenant, user)
	if tenant == otpTenant && user == w.owner && tx.Intent().Stage == passwordpg.PasswordSigninPolicySingleFactor && errors.Is(err, sso.ErrForbidden) {
		w.denied.Store(true)
	}
	return err
}

// Only the external DNS observation is controlled. The claim, human authority,
// proof issuance and primary persistence still belong to the organization owner.
type referenceEnforcementDomainObserver struct {
	claim organization.DomainClaim
}

func (o referenceEnforcementDomainObserver) ObserveDomain(ctx context.Context, claim organization.DomainClaim) (organization.DomainObservation, error) {
	if err := ctx.Err(); err != nil {
		return organization.DomainObservation{}, err
	}
	if claim != o.claim {
		return organization.DomainObservation{}, organization.ErrForbidden
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	return organization.DomainObservation{Claim: claim, Method: organization.DomainDNS,
		ObservedAt: now, ExpiresAt: now.Add(15 * time.Minute), Verified: true}, nil
}

type referenceEnforcementProvisionPolicy struct {
	owner identity.UserID
	org   organization.ID
}

func (p referenceEnforcementProvisionPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := dc.Request
	if dc.PolicyRevision != 9 || r.Tenant != otpTenant || r.Subject.Kind != authorization.SubjectUser || r.Subject.ID != authorization.SubjectID(p.owner) {
		return authorization.Decision{Outcome: authorization.Deny, Revision: dc.PolicyRevision}, nil
	}
	switch r.Action {
	case authorization.Action(organization.ReserveDomain), authorization.Action(organization.GetDomainClaim), authorization.Action(organization.ApplyDomainProof):
		if r.Resource.Type == "organization" && r.Resource.ID == authorization.ResourceID(p.org) ||
			r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.owner) ||
			r.Resource.Type == "identity.request-admission" && r.Resource.ID == authorization.ResourceID(r.Action) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	return (referenceEnterpriseOIDCPolicy{}).Decide(ctx, dc)
}

// Provider management deliberately supports genuine bearer SFA, not cookie
// MFA. Obtain that supported session from the same registered password before
// enrolling TOTP; it is never a seeded or transport-converted session.
func (f *referenceEnforcementAdminFixture) enforcementProviderBearer(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet) auth.BearerCredential {
	t.Helper()
	result, err := f.enforcementNativeBearerSignin(t, ctx, stores, features, "registered@example.invalid", "enforcement-provider-setup", nil)
	bound, bindErr := result.Issuance.Session.Bindings()
	if err != nil || result.State != proofauth.SignInStateAuthenticated || result.Transport != password.BearerSignin ||
		result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || bindErr != nil || bound.UserID != f.owner {
		t.Fatal("real registered owner did not obtain supported bearer session", err, bindErr)
	}
	credential, err := result.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return auth.NewBearerCredential(credential)
}

func (f *referenceEnforcementAdminFixture) enforcementNativeBearerSignin(t *testing.T, ctx context.Context, stores liveStores,
	features reference.FeatureSet, mailbox identifier.Input, device string, witness *referenceEnforcementSigninWitness,
) (password.SigninResult, error) {
	t.Helper()
	return f.enforcementNativeBearerSigninWith(t, ctx, stores, features, mailbox, device, witness, "synthetic-registration-password")
}

func (f *referenceEnforcementAdminFixture) enforcementNativeBearerSigninWith(t *testing.T, ctx context.Context, stores liveStores,
	features reference.FeatureSet, mailbox identifier.Input, device string, witness *referenceEnforcementSigninWitness, plain string,
) (password.SigninResult, error) {
	t.Helper()
	c := f.configuration
	if c.DurableAdmission == nil {
		t.Fatal("native bearer setup requires the real durable risk owner")
	}
	a := c.DurableAdmission
	store, err := riskpg.NewDurableCounterStore(riskpg.DurableCounterConfig{Pool: stores.pool, Schema: a.Schema, Namespace: a.Namespace,
		Policy: a.Policy, Keys: a.Keys, ReplayKey: a.ReplayKey, Tenants: a.Tenants, MaximumRecords: a.MaximumRecords, Timeout: a.Timeout})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: a.Policy, Keys: a.Keys, Store: store, Clock: time.Now, Timeout: c.OTP.RiskTimeout})
	if err != nil {
		t.Fatal(err)
	}
	sink, err := auditpg.New(stores.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	evaluation, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: a.Policy, Counters: &counters, Clock: time.Now, Timeout: c.OTP.RiskTimeout,
		DecisionAudit: &risk.DecisionAuditConfig{PolicyID: c.OTP.RiskPolicyID, Timeout: c.OTP.AuditTimeout,
			Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, OnLoss: func(ctx context.Context, lost risk.DecisionDelivery) error {
				_, err := sink.Append(ctx, lost.Record())
				return err
			}}})
	if err != nil {
		t.Fatal(err)
	}
	native := c.PasswordSignin.Native
	native.Transport, native.CSRFKey, native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	native.Risk.Evaluation = evaluation
	if witness != nil {
		if native.SigninPolicy == nil {
			t.Fatal("expected actual selected SSO policy to be composed")
		}
		witness.policy = native.SigninPolicy
		native.SigninPolicy = witness
	}
	signin, err := passwordpg.NewSigninService(stores.pool, native)
	if err != nil {
		t.Fatal("compose real same-owner bearer signin", err)
	}
	preauth, err := features.PasswordPreAuth()
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, c.HTTPPreAuth.Lifetime)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := preauth.Prepare(ctx, session.PreAuthPrepareInput{CommandID: commandIDForReference(t), TenantID: otpTenant,
		CorrelationID: device, Remember: remember})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := preauth.Issue(ctx, prepared)
	if err != nil || issued.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("real provider-management original flow did not commit", err)
	}
	flow, err := issued.Flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := issued.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := primitive.NewSecret([]byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.PasswordSignin.PreAuth.ActorID)},
		Action:  "identity.password.signin", Resource: authorization.Resource{Type: "identity.user"}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	return signin.Signin(ctx, password.SigninRequest{TenantID: otpTenant, PreAuthID: flow.Binding.ID, Cookie: auth.NewBearerCredential(wire),
		Identifier: mailbox, Password: secret, Remember: remember, Origin: flow.Binding.Intent.Origin,
		CallbackURL: flow.Binding.Intent.CallbackURL, Caller: caller, Network: "127.0.0.1", Device: device})
}

func (f *referenceEnforcementAdminFixture) addEnforcementMember(t *testing.T, ctx context.Context, stores liveStores, actor organization.Authentication, member identity.UserID) {
	t.Helper()
	port := referenceRoleBindingSource(t, stores, f.configuration)
	current, err := port.Get(ctx, organization.ReadRequest{Authentication: actor, OrganizationID: f.organization,
		CorrelationID: "enforcement-member-predecessor"})
	if err != nil {
		t.Fatal("read the original owner's current organization through the native owner", err)
	}
	prepared, err := port.PrepareAddMember(ctx, organization.MemberRequest{Authentication: actor, CommandID: commandIDForReference(t),
		OrganizationID: f.organization, OrganizationVersion: current.Organization.Version, UserID: member, Role: organization.RoleMember,
		CorrelationID: "enforcement-ordinary-member"}, "127.0.0.1")
	if err != nil {
		t.Fatal("prepare actual ordinary member admission", err)
	}
	result, err := port.Execute(ctx, prepared)
	if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual ordinary member admission did not commit", err)
	}
}

func (f *referenceEnforcementAdminFixture) prepareEnforcementProvider(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet) {
	t.Helper()
	f.activation.features = features
	f.activation.domain = "required-sso.example.invalid"
	f.activation.provider = f.registerEnforcementProvider(t, ctx, stores, features, "activation", nil)
	if !f.activation.deactivation && f.activation.httpsUpdate == nil {
		return
	}
	// Register the second provider now, while the owner's password still
	// yields the supported single-factor bearer session. The composed HTTPS
	// update routes with both providers in the organization.
	organizations, err := organizationpg.NewRepository(stores.pool, f.configuration.Organization.Repository)
	if err != nil {
		t.Fatal(err)
	}
	currentOrganizationVersion := func() uint64 {
		t.Helper()
		authority, err := organizations.ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{TenantID: otpTenant, OrganizationID: f.organization})
		if err != nil {
			t.Fatal("read the exact native organization version before each domain command", err)
		}
		return authority.Version
	}
	second := &referenceEnforcementActivationFixture{dependencies: f.activation.dependencies, features: features, domain: "required-sso-second.example.invalid"}
	secondFixture := *f
	secondFixture.activation = second
	second.provider = secondFixture.registerEnforcementProvider(t, ctx, stores, features, "second-activation", currentOrganizationVersion)
	if second.provider == f.activation.provider {
		t.Fatal("the second domain did not get its own provider")
	}
	f.activation.second = second
}

// registerEnforcementProvider registers, credentials and enables one OIDC
// provider of the fixture organization for f.activation.domain, through the
// genuine owner and the real domain-proof owner. label separates the issuer
// and idempotency keys of several providers; currentVersion, when set, reads
// the organization version for a domain proof after earlier commands.
func (f *referenceEnforcementAdminFixture) registerEnforcementProvider(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet,
	label string, currentVersion func() uint64,
) sso.ProviderID {
	t.Helper()
	fixture := f.activation
	bearer := f.enforcementProviderBearer(t, ctx, stores, features)
	policy := referenceEnforcementProvisionPolicy{owner: f.owner, org: f.organization}
	var proof organization.DomainProof
	if currentVersion == nil {
		proof = f.enforcementDomainProof(t, ctx, stores, bearer, policy)
	} else {
		proof = f.enforcementDomainProof(t, ctx, stores, bearer, policy, currentVersion)
	}
	c := f.configuration
	native := c.Session.Native
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	sessions, err := sessionpg.NewSessionService(stores.pool, sessionpg.SessionServiceConfig{Repository: native.Execution.Repository,
		Profile: c.PasswordSignin.Native.Profile, Validation: validation})
	if err != nil {
		t.Fatal(err)
	}
	organizations, err := organizationpg.NewRepository(stores.pool, c.Organization.Repository)
	if err != nil {
		t.Fatal(err)
	}
	counters, err := riskpg.NewRepository(c.Organization.Counters)
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(fixture.dependencies.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	query := c.OTP.RequestKeys.Policy
	query.Authorization = policy
	coordinator := c.OTP.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	keys := c.PasswordSignup.Native.RequestKeys
	keys.Policy = query
	setup, err := ssopg.NewProviderService(stores.pool, ssopg.ProviderServiceConfig{Clock: native.Execution.Clock,
		MaximumDuration: 4 * time.Second, Sessions: sessions, Session: native.Execution.Repository,
		Profile: c.PasswordSignin.Native.Profile, LookupKeys: map[uint32]session.DigestKey{
			enterpriseLookupVersion(t, validation.LookupKeys[0]): validation.LookupKeys[0]}, Organizations: organizations,
		Authorization: policy, PolicyID: "reference-enforcement-provider", PolicyVersion: 9, Counters: counters,
		RequestKeys: keys, Coordinator: coordinator, Envelope: crypto, KeyReference: "issue-envelope"},
		organization.Authentication{TenantID: otpTenant, Bearer: bearer}, "127.0.0.1")
	if err != nil {
		t.Fatal("compose same genuine owner's provider service", err)
	}
	setup, err = setup.WithEnforcementPolicyMetadata()
	if err != nil {
		t.Fatal(err)
	}
	issuer := "https://" + label + "-idp.example"
	metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: issuer,
		AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys"})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := setup.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{OrganizationID: string(f.organization),
		CommandID: enterpriseCommand(t), Issuer: issuer, StaticMetadata: metadata,
		Mapping: mapping, Domains: []string{fixture.domain}, IdempotencyKey: enterpriseKey(t, label+"-register-provider")})
	if err != nil || registered.Provider.ID == "" || registered.Provider.Version != 1 || registered.Provider.Enabled {
		t.Fatal("same-org native provider did not register disabled", err)
	}
	provider := sso.ProviderID(registered.Provider.ID)
	setup, err = setup.ForOrganization(string(f.organization))
	if err != nil {
		t.Fatal(err)
	}
	credentialPolicy := referenceEnterpriseOIDCPolicy{}
	credentials, err := ssopg.NewProviderCredentialsService(setup, ssopg.ProviderCredentialsConfig{Authorization: credentialPolicy,
		IngressKeyID: "issue-envelope", MaximumReferenceLifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := sso.CredentialReferenceContext{TenantID: otpTenant, OrganizationID: string(f.organization), ProviderID: string(provider),
		Protocol: "oidc", Purpose: "client-secret", Generation: 1, ProviderVersion: 1, Audience: "identity.sso.provider.credentials-rotate",
		EnvelopeKeyID: "issue-envelope", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	clientSecret, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := clientSecret.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(secret)
	defer clear(plain)
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: "issue-envelope", Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	credential, err := sso.NewEncryptedCredentialReference(ctx, crypto, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := credentials.ProviderCredentialsRotate(ctx, sso.ProviderCredentialsRotateRequest{CommandID: enterpriseCommand(t),
		ProviderID: string(provider), ExpectedVersion: 1, CredentialReference: credential, OverlapPolicy: sso.NewNoCredentialOverlapPolicy()})
	if err != nil || rotated.Version != 2 {
		t.Fatal("same-org native provider credential installation failed", err)
	}
	setup, err = setup.WithProviderEnableAuthorization(credentialPolicy)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := setup.ObserveProviderCredentialCheckpoint(ctx, string(provider), 2)
	if err != nil {
		t.Fatal(err)
	}
	enabled, err := setup.ProviderEnable(ctx, sso.ProviderEnableRequest{ProviderID: string(provider), ExpectedVersion: 2,
		DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(proof), ProofVersion: proof.ProofVersion},
		CredentialCheckpoint:  checkpoint, IdempotencyKey: enterpriseKey(t, label+"-enable-provider")})
	if err != nil || !enabled.Provider.Enabled || enabled.Provider.Version != 3 {
		t.Fatal("native provider did not enable using current real domain proof and installed credential", err)
	}
	return provider
}

func (f *referenceEnforcementAdminFixture) enforcementDomainProof(t *testing.T, ctx context.Context, stores liveStores, bearer auth.BearerCredential, policy referenceEnforcementProvisionPolicy, currentVersion ...func() uint64) organization.DomainProof {
	t.Helper()
	if len(currentVersion) > 1 || len(currentVersion) == 1 && currentVersion[0] == nil {
		t.Fatal("domain proof accepts at most one current organization-version reader")
	}
	c := f.configuration
	n := *c.Organization
	n.Core.Domains = organization.DomainConfig{Version: 1, MaximumClaims: 4, EvidenceMaximumAge: 15 * time.Minute}
	claimID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	claim := organization.DomainClaim{TenantID: otpTenant, OrganizationID: f.organization, ID: organization.ID(claimID),
		Domain: f.activation.domain, Version: 1, State: organization.DomainRequested}
	evidence, err := organizationpg.NewDomainEvidenceSource(referenceEnforcementDomainObserver{claim: claim}, [32]byte{0xd1})
	if err != nil {
		t.Fatal(err)
	}
	e := c.Session.Native.Execution
	validation := c.Session.Native.Validation
	validation.Clock = e.Clock
	profile := c.PasswordSignin.Native.Profile
	sessions, err := sessionpg.NewSessionService(stores.pool, sessionpg.SessionServiceConfig{Repository: e.Repository, Profile: profile, Validation: validation})
	if err != nil {
		t.Fatal(err)
	}
	repository, err := organizationpg.NewRepository(stores.pool, n.Repository)
	if err != nil {
		t.Fatal(err)
	}
	lookup := make(map[uint32]session.DigestKey)
	for _, key := range validation.LookupKeys {
		lookup[enterpriseLookupVersion(t, key)] = key
	}
	participant, err := organizationpg.NewContributor(repository, organizationpg.ContributorConfig{Session: e.Repository, Profile: profile,
		LookupKeys: lookup, PolicyID: n.Core.PolicyID, PolicyVersion: n.Core.PolicyVersion, MaximumMembers: n.Core.MaximumMembers,
		MaximumPerUser: n.Core.MaximumPerUser, MaximumPerTenant: n.Core.MaximumPerTenant, Domains: n.Core.Domains, DomainEvidence: evidence})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := riskpg.NewRepository(n.Counters)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := kernel.NewRepository(stores.pool, kernel.Config{MaximumDuration: n.Repository.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, audits, outbox, counters, participant})
	if err != nil {
		t.Fatal(err)
	}
	query := c.OTP.RequestKeys.Policy
	query.Authorization = policy
	coordinatorConfig := c.OTP.Coordinator
	coordinatorConfig.QueryPolicy, coordinatorConfig.AdmissionPolicy = &query, &query
	coordinator, err := kernel.NewCoordinator(stores.pool, registry, coordinatorConfig)
	if err != nil {
		t.Fatal(err)
	}
	n.Core.Clock = e.Clock
	service, err := organizationpg.NewService(participant, organizationpg.ServiceConfig{Core: n.Core, Sessions: sessions,
		Authorization: policy, Risk: counters, Coordinator: coordinator, Registry: registry})
	if err != nil {
		t.Fatal(err)
	}
	reserveVersion := uint64(1)
	if len(currentVersion) == 1 {
		reserveVersion = currentVersion[0]()
	}
	request := organization.DomainClaimRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
		CommandID: commandIDForReference(t), OrganizationID: f.organization, OrganizationVersion: reserveVersion, ClaimID: claim.ID,
		Domain: claim.Domain, CorrelationID: "enforcement-domain-reserve"}
	reserved, err := service.PrepareReserveDomain(ctx, request, "127.0.0.1")
	if err != nil {
		t.Fatal("prepare genuine owner's domain reservation", err)
	}
	reservation, err := service.Execute(ctx, reserved)
	if err != nil || reservation.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("real domain reservation did not commit", err)
	}
	owner, err := service.DomainEvidence(request.Authentication, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	request.CommandID, request.OrganizationVersion, request.ClaimVersion = commandIDForReference(t), 2, 1
	if len(currentVersion) == 1 {
		request.OrganizationVersion = currentVersion[0]()
	}
	request.CorrelationID = "enforcement-domain-proof"
	prepared, err := owner.Prepare(ctx, organization.DomainEvidenceRequest{Claim: request})
	if err != nil {
		t.Fatal("prepare controlled DNS evidence through actual organization owner", err)
	}
	proved, err := owner.ApplyDomainEvidence(ctx, prepared)
	if err != nil || proved.Receipt.Outcome != identity.CommitOutcomeCommitted || proved.Proof.TenantID != otpTenant ||
		proved.Proof.OrganizationID != f.organization || proved.Proof.Domain != claim.Domain || proved.Proof.ProofVersion != 1 {
		t.Fatal("same-org current verified domain was not committed by its real owner", err)
	}
	return proved.Proof
}

func (f *referenceEnforcementAdminFixture) proveEnforcementActivation(t *testing.T, ctx context.Context, stores liveStores, authenticated session.Session, cookie session.Token, csrf session.CSRFToken) {
	t.Helper()
	fixture := f.activation
	crypto, err := envelope.NewService(fixture.dependencies.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	issuerConfig := f.configuration.PasswordSignup.Issuer
	issuerConfig.Audience = "identity.sso.break-glass"
	issuer, err := capabilitypg.NewIssuer(issuerConfig)
	if err != nil {
		t.Fatal("compose the real recovery grant owner", err)
	}
	var now time.Time
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	admin := f.admissionConfiguration(t, now.Add(time.Minute))
	coordinator := f.configuration.OTP.Coordinator
	coordinator.QueryPolicy = &kernel.CommandQueryPolicy{Clock: admin.Session.Validation.Clock, PolicyVersion: 9,
		Authorization: referenceBreakGlassRecoveryPolicy{owner: f.owner}}
	issue, err := ssopg.NewBreakGlassIssueService(stores.pool, ssopg.BreakGlassIssueConfig{Session: admin.Session,
		Authorization: &referenceBreakGlassAuthorization{owner: f.policy(t, "org:sso-break-glass", now.Add(time.Minute))},
		PolicyID:      "reference-enforcement-recovery", PolicyVersion: 9, MaximumDuration: 4 * time.Second, MaximumTOTPAge: 5 * time.Minute,
		CSRFKeys: admin.CSRFKeys, Coordinator: coordinator, Issuer: issuer, Envelope: crypto,
		KeyReference: "issue-envelope", ReasonCommitmentKey: [32]byte{0xd2}})
	if err != nil {
		t.Fatal("compose the separately authorized break-glass issuer", err)
	}
	router, err := ssopg.NewProviderRouter(stores.pool, ssopg.ProviderRouterConfig{Clock: admin.Session.Validation.Clock, Envelope: crypto,
		MaximumDuration: time.Second, Lifetime: 8 * time.Second, PolicyVersion: 9, MaximumProviders: reference.DefaultSSOEnforcementMaximumProviders})
	if err != nil {
		t.Fatal("compose the primary provider router", err)
	}
	service, err := ssopg.NewEnforcementActivationService(stores.pool, ssopg.EnforcementActivationConfig{Administration: admin,
		ProviderRouter: router, BreakGlassIssuer: issue, PolicyID: "reference-required-sso", Coordinator: coordinator})
	if err != nil {
		t.Fatal("compose real native activation owner", err)
	}
	factor, err := authenticated.MFAAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	request := ssopg.EnforcementActivationRequest{Authentication: ssopg.EnforcementAdminRequest{TenantID: otpTenant,
		OrganizationID: f.organization, Cookie: cookie, CSRF: csrf}, ExpectedVersion: 1, Domain: fixture.domain, Provider: fixture.provider}
	if fixture.crossover != nil {
		fixture.crossover.prepare(t, ctx, stores)
	}
	assertEffects := func(t *testing.T, command identity.CommandID, want int, required bool) {
		t.Helper()
		id, err := base64.RawURLEncoding.DecodeString(string(command))
		if err != nil {
			t.Fatal(err)
		}
		var version, mode string
		var user, totp, enrollment, authority *string
		var audits, events, grants, recoverySessions int
		err = stores.pool.Raw().QueryRow(ctx, `SELECT version::text,mode,recovery_user_id,recovery_totp_id,recovery_totp_version::text,recovery_factor_authority_version::text,
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$3 AND r.action='identity.sso.enforcement.update' AND r.outcome=1 AND r.actor_id=$4 AND r.subject_type='organization' AND r.subject_id=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$3),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose='identity.sso.break-glass.consume'),
 (SELECT count(*) FROM session_store.sso_recovery_sessions WHERE tenant_id=$1)
 FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2`,
			otpTenant, string(f.organization), id, string(f.owner)).Scan(&version, &mode, &user, &totp, &enrollment, &authority, &audits, &events, &grants, &recoverySessions)
		if err != nil || audits != want || events != want || grants != 0 || recoverySessions != 0 {
			t.Fatalf("activation effects audits=%d events=%d grants=%d recovery-sessions=%d: %v", audits, events, grants, recoverySessions, err)
		}
		if !required {
			if version != "1" || mode != "disabled" || user != nil || totp != nil || enrollment != nil || authority != nil {
				t.Fatal("denied activation changed original disabled policy")
			}
			return
		}
		if version != "2" || mode != "required" || user == nil || *user != string(f.owner) || totp == nil || *totp != factor.FactorID ||
			enrollment == nil || *enrollment != strconv.FormatUint(factor.EnrollmentVersion, 10) ||
			authority == nil || *authority != strconv.FormatUint(factor.FactorAuthorityVersion, 10) {
			t.Fatal("required successor did not retain the original authenticated owner's exact independent TOTP")
		}
	}
	for _, name := range []string{"wrong CSRF", "stale expected revision", "missing explicit provider", "domain without current proof"} {
		t.Run(name, func(t *testing.T) {
			deniedRequest := request
			deniedRequest.CommandID = commandIDForReference(t)
			switch name {
			case "wrong CSRF":
				deniedRequest.Authentication.CSRF, err = session.NewCSRFToken()
				if err != nil {
					t.Fatal(err)
				}
			case "stale expected revision":
				deniedRequest.ExpectedVersion = 2
			case "missing explicit provider":
				deniedRequest.Provider = "foreign-provider"
			case "domain without current proof":
				deniedRequest.Domain = "unverified.example.invalid"
			}
			denied, err := service.Activate(ctx, deniedRequest)
			if err == nil || denied.Receipt.Outcome == identity.CommitOutcomeCommitted || denied.Policy != (sso.EnforcementPolicy{}) {
				t.Fatal("denied activation returned a required successor", err)
			}
			assertEffects(t, deniedRequest.CommandID, 0, false)
		})
	}
	request.CommandID = commandIDForReference(t)
	activated, err := service.Activate(ctx, request)
	spec, specErr := activated.Policy.Spec()
	if err != nil || specErr != nil || spec.TenantID != otpTenant || spec.OrganizationID != f.organization || spec.Version != 2 || spec.Mode.Name() != "required" ||
		activated.Receipt.Outcome != identity.CommitOutcomeCommitted || activated.Receipt.AuditEventID == "" || activated.Receipt.Feature == nil ||
		activated.Receipt.Feature.BeforeVersion != 1 || activated.Receipt.Feature.AfterVersion != 2 {
		t.Fatal("real owner could not commit exactly one disabled-to-required successor", err, specErr)
	}
	assertEffects(t, request.CommandID, 1, true)
	if got := f.recordedEnforcementDomains(t, ctx, stores); !reflect.DeepEqual(got, map[string][]string{"2": {fixture.domain}}) {
		t.Fatal("activation did not record exactly its routed domain", got)
	}
	var canonical []byte
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE record_id=$1`, activated.Receipt.AuditEventID).Scan(&canonical); err != nil {
		t.Fatal(err)
	}
	var record struct {
		Policy     struct{ Version string }
		Changes    struct{ Redacted bool }
		Attributes map[string]string
	}
	if json.Unmarshal(canonical, &record) != nil || record.Policy.Version != "9" || !record.Changes.Redacted ||
		record.Attributes["retention.class"] != "protected" || record.Attributes["aggregate.before_version"] != "1" ||
		record.Attributes["aggregate.after_version"] != "2" || bytes.Contains(canonical, []byte(factor.FactorID)) {
		t.Fatal("activation audit lost protected redaction or exact policy successor")
	}
	request.CommandID = commandIDForReference(t)
	if repeated, err := service.Activate(ctx, request); err == nil || repeated.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("consumed disabled revision authorized a second activation", err)
	}
	assertEffects(t, request.CommandID, 0, true)
	if fixture.crossover != nil {
		fixture.crossover.denyRequired(t, ctx, stores, fixture.features)
	} else {
		// The baseline member has no MFA, so this reaches the SSO policy
		// rather than failing the earlier bearer MFA selection guard.
		witness := &referenceEnforcementSigninWitness{owner: fixture.recipient}
		denied, err := f.enforcementNativeBearerSignin(t, ctx, stores, fixture.features, "enforcement-recipient@example.invalid", "enforcement-required-password-only", witness)
		// The SSO policy denies after the password matched, so password/postgres
		// conceals it as the exact wrong-password result with no error (ef075cdc):
		// the witness, not an error, proves the policy denied.
		if err != nil || !witness.denied.Load() || denied.State != proofauth.SignInStateRejected ||
			denied.Issuance.Token != (session.Token{}) || denied.Issuance.Session != (session.Session{}) {
			t.Fatal("required SSO did not deny the genuine password-only attempt through the selected native policy", err)
		}
		// The concealed denial must be indistinguishable from a genuine wrong
		// password for the same user, field by field. Each attempt allocates its
		// own command and pre-auth flow, so only those correlation values differ.
		wrong, wrongErr := f.enforcementNativeBearerSigninWith(t, ctx, stores, fixture.features, "enforcement-recipient@example.invalid", "enforcement-required-wrong-password", nil, "not-the-registration-password")
		wrongIssue, deniedIssue := wrong.Issuance, denied.Issuance
		attemptIDs := wrongIssue.CommandID != "" && deniedIssue.CommandID != "" && wrongIssue.CommandID != deniedIssue.CommandID
		wrongIssue.CommandID, deniedIssue.CommandID = "", ""
		if (wrongErr == nil) != (err == nil) || wrong.Transport != denied.Transport || wrong.State != denied.State || wrong.SessionID != denied.SessionID ||
			!attemptIDs || !reflect.DeepEqual(wrongIssue, deniedIssue) || wrong.CSRFToken != denied.CSRFToken ||
			reflect.ValueOf(wrong.Recovery).IsZero() != reflect.ValueOf(denied.Recovery).IsZero() ||
			!reflect.DeepEqual(wrong.Challenge, denied.Challenge) || !reflect.DeepEqual(wrong.RequiredChange, denied.RequiredChange) {
			t.Fatalf("required-SSO denial is distinguishable from a wrong password: wrongErr=%v err=%v outcome=%v/%v replayed=%t/%t retry=%v/%v attemptIDs=%t recoveryZero=%t/%t",
				wrongErr, err, wrong.Issuance.CommitOutcome, denied.Issuance.CommitOutcome, wrong.Issuance.Replayed, denied.Issuance.Replayed,
				wrong.Issuance.RetryAfter, denied.Issuance.RetryAfter, attemptIDs, reflect.ValueOf(wrong.Recovery).IsZero(), reflect.ValueOf(denied.Recovery).IsZero())
		}
	}
	if fixture.recoveryOwnerSignin {
		if fixture.afterRequired == nil {
			t.Fatal("selected recovery-owner sign-in fixture unavailable")
		}
		fixture.afterRequired()
	}
	if fixture.deactivation {
		f.proveOrdinaryEnforcementDeactivation(t, ctx, stores, request.Authentication)
		// The v1 owner's receipt query must authorize the administrator's own
		// enforcement.update receipts: a same-CommandID retry looks its command
		// up before recomputing the intent.
		receipts := coordinator
		receipts.QueryPolicy = &kernel.CommandQueryPolicy{Clock: admin.Session.Validation.Clock, PolicyVersion: 9,
			Authorization: referenceEnforcementUpdateReceiptPolicy{f.owner}}
		v1, err := ssopg.NewEnforcementActivationService(stores.pool, ssopg.EnforcementActivationConfig{Administration: admin,
			ProviderRouter: router, BreakGlassIssuer: issue, PolicyID: "reference-required-sso", Coordinator: receipts})
		if err != nil {
			t.Fatal("compose the v1 activation owner", err)
		}
		f.proveEnforcementUpdateV1(t, ctx, stores, v1, service, request.Authentication, factor, crypto)
		return
	}
	f.proveLegacyRequiredPolicyBlocksOrdinaryDisable(t, ctx, stores, request.Authentication)
	f.proveEmergencyEnforcementDisable(t, ctx, stores, issue, issuer, fixture.recipient, request.Authentication)
	if fixture.crossover != nil {
		fixture.crossover.completeDisabled(t, ctx, stores, fixture.features)
	}
	f.proveLegacyRecoveryAfterEmergencyDisable(t, ctx, stores, service, request)
}
