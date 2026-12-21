//go:build integration

package mfapostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

type ssoSAMLSigninFactorInvocation struct {
	op          identity.FeatureOperation
	original    identity.Command
	declaration kernel.CommandPlan
	mode        string
	retained    kernel.Work
}

func (*ssoSAMLSigninFactorInvocation) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.saml-login-callback", Version: 1}
}

func (p *ssoSAMLSigninFactorInvocation) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.op}
}

func (p *ssoSAMLSigninFactorInvocation) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command != p.original || plan.Feature == nil || plan.Feature.Operation != p.op || plan.Feature.Contributor != p.Descriptor() || plan.Capability == nil || p.declaration.Capability == nil || *plan.Capability != *p.declaration.Capability {
		return identity.ForbiddenError{}
	}
	return nil
}

func (*ssoSAMLSigninFactorInvocation) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func (p *ssoSAMLSigninFactorInvocation) ValidateFeaturePreparation(command identity.Command, plan kernel.CommandPlan) error {
	return p.ValidateFeatureCommand(command, plan)
}

func (p *ssoSAMLSigninFactorInvocation) ValidateSSOSAMLSigninConsumption(command identity.Command, proof kernel.CapabilityPlan) error {
	if command != p.original || p.declaration.Capability == nil || proof != *p.declaration.Capability {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *ssoSAMLSigninFactorInvocation) GenerateFeaturePreparation(ctx context.Context, command identity.Command, generation uint64) ([]byte, error) {
	if err := p.ValidateFeaturePreparation(command, p.declaration); err != nil {
		return nil, err
	}
	return (oauthSigninFactorAdmission{}).Generate(ctx, generation)
}

func (p *ssoSAMLSigninFactorInvocation) RestoreFeaturePreparation(ctx context.Context, command identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	if ctx.Err() != nil || command != p.original || generation == 0 || len(wire) != 8 || binary.BigEndian.Uint64(wire) != generation {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	return command, p.declaration, nil
}

func (p *ssoSAMLSigninFactorInvocation) PrepareFeatureAdmission(ctx context.Context, command identity.Command) (kernel.FeaturePreparationAdmission, error) {
	if err := p.ValidateFeaturePreparation(command, p.declaration); err != nil {
		return nil, err
	}
	return oauthSigninFactorAdmission{}, ctx.Err()
}

func (p *ssoSAMLSigninFactorInvocation) RestoreFeatureAdmission(ctx context.Context, command identity.Command, generation uint64, wire []byte) (kernel.FeaturePreparationAdmission, error) {
	if _, _, err := p.RestoreFeaturePreparation(ctx, command, generation, wire); err != nil {
		return nil, err
	}
	return oauthSigninFactorAdmission{}, nil
}

// Reuse the existing controlled native preparation participant. Actual kernel
// directory creation, its unexported receipt, capability and MFA storage own
// this transaction; no provider verification or session issuance is simulated.
type ssoSAMLJITFactorInvocation struct {
	*ssoSAMLSigninFactorInvocation
	domain               *kernel.SSOSAMLJITDomain
	intent               kernel.SSOSAMLJITIntent
	created, initialized int
}

func (p *ssoSAMLJITFactorInvocation) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, command identity.Command) error {
	spec, ok := command.Feature()
	binding, feature, _, err := w.FeatureScope(p)
	if err != nil || !ok || command != p.original || binding != spec.Binding || feature.Operation != p.op {
		return identity.ForbiddenError{}
	}
	return ctx.Err()
}

func (p *ssoSAMLJITFactorInvocation) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.retained = w
	if p.mode == "before-creation" {
		return identity.FeatureReceipt{}, InitializeSSOSAMLJIT(ctx, w, p, command)
	}
	if _, err := p.domain.Apply(ctx, w, p, command, p.intent); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.created++
	var owner kernel.FeatureExecutionContributor = p
	if p.mode == "foreign-owner" {
		other := *p
		owner = &other
	}
	if p.mode == "reconstructed-command" {
		spec, _ := command.Feature()
		cookie, _ := command.PreAuthCookie()
		var err error
		command, err = identity.NewFeaturePreAuthCommand(spec, cookie)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	initialize := InitializeSSOSAMLJIT
	if p.mode == "oidc-initializer" {
		initialize = InitializeSSOOIDCJIT
	}
	if p.mode == "oauth2-initializer" {
		initialize = InitializeSSOOAuth2JIT
	}
	if err := initialize(ctx, w, owner, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.initialized++
	if p.mode == "duplicate" {
		_ = InitializeSSOSAMLJIT(ctx, w, p, command)
	}
	if p.mode == "native-failure" {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if _, err := RequireSSOSAMLSigninFactors(ctx, w, p, command, 1); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: p.op, BeforeVersion: 1, AfterVersion: 2}, nil
}

func (p *ssoSAMLJITFactorInvocation) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	_, err := RequireSSOSAMLSigninFactors(ctx, w, p, command, 1)
	return err
}

func newSSOSAMLJITFactorNativeStore(t *testing.T) (context.Context, *database.Pool, *kernel.Repository) {
	t.Helper()
	ctx, pool, repo := newOAuthSigninFactorStore(t)
	accounts := kernel.AccountMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	preparation := kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: accounts, Version: 13}, Version: 14}
	counter := kernel.CounterPreparationMigrationSource{Base: preparation, Version: 15}
	start := kernel.SSOOIDCPreparationErasureMigrationSource{Base: counter, Version: 16}
	oidc := kernel.SSOOIDCCallbackPreparationErasureMigrationSource{Base: start, Version: 17}
	saml := kernel.SSOSAMLCallbackPreparationErasureMigrationSource{Base: oidc, Version: 18}
	retirement := kernel.IdentifierMutationMigrationSource{Base: saml, Version: 19}
	normalization := kernel.IdentifierNormalizationMigrationSource{Base: retirement, Version: 20}
	history, err := (kernel.SSOOIDCSubjectAvailabilityMigrationSource{Base: normalization, Version: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Version() > 14 {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("existing native callback/identifier history", err)
			}
		}
	}
	factors, err := (SSOSAMLJITFactorMigrationSource{Base: ssoSAMLJITFactorBase(), Version: 8, ValidationVersion: 9, IndexVersion: 10}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range factors {
		if step.Version() > 1 {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("native factor provenance history", err)
			}
		}
	}
	files := capabilitypg.Migrations()
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		contents, err := fs.ReadFile(files, entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, strings.Split(string(contents), "-- +migrations Down")[0]); err != nil {
			t.Fatal("existing capability participant history", err)
		}
	}
	return ctx, pool, repo
}

func TestInitializeSSOSAMLJITNativePostgres(t *testing.T) {
	ctx, pool, repo := newSSOSAMLJITFactorNativeStore(t)
	domain, err := kernel.NewSSOSAMLJITDomain(repo, kernel.SSOSAMLJITDomainConfig{
		ComparisonProfile: "canonical-email-v1", CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {11}},
	})
	if err != nil {
		t.Fatal("published native creation owner", err)
	}
	for _, mode := range []string{"commit", "before-creation", "oidc-initializer", "oauth2-initializer", "foreign-owner", "reconstructed-command", "duplicate", "native-failure"} {
		t.Run(mode, func(t *testing.T) {
			user := identity.UserID("jit-mfa-" + mode)
			account := kernel.ProviderAccountAdmission{
				Account: identity.Account{ID: identity.AccountID("jit-account-" + mode), TenantID: "tenant-a", UserID: user,
					Provider: "sso.saml.v1." + strings.Repeat("a", 64), Issuer: "urn:example:saml:idp", Subject: "jit-subject-" + mode, Version: 1},
				SocialLinkVersion: 1,
				Credential:        kernel.CredentialAdmission{Credential: identity.CredentialRef{ID: identity.CredentialID("jit-ref-" + mode), TenantID: "tenant-a", UserID: user, Kind: identity.CredentialProvider, Owner: "sso", Version: 1}, UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1},
			}
			intent := kernel.SSOSAMLJITIntent{Account: account,
				Email:             identity.Identifier{ID: identity.IdentifierID("jit-email-" + mode), UserID: user, Kind: identity.IdentifierEmail, CanonicalValue: mode + "@enterprise.example", DisplayValue: mode + "@enterprise.example", Verified: true, Version: 1, NormalizationProfile: "canonical-email", NormalizationVersion: 1},
				ComparisonProfile: "canonical-email-v1", JITPolicyVersion: 1, MembershipPolicyVersion: 1, ValidUntil: time.Now().UTC().Add(15 * time.Second).Truncate(time.Microsecond),
			}
			fields, err := kernel.SSOSAMLSigninAccountFields(account)
			if err != nil {
				t.Fatal(err)
			}
			field, err := kernel.SSOSAMLJITIntentField(intent)
			if err != nil {
				t.Fatal(err)
			}
			fields = append(fields, field)
			id, _ := identity.NewCommandID()
			start, _ := identity.NewCommandID()
			op := kernel.SSOSAMLSigninOperation()
			binding := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", ActorID: "native-sso-service", ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: "original-enterprise-flow", RecordID: string(start), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "enterprise-signin", PolicyVersion: 1, CorrelationID: string(id)}
			command, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields}, auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
			if err != nil {
				t.Fatal(err)
			}
			owner := &ssoSAMLJITFactorInvocation{ssoSAMLSigninFactorInvocation: &ssoSAMLSigninFactorInvocation{op: op, original: command, mode: mode}, domain: domain, intent: intent}
			registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repo, &signupFactorAudit{}, &signupFactorOutbox{}, owner, capabilitypg.NewParticipant()})
			if err != nil {
				t.Fatal("existing synthetic native callback registration", err)
			}
			coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {2}}})
			if err != nil {
				t.Fatal(err)
			}
			builder, _ := audit.NewBuilder(audit.BuilderConfig{})
			seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: "identity.sso.login", Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "sso_login_transaction", ID: binding.RecordID}, Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": "sso_login_transaction", "aggregate.id": binding.RecordID, "aggregate.before_version": "1", "aggregate.after_version": "2", "retention.class": "protected"}})
			if err != nil {
				t.Fatal(err)
			}
			digest, err := kernel.FeatureAuditBindingDigest(binding, op, "sso_login_transaction", seed)
			if err != nil {
				t.Fatal(err)
			}
			proof := kernel.CapabilityPlan{CapabilityID: string(id), Purpose: "identity.sso.saml-acs", ReplayKeyVersion: 1, ReplayDigest: sha256.Sum256([]byte(id)), ProofFingerprint: [32]byte{9}, ExpiresAt: time.Now().UTC().Add(time.Minute).Truncate(time.Second), MaxUses: 1}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, string(binding.TenantID), string(proof.Purpose), proof.ReplayKeyVersion, proof.ReplayDigest[:], proof.CapabilityID, proof.ProofFingerprint[:], proof.ExpiresAt, proof.MaxUses); err != nil {
				t.Fatal(err)
			}
			owner.declaration = kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "sso_login_transaction", Feature: &kernel.FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}, Capability: &proof, Lifecycle: &kernel.LifecyclePlan{EventType: "session.created.v1", BeforeVersion: 1, AfterVersion: 2}, Audits: []kernel.AuditPlan{{EventType: "identity.sso.login", SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}}
			plan, err := coordinator.PrepareFeaturePreparationPlan(command, owner.declaration)
			if err != nil {
				t.Fatal("existing native preparation registration cannot admit prospective identity", err)
			}
			result, err := coordinator.ExecutePreparedFeature(ctx, command, plan)
			if owner.retained == (kernel.Work{}) {
				t.Fatal("existing native callback did not reach Apply", result.Outcome, err)
			}
			success := mode == "commit"
			if success && (err != nil || result.Outcome != identity.CommitOutcomeCommitted || owner.created != 1 || owner.initialized != 1) {
				t.Fatal("actual kernel receipt did not compose initial factor authority", result.Outcome, owner.created, owner.initialized, err)
			}
			if !success && (err == nil || result.Outcome != identity.CommitOutcomeNotCommitted) {
				t.Fatal("denied initial factor authority committed", result.Outcome, err)
			}
			if success {
				replayed, err := coordinator.ExecutePreparedFeature(ctx, command, plan)
				if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || owner.created != 1 || owner.initialized != 1 {
					t.Fatal("original callback replay repeated identity or factor initialization", replayed.Outcome, err)
				}
			}
			if err := InitializeSSOSAMLJIT(ctx, owner.retained, owner, command); err == nil {
				t.Fatal("returned Work retained factor initialization authority")
			}
			var users, factors int
			var exact bool
			err = pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM identity.users WHERE tenant_id='tenant-a' AND user_id=$1),
(SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id=$1),
EXISTS(SELECT 1 FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id=$1 AND version=1 AND active_factors=0 AND initialized_purpose IS NULL AND sso_oidc_initialized_purpose IS NULL AND sso_oauth2_initialized_purpose IS NULL AND sso_saml_initialized_purpose='identity.sso.saml-acs' AND initialized_command_id=$2)`, string(user), mustSSOSAMLJITCommandBytes(t, id)).Scan(&users, &factors, &exact)
			want := 0
			if success {
				want = 1
			}
			if err != nil || users != want || factors != want || exact != success {
				t.Fatal("initial factor provenance or atomic identity rollback is incorrect", users, factors, exact, err)
			}
		})
	}
}

func mustSSOSAMLJITCommandBytes(t *testing.T, id identity.CommandID) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
