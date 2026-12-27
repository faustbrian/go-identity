//go:build integration

package mfapostgres

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// sessionOwnedFactorProbe stands in for one session-owned consumer: the
// coordinator, account, factor-authority and factor tables are native, and
// only the consumer's fence invocation is controlled.
type sessionOwnedFactorProbe struct {
	operation  identity.FeatureOperation
	descriptor kernel.ContributorDescriptor
	fence      func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.UserID) error
	entered    bool
	fenceErr   error
}

func (p *sessionOwnedFactorProbe) Descriptor() kernel.ContributorDescriptor { return p.descriptor }
func (p *sessionOwnedFactorProbe) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation}
}
func (*sessionOwnedFactorProbe) ValidateFeatureCommand(identity.Command, kernel.CommandPlan) error {
	return nil
}
func (*sessionOwnedFactorProbe) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryNotCommitted, nil
}
func (*sessionOwnedFactorProbe) CheckFeatureCommit(context.Context, kernel.Work, identity.Command) error {
	return identity.UnavailableError{}
}
func (p *sessionOwnedFactorProbe) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	spec, _ := command.Feature()
	p.entered = true
	p.fenceErr = p.fence(ctx, w, p, spec.Binding.UserID)
	return identity.FeatureReceipt{}, identity.UnavailableError{}
}

// sessionOwnedConsumer is one consumer's exact registration and Work scope.
type sessionOwnedConsumer struct {
	name       string
	operation  identity.FeatureOperation
	descriptor kernel.ContributorDescriptor
	record     string
	life       kernel.LifecyclePlan
}

func sessionOwnedConsumers(t *testing.T) []sessionOwnedConsumer {
	t.Helper()
	preference, ok := session.LastLoginMethodOptIn.Operation()
	if !ok {
		t.Fatal("no preference operation")
	}
	return []sessionOwnedConsumer{
		{"last-login preference", preference, kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "session.last-login-method-preference", Version: 1}, "",
			kernel.LifecyclePlan{EventType: preference.OperationID + ".v1"}},
		{"organization selection", identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.active-set", SchemaID: "organization-active-selection", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
			kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}, "mfa-session",
			kernel.LifecyclePlan{EventType: "session.organization_changed.v1", BeforeVersion: 3, AfterVersion: 4}},
		{"OIDC end-session", identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.end-session", SchemaID: "identity.oauth-server.end-session.native-rp-logout-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
			kernel.ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}, "mfa-session",
			kernel.LifecyclePlan{EventType: "session.revoked.v1", BeforeVersion: 3, AfterVersion: 4}},
	}
}

// runSessionOwnedFence runs one consumer Work through the coordinator and
// returns the fence result its probe observed.
func runSessionOwnedFence(t *testing.T, ctx context.Context, pool *database.Pool, c sessionOwnedConsumer, fence func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.UserID) error) error {
	t.Helper()
	return runSessionOwnedFenceFor(t, ctx, pool, c, "user-a", fence)
}

// runSessionOwnedFenceFor is runSessionOwnedFence for a fixture whose factor
// owner is not user-a.
func runSessionOwnedFenceFor(t *testing.T, ctx context.Context, pool *database.Pool, c sessionOwnedConsumer, user identity.UserID, fence func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.UserID) error) error {
	t.Helper()
	repository, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser,
		OperationID: c.operation.OperationID, SchemaID: c.operation.SchemaID, SchemaVersion: c.operation.SchemaVersion, RecordID: c.record, PolicyID: "session-policy", PolicyVersion: 1, CorrelationID: string(id)}
	feature := kernel.FeatureRegistration{Contributor: c.descriptor, Operation: c.operation}
	probe := &sessionOwnedFactorProbe{operation: c.operation, descriptor: c.descriptor, fence: fence}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: c.operation})
	if err != nil {
		t.Fatal(c.name, err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repository, &signupFactorAudit{}, &signupFactorOutbox{}, probe})
	if err != nil {
		t.Fatal(c.name, err)
	}
	coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {2}}})
	if err != nil {
		t.Fatal(c.name, err)
	}
	subject := "session"
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	aggregate := c.record
	if aggregate == "" {
		aggregate = string(binding.UserID)
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: c.operation.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: subject, ID: aggregate},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": subject, "aggregate.id": aggregate,
			"aggregate.before_version": strconv.FormatUint(c.life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(c.life.AfterVersion, 10), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(c.name, err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, c.operation, subject, seed)
	if err != nil {
		t.Fatal(c.name, err)
	}
	life := c.life
	plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: subject, Feature: &feature, Lifecycle: &life,
		Audits: []kernel.AuditPlan{{EventType: c.operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}})
	if err != nil {
		t.Fatal(c.name, "prepare consumer Work", err)
	}
	reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil {
		t.Fatal(c.name, err)
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal(c.name, err)
	}
	_, applyErr := coordinator.ApplyFeature(ctx, work, command)
	_, _ = coordinator.Abort(work, errors.Join(applyErr, identity.UnavailableError{}))
	if !probe.entered {
		t.Fatal(c.name, "consumer was not invoked", applyErr)
	}
	return probe.fenceErr
}

// Every session-owned consumer passes the OTP and security-key session fences
// at the recorded factor state, and a stale factor generation denies.
func TestSessionOwnedConsumersFenceOTPAndSecurityKeyPostgres(t *testing.T) {
	t.Run("otp", func(t *testing.T) {
		f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPFactorUnmanagedHistory())
		ctx, pool := f.ctx, f.pool
		const seedSQL = `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a','user-a',9,1,decode(repeat('01',16),'hex'),'identity.password.signup');
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES('tenant-a','user-a','otp-recipient','email','otp@example.invalid',true,true,3,2,5,'2026-01-01T00:00:00Z');
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(repeat(code,16),'hex'),'tenant-a',purpose,decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM (VALUES('03','identity.mfa.enable'),('04','identity.mfa.otp-verify')) p(code,purpose);
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(repeat(code,16),'hex'),'tenant-a',purpose
 FROM (VALUES('03','identity.mfa.enable'),('04','identity.mfa.otp-verify')) p(code,purpose);
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,
 created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,activation_command_id,activation_before_version,activation_authority_before)
 VALUES('tenant-a','user-a','BgYGBgYGBgYGBgYGBgYGBg',2,7,8,'email','otp-recipient',3,5,
 decode(repeat('03',16),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z','2026-01-01T00:01:00Z',decode(repeat('04',16),'hex'),7,8);`
		if _, err := pool.Raw().Exec(ctx, seedSQL); err != nil {
			t.Fatal("seed the original OTP enrollment and recipient", err)
		}
		fence := func(state OTPSessionFactorState) func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.UserID) error {
			return func(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, user identity.UserID) error {
				return RequireOTPSessionFactor(ctx, w, owner, user, "BgYGBgYGBgYGBgYGBgYGBg", state)
			}
		}
		for _, c := range sessionOwnedConsumers(t) {
			if err := runSessionOwnedFence(t, ctx, pool, c, fence(OTPSessionFactorState{EnrollmentVersion: 7, AuthorityVersion: 9})); err != nil {
				t.Fatal(c.name, "refused an OTP session at its recorded factor", err)
			}
			if err := runSessionOwnedFence(t, ctx, pool, c, fence(OTPSessionFactorState{EnrollmentVersion: 7, AuthorityVersion: 8})); err == nil {
				t.Fatal(c.name, "admitted a stale OTP factor generation")
			}
		}
	})
	t.Run("security-key", func(t *testing.T) {
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f := newSecurityKeyEnrollmentFixture(t)
		f.signin(t, signer, []byte("session-owned-security-key"), []string{"security-key"})
		ctx, pool := f.ctx, f.pool
		var factorID, row, generation string
		if err := pool.Raw().QueryRow(ctx, `SELECT f.factor_id,f.row_version::text,a.version::text FROM identity_mfa.security_key_factors f
 JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id) WHERE f.tenant_id='tenant-a' AND f.user_id='user-a'`).Scan(&factorID, &row, &generation); err != nil {
			t.Fatal(err)
		}
		enrollment, _ := strconv.ParseUint(row, 10, 64)
		authority, _ := strconv.ParseUint(generation, 10, 64)
		fence := func(state SecurityKeySessionFactorState) func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.UserID) error {
			return func(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, user identity.UserID) error {
				return RequireSecurityKeySessionFactor(ctx, w, owner, user, factorID, state)
			}
		}
		for _, c := range sessionOwnedConsumers(t) {
			if err := runSessionOwnedFence(t, ctx, pool, c, fence(SecurityKeySessionFactorState{EnrollmentVersion: enrollment, AuthorityVersion: authority})); err != nil {
				t.Fatal(c.name, "refused a security-key session at its recorded factor", err)
			}
			if err := runSessionOwnedFence(t, ctx, pool, c, fence(SecurityKeySessionFactorState{EnrollmentVersion: enrollment, AuthorityVersion: authority + 1})); err == nil {
				t.Fatal(c.name, "admitted a stale security-key factor generation")
			}
		}
	})
}
