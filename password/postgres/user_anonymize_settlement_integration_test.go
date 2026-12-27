//go:build integration

package passwordpostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestUserAnonymizePasswordSettlementNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "password anonymization settlement", testUserAnonymizePasswordSettlement)
}

type passwordSettlementPolicy struct{}

func (passwordSettlementPolicy) Decide(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, nil
}

// The Password consumer is frozen into the cascade beside identity/email. Its
// genuine checkpoint, sealed once the residue is erased, is applied by the
// kernel owner; settlement stays pending while identity/email has no
// application, then terminalizes the account once it does.
func testUserAnonymizePasswordSettlement(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, config SignupConfig, _ *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	request := fresh("password-settlement@example.test", 'S')
	original, err := service.Signup(ctx, request)
	if err != nil || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create native Password custody through signup", err)
	}
	command := base64Command(t, original.Recovery)
	var subject identity.UserID
	if err := pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.registration_bindings WHERE command_id=$1`, command).Scan(&subject); err != nil {
		t.Fatal("read the native signup subject", err)
	}
	scope, material := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: request.TenantID, SubjectID: subject}, command)
	installPasswordCompletionHistory(t, ctx, pool)
	installPasswordSettlementHistory(t, ctx, pool)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,1,'identity/email',1,decode(repeat('26',32),'hex'))`, string(scope.TenantID), string(scope.CascadeID)); err != nil {
		t.Fatal("freeze identity/email beside identity/password", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	erasePasswordCompletionResidue(t, ctx, pool, service, config, scope, material, func() {})

	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{0x63})
	if err != nil {
		t.Fatal(err)
	}
	completion, err := NewAnonymizedPasswordCompletion(pool, PasswordAnonymizationCompletionConfiguration{
		Repository: config.Repository, ConsumerContract: material.Contract, RetentionPolicyVersion: material.RetentionPolicyVersion,
		CurrentKeyVersion: 3, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{3: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	application, err := kernel.NewUserAnonymizePasswordApplication(pool, kernel.UserAnonymizePasswordApplicationConfig{
		ConsumerContract: material.Contract, RetentionPolicyVersion: material.RetentionPolicyVersion, MaximumDuration: 4 * time.Second, Completion: completion,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := application.Apply(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) {
		t.Fatal("the owner applied a Password consumer that has no checkpoint", err)
	}
	sealed, err := completion.Complete(ctx, scope)
	if err != nil || sealed.State != PasswordAnonymizationApplied {
		t.Fatal("seal the Password checkpoint", sealed.State, err)
	}
	applied, err := application.Apply(ctx, scope)
	if err != nil || applied.EvidenceKeyVersion != 3 || applied.AcknowledgementDigest == ([32]byte{}) {
		t.Fatal("apply the sealed Password checkpoint to the owner", applied, err)
	}
	if status, err := application.Status(ctx, scope); err != nil || status != applied {
		t.Fatal("the owner status did not read the applied record", status, err)
	}

	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	policy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 5, Authorization: passwordSettlementPolicy{}}
	// The settlement service decides each scope for its own tenant and user;
	// the caller fixes only the service-account subject, action and revision.
	caller := authorization.DecisionContext{PolicyRevision: 5, Request: authorization.Request{
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AQEBAQEBAQEBAQEBAQEBAQ"},
		Action:  authorization.Action(identity.UserAnonymizeSettleOperation().OperationID)}}
	settlement, err := kernel.NewUserAnonymizeSettlementService(kernel.UserAnonymizeSettlementServiceConfig{Pool: pool, Audit: audits, Lifecycle: lifecycle,
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 4 * time.Second, LeaseDuration: 8 * time.Second, CurrentFingerprintKeyVersion: 1,
			RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, AdmissionPolicy: policy, QueryPolicy: policy},
		Caller: caller, PolicyID: "identity-settlement", PolicyVersion: 5, RetentionPolicyVersion: material.RetentionPolicyVersion})
	if err != nil {
		t.Fatal("compose settlement service", err)
	}
	open, version, err := settlement.Observe(ctx, scope)
	if err != nil || open.Consumers != 1 {
		t.Fatal("only identity/email should remain open once Password is applied", open, err)
	}
	settle := kernel.UserAnonymizeSettlementScope{Cascade: scope, UserVersion: version}
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	if _, err := settlement.Settle(ctx, newID(), settle); !errors.Is(err, kernel.ErrUserAnonymizeSettlementPending) {
		t.Fatal("settlement closed while identity/email had no application", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumer_applications(tenant_id,cascade_id,generation,consumer_id,acknowledgement_digest,evidence_key_version,applied_at)
 VALUES($1,$2,1,'identity/email',decode(repeat('5a',32),'hex'),1,statement_timestamp())`, string(scope.TenantID), string(scope.CascadeID)); err != nil {
		t.Fatal("record the identity/email owner application", err)
	}
	result, err := settlement.Settle(ctx, newID(), settle)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("settle the cascade with identity/password applied", err)
	}
	var cascadeState, userStatus string
	if err := pool.Raw().QueryRow(ctx, `SELECT c.state,u.status FROM identity.user_anonymize_cascades c JOIN identity.users u USING(tenant_id,user_id)
 WHERE c.tenant_id=$1 AND c.cascade_id=$2`, string(scope.TenantID), string(scope.CascadeID)).Scan(&cascadeState, &userStatus); err != nil || cascadeState != "anonymized" || userStatus != "anonymized" {
		t.Fatal("the settled cascade did not terminalize the account", cascadeState, userStatus, err)
	}
}

// installPasswordSettlementHistory installs the kernel owner application chain
// through settlement on top of the seeded admitted cascade.
func installPasswordSettlementHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	for _, source := range []migrations.Source{
		kernel.UserAnonymizeSessionApplicationMigrationSource{Version: 530},
		kernel.UserAnonymizeCacheApplicationMigrationSource{Version: 531, ValidationVersion: 532},
		kernel.UserAnonymizeLocaleApplicationMigrationSource{Version: 533, ValidationVersion: 534},
		kernel.UserAnonymizeMFAApplicationMigrationSource{Version: 535, ValidationVersion: 536},
		kernel.UserAnonymizeConsumerOwnerMigrationSource{Version: 537, ValidationVersion: 538},
		kernel.UserAnonymizeSettlementMigrationSource{Version: 539, ValidationVersion: 540},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load the owner application chain", err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install the owner application chain", step.Name(), err)
			}
		}
	}
	if err := kernel.RequireUserAnonymizeConsumerOwners(ctx, pool); err != nil {
		t.Fatal("the owner chain did not pass readiness", err)
	}
	// Settlement also closes export objects, so it reads their storage.
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	cascade := kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}
	job := kernel.PrivacyExportJobMigrationSource{Base: cascade, Version: 541}
	worker := kernel.PrivacyExportWorkerMigrationSource{Base: job, Version: 542, ValidationVersion: 543}
	history, err := (kernel.PrivacyExportObjectMigrationSource{Base: worker, Version: 544}).Load(ctx)
	if err != nil {
		t.Fatal("load export object history", err)
	}
	for _, step := range history {
		if step.Version() >= 541 {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install export object history", step.Name(), err)
			}
		}
	}
}
