//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authorityv5 "github.com/faustbrian/go-authorization/v5/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// The authorization owner seals authorization/valkey before settlement:
// settlement with never-composed closure keeps that single application and
// writes no absence row over it.
func TestUserAnonymizeAuthorizationCacheSealedBeforeNeverComposedSettlement(t *testing.T) {
	proveUserAnonymizeServiceAdmission(t, func(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract) {
		proveAuthorizationCacheAndNeverComposed(t, ctx, pool, result, contracts, true)
	})
}

// Settlement closes authorization/valkey as never composed first: the owner
// cannot apply over that row afterwards, so it is never written twice.
func TestUserAnonymizeAuthorizationCacheNeverComposedBeforeSeal(t *testing.T) {
	proveUserAnonymizeServiceAdmission(t, func(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract) {
		proveAuthorizationCacheAndNeverComposed(t, ctx, pool, result, contracts, false)
	})
}

func proveAuthorizationCacheAndNeverComposed(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract, sealFirst bool) {
	t.Helper()
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID, CascadeID: result.UserAnonymize.CascadeID, Generation: 1}
	installAuthorizationNeverComposedHistory(t, ctx, pool)
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`,
		string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{0x43})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewUserAnonymizeAuthorization(pool, UserAnonymizeAuthorizationConfig{
		ConsumerContract: contracts["authorization"], CacheConsumerContract: contracts["authorization/valkey"], RetentionPolicyVersion: 11,
		MaximumDuration: 4 * time.Second, CurrentKeyVersion: 3, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{3: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	application, err := NewUserAnonymizeAuthorizationApplication(pool, UserAnonymizeAuthorizationApplicationConfig{
		ConsumerContract: contracts["authorization"], RetentionPolicyVersion: 11, MaximumDuration: 4 * time.Second, Completion: owner,
	})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := NewUserAnonymizeAuthorizationCacheApplication(pool, UserAnonymizeAuthorizationCacheApplicationConfig{
		ConsumerContract: contracts["authorization/valkey"], RetentionPolicyVersion: 11, MaximumDuration: 4 * time.Second, Completion: owner,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Erase(ctx, scope); err != nil {
		t.Fatal("erase the authorization state", err)
	}
	if _, err := application.Apply(ctx, scope); err != nil {
		t.Fatal("apply the authorization acknowledgement", err)
	}
	if sealFirst {
		if _, err := owner.CompleteCache(ctx, scope); err != nil {
			t.Fatal("seal authorization/valkey", err)
		}
		if _, err := cache.Apply(ctx, scope); err != nil {
			t.Fatal("apply authorization/valkey", err)
		}
	}
	// Every other consumer gets an ordinary application; authorization/valkey
	// is recorded as never composed in this graph and holds no rows.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumer_applications(tenant_id,cascade_id,generation,consumer_id,acknowledgement_digest,evidence_key_version,applied_at)
 SELECT m.tenant_id,m.cascade_id,m.generation,m.consumer_id,decode(repeat('5a',32),'hex'),1,statement_timestamp() FROM identity.user_anonymize_consumers m
 WHERE m.tenant_id=$1 AND m.cascade_id=$2 AND m.consumer_id<>'authorization/valkey'
 AND NOT EXISTS (SELECT 1 FROM identity.user_anonymize_consumer_applications a
  WHERE (a.tenant_id,a.cascade_id,a.generation,a.consumer_id)=(m.tenant_id,m.cascade_id,m.generation,m.consumer_id))`, string(scope.TenantID), string(scope.CascadeID)); err != nil {
		t.Fatal("record the other owner applications", err)
	}
	policy := &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 5, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, nil
	})}
	caller := authorization.DecisionContext{PolicyRevision: 5, Request: authorization.Request{Tenant: "test-tenant",
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AQEBAQEBAQEBAQEBAQEBAQ"},
		Action:  authorization.Action(identity.UserAnonymizeSettleOperation().OperationID), Resource: authorization.Resource{Type: "identity.user", ID: "target-user"}}}
	service, err := NewUserAnonymizeSettlementService(UserAnonymizeSettlementServiceConfig{Pool: pool, Audit: settlementAuditFixture{}, Lifecycle: settlementLifecycleFixture{},
		Coordinator: CoordinatorConfig{MaximumDuration: 4 * time.Second, LeaseDuration: 8 * time.Second, CurrentFingerprintKeyVersion: 1,
			RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, AdmissionPolicy: policy, QueryPolicy: policy},
		Caller: caller, PolicyID: "identity-settlement", PolicyVersion: 5, RetentionPolicyVersion: 11, Absence: testComposedConsumers{}})
	if err != nil {
		t.Fatal("compose settlement service", err)
	}
	_, version, err := service.Observe(ctx, scope)
	if err != nil {
		t.Fatal("observe the closure", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if settled, err := service.Settle(ctx, id, UserAnonymizeSettlementScope{Cascade: scope, UserVersion: version}); err != nil || settled.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("settle the cascade", err)
	}
	if !sealFirst {
		if _, err := owner.CompleteCache(ctx, scope); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("authorization/valkey was sealed after settlement closed the generation", err)
		}
		if _, err := cache.Apply(ctx, scope); !errors.Is(err, ErrUserAnonymizeConsumerNeverComposed) {
			t.Fatal("authorization/valkey was applied over its never-composed row", err)
		}
	}
	var rows, absent int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE absence_reason IS NOT NULL) FROM identity.user_anonymize_consumer_applications
 WHERE cascade_id=$1 AND consumer_id='authorization/valkey'`, string(scope.CascadeID)).Scan(&rows, &absent); err != nil || rows != 1 {
		t.Fatal("authorization/valkey was not written exactly once", rows, err)
	}
	if sealFirst && absent != 0 || !sealFirst && absent != 1 {
		t.Fatal("authorization/valkey was closed by the wrong writer", sealFirst, absent)
	}
}

func installAuthorizationNeverComposedHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	roles, err := (AdminRoleAssignmentMigrationSource{Base: MigrationSource{}, Version: 900}).Load(ctx)
	if err != nil || len(roles) == 0 {
		t.Fatal("load the role assignment history", err)
	}
	steps := []migrations.Migration{roles[len(roles)-1]}
	for _, source := range []migrations.Source{
		UserAnonymizeMFAApplicationMigrationSource{Version: 22, ValidationVersion: 23},
		UserAnonymizeConsumerOwnerMigrationSource{Version: 24, ValidationVersion: 25},
		UserAnonymizeSettlementMigrationSource{Version: 26, ValidationVersion: 27},
		UserAnonymizeConsumerAbsenceMigrationSource{Version: 28, ValidationVersion: 29},
		UserAnonymizeAuthorizationMigrationSource{Version: 30},
		UserAnonymizeAuthorizationRoleEvidenceIndexMigrationSource{Version: 31},
	} {
		loaded, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		steps = append(steps, loaded...)
	}
	index, err := authorityv5.AuthoritySubjectIndexMigration(32)
	if err != nil {
		t.Fatal(err)
	}
	sqls, err := migrationSQL(steps, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range append(sqls, index.Up) {
		if _, err := pool.Raw().Exec(ctx, sql); err != nil {
			t.Fatal("install authorization settlement history", err)
		}
	}
	installUserAnonymizeSettlementExportObjects(t, ctx, pool)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_settlement_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_settlement_events(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,event_type text NOT NULL,
 before_version numeric NOT NULL,after_version numeric NOT NULL);
CREATE TABLE public.identity_test_composition(consumer_id text PRIMARY KEY,composed boolean NOT NULL);
INSERT INTO public.identity_test_composition VALUES('authorization/valkey',false);
CREATE TABLE public.identity_test_consumer_storage(consumer_id text NOT NULL,tenant_id text NOT NULL,user_id text NOT NULL)`); err != nil {
		t.Fatal(err)
	}
}
