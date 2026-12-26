//go:build integration

package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// testComposedConsumers proves absence from a test-owned composition record:
// a consumer listed there was composed; one listed as never_composed and not
// composed is proven absent. Anything else is unproven.
type testComposedConsumers struct{}

func (testComposedConsumers) ProveUserAnonymizeConsumerNeverComposed(ctx context.Context, read UserAnonymizeAbsenceRead, scope UserAnonymizeCascadeScope, consumer string, lock bool) (bool, error) {
	sql := `SELECT composed FROM public.identity_test_composition WHERE consumer_id=$1`
	if lock {
		sql += ` FOR SHARE`
	}
	var composed bool
	err := read(ctx, sql, []any{consumer}, &composed)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || composed {
		return false, err
	}
	// Never composed is not enough: the consumer's storage must hold nothing
	// for the user.
	var stored bool
	if err := read(ctx, `SELECT EXISTS(SELECT 1 FROM public.identity_test_consumer_storage WHERE consumer_id=$1 AND tenant_id=$2 AND user_id=$3)`,
		[]any{consumer, string(scope.TenantID), string(scope.UserID)}, &stored); err != nil {
		return false, err
	}
	return !stored, nil
}

func TestUserAnonymizeSettlementNeverComposedConsumers(t *testing.T) {
	proveUserAnonymizeServiceAdmission(t, func(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract) {
		proveUserAnonymizeNeverComposedSettlement(t, ctx, pool, result, contracts)
	})
}

// proveUserAnonymizeNeverComposedSettlement closes a never-composed consumer
// as never-composed, keeps a composed consumer without an application open
// and named, and conflicts when a consumer is composed between the snapshot
// and the locked settlement.
func proveUserAnonymizeNeverComposedSettlement(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract) {
	t.Helper()
	var steps []string
	for _, load := range []func() ([]string, error){
		func() ([]string, error) {
			return migrationSQL(UserAnonymizeMFAApplicationMigrationSource{Version: 22, ValidationVersion: 23}.Load(ctx))
		},
		func() ([]string, error) {
			return migrationSQL(UserAnonymizeConsumerOwnerMigrationSource{Version: 24, ValidationVersion: 25}.Load(ctx))
		},
		func() ([]string, error) {
			return migrationSQL(UserAnonymizeSettlementMigrationSource{Version: 26, ValidationVersion: 27}.Load(ctx))
		},
		func() ([]string, error) {
			return migrationSQL(UserAnonymizeConsumerAbsenceMigrationSource{Version: 28, ValidationVersion: 29}.Load(ctx))
		},
	} {
		sql, err := load()
		if err != nil {
			t.Fatal(err)
		}
		steps = append(steps, sql...)
	}
	for _, sql := range steps {
		if _, err := pool.Raw().Exec(ctx, sql); err != nil {
			t.Fatal("install settlement and absence history", err)
		}
	}
	installUserAnonymizeSettlementExportObjects(t, ctx, pool)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_settlement_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_settlement_events(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,event_type text NOT NULL,
 before_version numeric NOT NULL,after_version numeric NOT NULL);
CREATE TABLE public.identity_test_composition(consumer_id text PRIMARY KEY,composed boolean NOT NULL);
INSERT INTO public.identity_test_composition VALUES('scim',false),('oauth-server',true),('scim/organization',false),('sso',false);
CREATE TABLE public.identity_test_consumer_storage(consumer_id text NOT NULL,tenant_id text NOT NULL,user_id text NOT NULL);
INSERT INTO public.identity_test_consumer_storage VALUES('sso','test-tenant','target-user')`); err != nil {
		t.Fatal(err)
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
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID, CascadeID: result.UserAnonymize.CascadeID, Generation: 1}
	// Every consumer but the three in the composition record gets an
	// ordinary application.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumer_applications(tenant_id,cascade_id,generation,consumer_id,acknowledgement_digest,evidence_key_version,applied_at)
 SELECT m.tenant_id,m.cascade_id,m.generation,m.consumer_id,decode(repeat('5a',32),'hex'),1,statement_timestamp() FROM identity.user_anonymize_consumers m
 WHERE m.tenant_id=$1 AND m.cascade_id=$2 AND m.consumer_id NOT IN ('scim','oauth-server','scim/organization','sso')
 AND NOT EXISTS (SELECT 1 FROM identity.user_anonymize_consumer_applications a
  WHERE (a.tenant_id,a.cascade_id,a.generation,a.consumer_id)=(m.tenant_id,m.cascade_id,m.generation,m.consumer_id))`, string(scope.TenantID), string(scope.CascadeID)); err != nil {
		t.Fatal("record the composed owner applications", err)
	}
	// Never-composed consumers do not block; a composed one without an
	// application stays open and named.
	// sso was never composed but its storage still holds the user's rows, so
	// it stays open and named beside the composed oauth-server.
	open, version, err := service.Observe(ctx, scope)
	if err != nil || open.Consumers != 2 || !slices.Equal(open.ConsumerIDs, []string{"oauth-server", "sso"}) || open.Objects != 0 {
		t.Fatal("a composed consumer and a stored never-composed consumer were not the open ones", open, err)
	}
	settle := UserAnonymizeSettlementScope{Cascade: scope, UserVersion: version}
	newID := func() identity.CommandID {
		t.Helper()
		v, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if _, err := service.Settle(ctx, newID(), settle); !errors.Is(err, ErrUserAnonymizeSettlementPending) {
		t.Fatal("a composed consumer without an application did not keep settlement pending", err)
	}
	if _, err := pool.Raw().Exec(ctx, `DELETE FROM public.identity_test_consumer_storage WHERE consumer_id='sso'`); err != nil {
		t.Fatal("erase the never-composed consumer's stored rows", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumer_applications(tenant_id,cascade_id,generation,consumer_id,acknowledgement_digest,evidence_key_version,applied_at)
 VALUES($1,$2,1,'oauth-server',decode(repeat('5a',32),'hex'),1,statement_timestamp())`, string(scope.TenantID), string(scope.CascadeID)); err != nil {
		t.Fatal("record the composed consumer's application", err)
	}
	// A consumer composed between the snapshot and the locked settlement
	// stays open there: the barrier composes scim/organization when the
	// settlement's command claim is reserved.
	if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.identity_test_compose_late() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE public.identity_test_composition SET composed=true WHERE consumer_id='scim/organization';
 RETURN NULL;
END $$;
CREATE TRIGGER identity_test_compose_late AFTER INSERT ON identity.identity_command_id_claims
 FOR EACH ROW WHEN (NEW.purpose = '`+identity.UserAnonymizeSettleOperation().OperationID+`') EXECUTE FUNCTION public.identity_test_compose_late()`); err != nil {
		t.Fatal("install the late-composition barrier", err)
	}
	var conflict identity.ConflictError
	if _, err := service.Settle(ctx, newID(), settle); !errors.As(err, &conflict) {
		t.Fatal("a consumer composed after the snapshot did not conflict", err)
	}
	var absent int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE cascade_id=$1 AND absence_reason IS NOT NULL`,
		string(scope.CascadeID)).Scan(&absent); err != nil || absent != 0 {
		t.Fatal("a conflicting settlement left never-composed rows", absent, err)
	}
	if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER identity_test_compose_late ON identity.identity_command_id_claims;
DROP FUNCTION public.identity_test_compose_late();
UPDATE public.identity_test_composition SET composed=false WHERE consumer_id='scim/organization'`); err != nil {
		t.Fatal("remove the late-composition barrier", err)
	}
	settled, err := service.Settle(ctx, newID(), settle)
	if err != nil || settled.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("never-composed consumers did not let settlement close", settled.Outcome, err)
	}
	rows, err := pool.Raw().Query(ctx, `SELECT consumer_id FROM identity.user_anonymize_consumer_applications
 WHERE cascade_id=$1 AND absence_reason='never-composed' AND acknowledgement_digest IS NULL AND evidence_key_version IS NULL ORDER BY consumer_id`, string(scope.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	var recorded []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		recorded = append(recorded, id)
	}
	rows.Close()
	if rows.Err() != nil || !slices.Equal(recorded, []string{"scim", "scim/organization", "sso"}) {
		t.Fatal("settlement did not record exactly the never-composed consumers", recorded, rows.Err())
	}
	// A consumer composed after settlement reads its never-composed row as a
	// typed answer, never an outage, and cannot record an application over it.
	sso, err := NewUserAnonymizeSSOApplication(pool, UserAnonymizeSSOApplicationConfig{ConsumerContract: contracts["sso"],
		RetentionPolicyVersion: result.UserAnonymize.RetentionPolicyVersion, MaximumDuration: 4 * time.Second, Completion: neverComposedSSOSource{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sso.Status(ctx, scope); !errors.Is(err, ErrUserAnonymizeConsumerNeverComposed) {
		t.Fatal("a never-composed row did not read as never composed", err)
	}
	if _, err := sso.Apply(ctx, scope); !errors.Is(err, ErrUserAnonymizeConsumerNeverComposed) {
		t.Fatal("an application was attempted over a never-composed row", err)
	}
	// The pairing check refuses a row that claims both an acknowledgement
	// and an absence reason.
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.user_anonymize_consumer_applications SET absence_reason='never-composed'
 WHERE cascade_id=$1 AND consumer_id='oauth-server'`, string(scope.CascadeID)); err == nil {
		t.Fatal("an application kept its acknowledgement with an absence reason")
	}
}

// neverComposedSSOSource stands in for an sso completion source composed only
// after settlement; the settled generation must never reach it.
type neverComposedSSOSource struct{}

func (neverComposedSSOSource) ReadUserAnonymizeSSOCompletion(context.Context, pgx.Tx, UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return identity.LifecycleAcknowledgementV1{}, identity.UnavailableError{}
}
