//go:build integration

package postgres

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

type settlementAuditFixture struct{}

func (settlementAuditFixture) Descriptor() ContributorDescriptor {
	return (&domainAuditPhase{}).Descriptor()
}

func (settlementAuditFixture) PersistAudits(ctx context.Context, w Work) error {
	records, err := w.StagedAudits()
	if err != nil || len(records) != 1 {
		return identity.UnavailableError{}
	}
	r := records[0].Record
	if r.Action() != identity.UserAnonymizeSettleOperation().OperationID || r.Subject().Type() != "user" || r.Subject().ID() != "target-user" ||
		r.Attributes()["retention.class"] != "protected" {
		return identity.UnavailableError{}
	}
	_, err = w.Exec(ctx, `INSERT INTO public.identity_test_settlement_audits(event_id,command_id) VALUES($1,$2)`, r.ID(), string(w.state.binding.CommandID))
	return err
}

func (settlementAuditFixture) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return settlementFixtureRecovery(ctx, w, `SELECT count(*) FROM public.identity_test_settlement_audits WHERE command_id=$1`)
}

type settlementLifecycleFixture struct{}

func (settlementLifecycleFixture) Descriptor() ContributorDescriptor {
	return (&domainLifecyclePhase{}).Descriptor()
}

func (settlementLifecycleFixture) PersistLifecycle(ctx context.Context, w Work) error {
	events, err := w.StagedLifecycle()
	if err != nil || len(events) != 1 {
		return identity.UnavailableError{}
	}
	e := events[0]
	if e.TenantID != "test-tenant" || e.SubjectType != "user" || e.SubjectID != "target-user" || e.EventType != identity.UserAnonymizedEvent ||
		e.OperationID != identity.UserAnonymizeSettleOperation().OperationID || e.CommandID != w.state.binding.CommandID {
		return identity.UnavailableError{}
	}
	_, err = w.Exec(ctx, `INSERT INTO public.identity_test_settlement_events(event_id,command_id,event_type,before_version,after_version)
 VALUES($1,$2,$3,$4::numeric,$5::numeric)`, e.ID, string(e.CommandID), e.EventType, e.BeforeVersion, e.AfterVersion)
	return err
}

func (settlementLifecycleFixture) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return settlementFixtureRecovery(ctx, w, `SELECT count(*) FROM public.identity_test_settlement_events WHERE command_id=$1`)
}

func settlementFixtureRecovery(ctx context.Context, w RecoveryWork, sql string) (RecoveryStatus, error) {
	b, err := w.Scope()
	if err != nil {
		return RecoveryUnknown, err
	}
	rows, err := w.Query(ctx, sql, string(b.CommandID))
	if err != nil {
		return RecoveryUnknown, err
	}
	defer rows.Close()
	var n int
	if !rows.Next() || rows.Scan(&n) != nil {
		return RecoveryUnknown, identity.UnavailableError{}
	}
	if n == 1 {
		return RecoveryCommitted, nil
	}
	return RecoveryNotCommitted, nil
}

func TestUserAnonymizeSettlementNativeAdmission(t *testing.T) {
	proveUserAnonymizeServiceAdmission(t, func(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract) {
		proveUserAnonymizeSettlement(t, ctx, pool, result, contracts)
	})
}

// proveUserAnonymizeSettlement terminalizes the committed held admission. It
// stays pending, writing nothing, while frozen consumers lack applications; a
// stale user version conflicts; once every consumer is applied it commits the
// user and cascade transition with one audit and one identity.anonymized.v1;
// a replay recovers it, and the settled generation cannot settle again.
func proveUserAnonymizeSettlement(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract) {
	t.Helper()
	// The all-consumer widening refuses any predecessor but the validated
	// MFA allowance: here the locale history is still the live one.
	early, err := migrationSQL(UserAnonymizeConsumerOwnerMigrationSource{Version: 24, ValidationVersion: 25}.Load(ctx))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, early[0]); err == nil || !strings.Contains(err.Error(), "not the validated MFA predecessor") {
		t.Fatal("owner widening accepted a predecessor other than the MFA allowance", err)
	}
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
	} {
		sql, err := load()
		if err != nil {
			t.Fatal(err)
		}
		steps = append(steps, sql...)
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_settlement_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_settlement_events(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,event_type text NOT NULL,
 before_version numeric NOT NULL,after_version numeric NOT NULL);`); err != nil {
		t.Fatal(err)
	}
	// The policy decides each scope on its own: it denies one tenant, and it
	// sees exactly the scope's tenant and user, never a configured one.
	var decided []string
	denyAll := false
	policy := &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 5, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		decided = append(decided, string(dc.Request.Tenant)+"/"+string(dc.Request.Resource.ID))
		if dc.Request.Tenant == "other-tenant" || denyAll {
			return authorization.Decision{Outcome: authorization.Deny, Revision: dc.PolicyRevision}, nil
		}
		return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, nil
	})}
	caller := authorization.DecisionContext{PolicyRevision: 5, Request: authorization.Request{
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AQEBAQEBAQEBAQEBAQEBAQ"},
		Action:  authorization.Action(identity.UserAnonymizeSettleOperation().OperationID), Resource: authorization.Resource{Type: "identity.user"}}}
	service, err := NewUserAnonymizeSettlementService(UserAnonymizeSettlementServiceConfig{Pool: pool, Audit: settlementAuditFixture{}, Lifecycle: settlementLifecycleFixture{},
		Coordinator: CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 4 * time.Second, LeaseDuration: 8 * time.Second, CurrentFingerprintKeyVersion: 1,
			RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, AdmissionPolicy: policy, QueryPolicy: policy},
		Caller: caller, PolicyID: "identity-settlement", PolicyVersion: 5, RetentionPolicyVersion: 11})
	if err != nil {
		t.Fatal("compose settlement service", err)
	}
	// A caller pinned to one tenant or user is refused at construction.
	for name, pin := range map[string]func(*authorization.DecisionContext){
		"tenant":        func(dc *authorization.DecisionContext) { dc.Request.Tenant = "test-tenant" },
		"resource":      func(dc *authorization.DecisionContext) { dc.Request.Resource.ID = "target-user" },
		"resource type": func(dc *authorization.DecisionContext) { dc.Request.Resource.Type = "identity.organization" },
	} {
		pinned := caller.Clone()
		pin(&pinned)
		if _, err := NewUserAnonymizeSettlementService(UserAnonymizeSettlementServiceConfig{Pool: pool, Audit: settlementAuditFixture{}, Lifecycle: settlementLifecycleFixture{},
			Coordinator: CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 4 * time.Second, LeaseDuration: 8 * time.Second, CurrentFingerprintKeyVersion: 1,
				RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, AdmissionPolicy: policy, QueryPolicy: policy},
			Caller: pinned, PolicyID: "identity-settlement", PolicyVersion: 5, RetentionPolicyVersion: 11}); err == nil {
			t.Fatal("settlement service accepted a caller pinned by", name)
		}
	}
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID, CascadeID: result.UserAnonymize.CascadeID, Generation: 1}
	// Before the MFA allowance and the widening, the live allowance admits
	// only three consumers: no cascade could ever settle, so Observe and
	// Settle refuse with a typed ForbiddenError instead of reporting pending.
	var unchained identity.ForbiddenError
	if _, _, err := service.Observe(ctx, scope); !errors.As(err, &unchained) {
		t.Fatal("observe without the owner chain was not Forbidden", err)
	}
	unchainedID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Settle(ctx, unchainedID, UserAnonymizeSettlementScope{Cascade: scope, UserVersion: result.UserAnonymize.UserVersion}); !errors.As(err, &unchained) {
		t.Fatal("settle without the owner chain was not Forbidden", err)
	}
	for _, sql := range steps {
		if _, err := pool.Raw().Exec(ctx, sql); err != nil {
			t.Fatal("install settlement history", err)
		}
	}
	if err := RequireUserAnonymizeConsumerOwners(ctx, pool); err != nil {
		t.Fatal("widened allowance did not pass readiness", err)
	}
	index, err := migrationSQL(UserAnonymizePendingIndexMigrationSource{Version: 28}.Load(ctx))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, index[0]); err != nil {
		t.Fatal("install the pending cascade index", err)
	}
	provePendingUserAnonymizeSelection(t, ctx, pool, scope, true)
	installUserAnonymizeSettlementExportObjects(t, ctx, pool)
	open, version, err := service.Observe(ctx, scope)
	if err != nil || open.Consumers == 0 || open.Consumers == len(identity.UserAnonymizeConsumers()) || open.Objects != 0 || version != result.UserAnonymize.UserVersion {
		t.Fatal("observe the open closure of the pending generation", open, version, err)
	}
	terminal := func() (string, string, string) {
		t.Helper()
		var state, status, userVersion string
		if err := pool.Raw().QueryRow(ctx, `SELECT c.state,u.status,u.version::text FROM identity.user_anonymize_cascades c
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(c.tenant_id,c.user_id) WHERE c.tenant_id=$1 AND c.cascade_id=$2`, string(scope.TenantID), string(scope.CascadeID)).Scan(&state, &status, &userVersion); err != nil {
			t.Fatal(err)
		}
		return state, status, userVersion
	}
	id := func() identity.CommandID {
		t.Helper()
		v, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	settle := UserAnonymizeSettlementScope{Cascade: scope, UserVersion: version}
	if _, err := service.Settle(ctx, id(), settle); !errors.Is(err, ErrUserAnonymizeSettlementPending) {
		t.Fatal("settlement with unapplied consumers did not stay pending", err)
	}
	if state, status, _ := terminal(); state != "pending" || status != "suspended" {
		t.Fatal("a pending settlement wrote the terminal state", state, status)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumer_applications(tenant_id,cascade_id,generation,consumer_id,acknowledgement_digest,evidence_key_version,applied_at)
 SELECT m.tenant_id,m.cascade_id,m.generation,m.consumer_id,decode(repeat('5a',32),'hex'),1,statement_timestamp() FROM identity.user_anonymize_consumers m
 WHERE m.tenant_id=$1 AND m.cascade_id=$2 AND NOT EXISTS (SELECT 1 FROM identity.user_anonymize_consumer_applications a
  WHERE (a.tenant_id,a.cascade_id,a.generation,a.consumer_id)=(m.tenant_id,m.cascade_id,m.generation,m.consumer_id))`, string(scope.TenantID), string(scope.CascadeID)); err != nil {
		t.Fatal("record the remaining owner applications", err)
	}
	if open, _, err := service.Observe(ctx, scope); err != nil || open.Consumers != 0 || open.Objects != 0 {
		t.Fatal("closure did not close after every application", open, err)
	}
	// One unerased export object blocks settlement and is named; retained
	// encrypted under the live hold it no longer blocks.
	const object = "BAQEBAQEBAQEBAQEBAQEBA"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.privacy_export_jobs(tenant_id,user_id,export_id,command_id,privacy_epoch,status,requested_at,snapshot_digest,receipt)
 VALUES($1,$2,'CQkJCQkJCQkJCQkJCQkJCQ','CgoKCgoKCgoKCgoKCgoKCg',7,'cancelled',statement_timestamp(),decode(repeat('11',32),'hex'),decode('01','hex'))`,
		string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("seed one export job", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.privacy_export_objects(tenant_id,user_id,export_id,worker_generation,object_id,object_ref_digest,snapshot_digest,privacy_epoch,claim_id,created_at,status)
 VALUES($1,$2,'CQkJCQkJCQkJCQkJCQkJCQ',1,$3,decode(repeat('22',32),'hex'),decode(repeat('11',32),'hex'),7,'CwsLCwsLCwsLCwsLCwsLCw',statement_timestamp(),'erasure-pending')`,
		string(scope.TenantID), string(scope.UserID), object); err != nil {
		t.Fatal("seed one unerased export object", err)
	}
	if open, _, err := service.Observe(ctx, scope); err != nil || open.Consumers != 0 || open.Objects != 1 || len(open.ObjectIDs) != 1 || open.ObjectIDs[0] != object {
		t.Fatal("an unerased export object was not named as blocking", open, err)
	}
	if _, err := service.Settle(ctx, id(), settle); !errors.Is(err, ErrUserAnonymizeSettlementPending) {
		t.Fatal("an unerased export object did not keep settlement pending", err)
	}
	if state, status, _ := terminal(); state != "pending" || status != "suspended" {
		t.Fatal("a blocked settlement wrote the terminal state", state, status)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_objects SET status='retained-encrypted-under-hold' WHERE object_id=$1`, object); err != nil {
		t.Fatal(err)
	}
	// The harness released the admission's hold before this check runs, so
	// an encrypted retention without a live hold still blocks.
	if open, _, err := service.Observe(ctx, scope); err != nil || open.Objects != 1 {
		t.Fatal("an object retained without a live hold did not block", open, err)
	}
	// Placing the hold again advances the epoch as the native hold writer
	// does; settlement accepts that history and the live hold decides.
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2 AND NOT legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("place the hold again", err)
	}
	if open, _, err := service.Observe(ctx, scope); err != nil || open.Objects != 0 {
		t.Fatal("an object retained under the live hold still blocked", open, err)
	}
	var conflict identity.ConflictError
	if _, err := service.Settle(ctx, id(), UserAnonymizeSettlementScope{Cascade: scope, UserVersion: version + 1}); !errors.As(err, &conflict) {
		t.Fatal("a stale user version settled", err)
	}
	// A consumer closure that reopens between the service's snapshot check
	// and the contributor's locked recheck is a ConflictError that writes no
	// terminal state. The test trigger reopens it when the settlement's
	// command claim is reserved, after the snapshot already saw it closed.
	const reopened = "DAwMDAwMDAwMDAwMDAwMDA"
	// Each export holds one object and each privacy epoch one export, so the
	// reopened object belongs to a second, cancelled export of an older epoch.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.privacy_export_jobs(tenant_id,user_id,export_id,command_id,privacy_epoch,status,requested_at,snapshot_digest,receipt)
 VALUES($1,$2,'Dg4ODg4ODg4ODg4ODg4ODg','Dw8PDw8PDw8PDw8PDw8PDw',6,'cancelled',statement_timestamp(),decode(repeat('11',32),'hex'),decode('01','hex'))`,
		string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("seed the second export job", err)
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.identity_test_reopen_settlement() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO identity.privacy_export_objects(tenant_id,user_id,export_id,worker_generation,object_id,object_ref_digest,snapshot_digest,privacy_epoch,claim_id,created_at,status)
 VALUES('test-tenant','target-user','Dg4ODg4ODg4ODg4ODg4ODg',1,'`+reopened+`',decode(repeat('33',32),'hex'),decode(repeat('11',32),'hex'),6,'DQ0NDQ0NDQ0NDQ0NDQ0NDQ',statement_timestamp(),'erasure-pending');
 RETURN NULL;
END $$;
CREATE TRIGGER identity_test_reopen_settlement AFTER INSERT ON identity.identity_command_id_claims
 FOR EACH ROW WHEN (NEW.purpose = '`+identity.UserAnonymizeSettleOperation().OperationID+`') EXECUTE FUNCTION public.identity_test_reopen_settlement()`); err != nil {
		t.Fatal("install the reopen barrier", err)
	}
	var reopenedConflict identity.ConflictError
	reopenedID := id()
	if _, err := service.Settle(ctx, reopenedID, settle); !errors.As(err, &reopenedConflict) {
		t.Fatal("a closure reopened after the snapshot did not conflict", err)
	}
	// The conflicted attempt left a NotCommitted record. A retry of that
	// command under a policy that now denies the scope is Forbidden before
	// any reservation: denial discloses no record, so it never reaches
	// ReserveCommand, and nothing settles.
	denyAll = true
	var deniedRetry identity.ForbiddenError
	if _, err := service.Settle(ctx, reopenedID, settle); !errors.As(err, &deniedRetry) {
		t.Fatal("a denied retry after a NotCommitted attempt was not Forbidden", err)
	}
	denyAll = false
	if state, status, userVersion := terminal(); state != "pending" || status != "suspended" || userVersion != "4" {
		t.Fatal("a reopened closure wrote terminal state", state, status, userVersion)
	}
	var reopenEvents int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.identity_test_settlement_events`).Scan(&reopenEvents); err != nil || reopenEvents != 0 {
		t.Fatal("a reopened closure emitted identity.anonymized.v1", reopenEvents, err)
	}
	if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER identity_test_reopen_settlement ON identity.identity_command_id_claims;
DROP FUNCTION public.identity_test_reopen_settlement();
UPDATE identity.privacy_export_objects SET status='retained-encrypted-under-hold' WHERE object_id='`+reopened+`'`); err != nil {
		t.Fatal("remove the reopen barrier", err)
	}
	// The harness recorded the session, session-cache and locale owner
	// applications through this exact native source; every committed
	// receipt must survive settlement.
	sourceKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x5E})
	if err != nil {
		t.Fatal(err)
	}
	source := testUserAnonymizeNativeSessionSource{key: sourceKey}
	retention := result.UserAnonymize.RetentionPolicyVersion
	sessionApplication, err := NewUserAnonymizeSessionApplication(pool, UserAnonymizeSessionApplicationConfig{
		ConsumerContract: contracts["identity/session"], RetentionPolicyVersion: retention, MaximumDuration: 4 * time.Second, Completion: source})
	if err != nil {
		t.Fatal(err)
	}
	cacheApplication, err := NewUserAnonymizeSessionCacheApplication(pool, UserAnonymizeSessionCacheApplicationConfig{
		ConsumerContract: contracts["identity/session/valkey"], RetentionPolicyVersion: retention, MaximumDuration: 4 * time.Second, Completion: source})
	if err != nil {
		t.Fatal(err)
	}
	localeApplication, err := NewUserAnonymizeLocaleApplication(pool, UserAnonymizeLocaleApplicationConfig{
		ConsumerContract: contracts["identity/i18n"], RetentionPolicyVersion: retention, MaximumDuration: 4 * time.Second, Completion: source})
	if err != nil {
		t.Fatal(err)
	}
	type receipt struct {
		consumer      string
		status, apply func() (any, error)
		recorded      any
	}
	receipts := []receipt{
		{consumer: "identity/session", status: func() (any, error) { return sessionApplication.Status(ctx, scope) }, apply: func() (any, error) { return sessionApplication.Apply(ctx, scope) }},
		{consumer: "identity/session/valkey", status: func() (any, error) { return cacheApplication.Status(ctx, scope) }, apply: func() (any, error) { return cacheApplication.Apply(ctx, scope) }},
		{consumer: "identity/i18n", status: func() (any, error) { return localeApplication.Status(ctx, scope) }, apply: func() (any, error) { return localeApplication.Apply(ctx, scope) }},
	}
	for i := range receipts {
		if receipts[i].recorded, err = receipts[i].status(); err != nil {
			t.Fatal("read the recorded application before settlement", receipts[i].consumer, err)
		}
	}
	command := id()
	settled, err := service.Settle(ctx, command, settle)
	if err != nil || settled.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("complete closure did not settle", settled.Outcome, err)
	}
	if state, status, userVersion := terminal(); state != "anonymized-held" || status != "anonymized" || userVersion != "5" {
		t.Fatal("held settlement terminal state", state, status, userVersion)
	}
	provePendingUserAnonymizeSelection(t, ctx, pool, scope, false)
	// A second tenant's scope is decided for that tenant and user: the policy
	// denies it, so its settle is Forbidden while this tenant's settled.
	var denied identity.ForbiddenError
	other := UserAnonymizeCascadeScope{TenantID: "other-tenant", UserID: "target-user", CascadeID: scope.CascadeID, Generation: 1}
	if _, err := service.Settle(ctx, id(), UserAnonymizeSettlementScope{Cascade: other, UserVersion: version}); !errors.As(err, &denied) {
		t.Fatal("a denied tenant's settlement was not Forbidden", err)
	}
	if !slices.Contains(decided, "test-tenant/target-user") || !slices.Contains(decided, "other-tenant/target-user") {
		t.Fatal("settlement was not decided per scope", decided)
	}
	// Committed is final: every consumer's late exact retry replays its
	// recorded application instead of conflicting with the settled
	// generation, so a source that quietly needs a pending cascade fails here.
	for _, r := range receipts {
		if replayed, err := r.apply(); err != nil || replayed != r.recorded {
			t.Fatal("an exact retry after settlement lost its committed application", r.consumer, replayed, r.recorded, err)
		}
	}
	// The stale-version and reopened-closure attempts above each left only
	// their own conflict audit; the settlement adds exactly one audit and one
	// identity.anonymized.v1.
	var audits, settledAudits, events int
	var eventType, before, after string
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM public.identity_test_settlement_audits),
 (SELECT count(*) FROM public.identity_test_settlement_audits WHERE command_id=$1),(SELECT count(*) FROM public.identity_test_settlement_events),
 e.event_type,e.before_version::text,e.after_version::text FROM public.identity_test_settlement_events e`, string(command)).Scan(&audits, &settledAudits, &events, &eventType, &before, &after); err != nil ||
		audits != 3 || settledAudits != 1 || events != 1 || eventType != identity.UserAnonymizedEvent || before != "4" || after != "5" {
		t.Fatal("settlement audit or identity.anonymized.v1", audits, settledAudits, events, eventType, before, after, err)
	}
	if replay, err := service.Settle(ctx, command, settle); err != nil || replay.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("settlement replay did not recover the committed outcome", replay.Outcome, err)
	}
	if recovered, err := service.Recover(ctx, command, scope); err != nil || recovered.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("settlement recovery", recovered.Outcome, err)
	}
	if _, _, err := service.Observe(ctx, scope); !errors.As(err, &conflict) {
		t.Fatal("a settled generation still observed as pending", err)
	}
	if _, err := service.Settle(ctx, id(), UserAnonymizeSettlementScope{Cascade: scope, UserVersion: 5}); err == nil {
		t.Fatal("a settled generation settled again")
	}
}

func migrationSQL(steps []migrations.Migration, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(steps))
	for _, step := range steps {
		out = append(out, step.UpSQL())
	}
	return out, nil
}

// installUserAnonymizeSettlementExportObjects adds the export job, worker and
// object histories after the harness's installed prefix, so a test can seed
// export object rows the settlement reads.
func installUserAnonymizeSettlementExportObjects(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	base := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: base, Version: 12}
	fence := UserAnonymizeFenceMigrationSource{Base: credentials, Version: 13, ValidationVersion: 14}
	cascade := UserAnonymizeCascadeMigrationSource{Base: fence, Version: 15}
	job := PrivacyExportJobMigrationSource{Base: cascade, Version: 40}
	worker := PrivacyExportWorkerMigrationSource{Base: job, Version: 41, ValidationVersion: 42}
	history, err := (PrivacyExportObjectMigrationSource{Base: worker, Version: 43}).Load(ctx)
	if err != nil {
		t.Fatal("load export object history", err)
	}
	for _, step := range history {
		if step.Version() < 40 {
			continue
		}
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install export object history", step.Name(), err)
		}
	}
}

// provePendingUserAnonymizeSelection pages the whole pending set one cascade
// at a time and checks the scope's membership, then checks that the page
// query is an index scan of the partial pending index.
func provePendingUserAnonymizeSelection(t *testing.T, ctx context.Context, pool *database.Pool, scope UserAnonymizeCascadeScope, want bool) {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	found := false
	var cursor UserAnonymizePendingCursor
	for range 1000 {
		page, err := SelectPendingUserAnonymizeCascades(bounded, pool.Raw(), cursor, 1)
		if err != nil || len(page.Scopes) > 1 {
			t.Fatal("select pending cascades", err)
		}
		for _, s := range page.Scopes {
			found = found || s == scope
		}
		if !page.More {
			break
		}
		cursor = page.Next
	}
	if found != want {
		t.Fatal("pending selection membership", found, want)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan=off`); err != nil {
		t.Fatal(err)
	}
	var plan string
	if err := tx.QueryRow(ctx, "EXPLAIN (FORMAT JSON) "+selectPendingUserAnonymizeCascadesSQL, "test-tenant", "AAAAAAAAAAAAAAAAAAAAAA", 64).Scan(&plan); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan, `"Index Name": "user_anonymize_cascades_pending"`) || strings.Contains(plan, `"Node Type": "Sort"`) {
		t.Fatal("pending page is not an ordered scan of the partial index", plan)
	}
}
