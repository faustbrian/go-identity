//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

// Test-only audit/outbox seams that also prove their own participation, so the
// executor's recovery-capable composition can be exercised end to end.
type tenantLifecycleAuditPhase struct{ fail bool }

func (*tenantLifecycleAuditPhase) Descriptor() ContributorDescriptor {
	return (&domainAuditPhase{}).Descriptor()
}

func (p *tenantLifecycleAuditPhase) PersistAudits(ctx context.Context, w Work) error {
	records, err := w.StagedAudits()
	if err != nil {
		return err
	}
	for _, staged := range records {
		r := staged.Record
		if _, err := w.Exec(ctx, `INSERT INTO public.tenant_test_audits(event_id,command_id,action,subject_type,subject_id,succeeded) VALUES($1,$2,$3,$4,$5,$6)`,
			r.ID(), string(w.state.binding.CommandID), r.Action(), r.Subject().Type(), r.Subject().ID(), r.Outcome() == audit.OutcomeSucceeded); err != nil {
			return err
		}
	}
	if p.fail {
		return identity.UnavailableError{}
	}
	return nil
}

func (*tenantLifecycleAuditPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return tenantTestParticipant(ctx, w, `SELECT count(*) FROM public.tenant_test_audits WHERE command_id=$1 AND succeeded`)
}

type tenantLifecycleOutboxPhase struct{}

func (*tenantLifecycleOutboxPhase) Descriptor() ContributorDescriptor {
	return (&domainLifecyclePhase{}).Descriptor()
}

func (*tenantLifecycleOutboxPhase) PersistLifecycle(ctx context.Context, w Work) error {
	events, err := w.StagedLifecycle()
	if err != nil {
		return err
	}
	for _, e := range events {
		if _, err := w.Exec(ctx, `INSERT INTO public.tenant_test_lifecycle(event_id,command_id,tenant_id,user_id,event_type,subject_type,subject_id,before_version,after_version)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8::numeric,$9::numeric)`, e.ID, string(e.CommandID), string(e.TenantID), string(e.UserID), e.EventType, e.SubjectType, e.SubjectID, e.BeforeVersion, e.AfterVersion); err != nil {
			return err
		}
	}
	return nil
}

func (*tenantLifecycleOutboxPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return tenantTestParticipant(ctx, w, `SELECT count(*) FROM public.tenant_test_lifecycle WHERE command_id=$1`)
}

func tenantTestParticipant(ctx context.Context, w RecoveryWork, sql string) (RecoveryStatus, error) {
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
	if n == 0 {
		return RecoveryNotCommitted, nil
	}
	return RecoveryCommitted, nil
}

func TestTenantLifecycleNativeCommand(t *testing.T) {
	ctx, pool, repo := newAccountAuthorityStore(t)
	base := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	source := TenantLifecycleMigrationSource{Base: DirectoryAuthorityMigrationSource{
		Base: base, Version: 13, GlobalAuthorityID: "deployment-a", TenantIDs: []identity.TenantID{"control-plane", "tenant-a", "tenant-b"},
	}, Version: 14}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal("load tenant lifecycle migration history", err)
	}
	authorizationSchema, err := authority.AuthoritySchemaMigration(2)
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{history[len(history)-2].UpSQL(), history[len(history)-1].UpSQL(), authorizationSchema.Up, `
CREATE TABLE public.tenant_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL,action text NOT NULL,subject_type text NOT NULL,subject_id text NOT NULL,succeeded boolean NOT NULL);
CREATE TABLE public.tenant_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,tenant_id text NOT NULL,user_id text NOT NULL,
 event_type text NOT NULL,subject_type text NOT NULL,subject_id text NOT NULL,before_version numeric NOT NULL,after_version numeric NOT NULL);`} {
		if _, err := pool.Raw().Exec(ctx, sql); err != nil {
			t.Fatal("install tenant lifecycle fixture", err)
		}
	}
	bootstrap, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	actorScope := authority.AuthorityScope{TenantID: "control-plane", PolicyNamespace: "tenant-operators", SubjectID: "tenant-operator"}
	if _, err := authority.InitializeAuthority(ctx, bootstrap, actorScope, time.Second); err != nil {
		t.Fatal("initialize operator epoch", err)
	}
	if err := bootstrap.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// The platform policy allows only control-plane decisions. A target
	// tenant's own policy denying the operator must not block its disablement.
	policy := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		if dc.Request.Tenant != "control-plane" {
			return authorization.Decision{Outcome: authorization.Deny, Revision: dc.PolicyRevision}, nil
		}
		return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, nil
	})}
	compose := func(auditFailure bool) *TenantLifecycleExecutor {
		t.Helper()
		executor, err := NewTenantLifecycleExecutor(TenantLifecycleExecutorConfig{
			Pool: pool, Audit: &tenantLifecycleAuditPhase{fail: auditFailure}, Lifecycle: &tenantLifecycleOutboxPhase{},
			Coordinator: CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second, CurrentFingerprintKeyVersion: 1,
				RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &policy, AdmissionPolicy: &policy},
			ActorID: "tenant-operator", ActorTenantID: "control-plane", AuthorityNamespace: "tenant-operators", PolicyID: "tenant-lifecycle", RetentionPolicyVersion: 1,
		})
		if err != nil {
			t.Fatal("compose tenant lifecycle executor", err)
		}
		return executor
	}
	executor := compose(false)
	caller := func(op identity.FeatureOperation, tenant identity.TenantID) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: "control-plane",
			Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "tenant-operator"}, Action: authorization.Action(op.OperationID),
			Resource: authorization.Resource{Type: TenantResource, ID: authorization.ResourceID(tenant)}}}
	}
	request := func(op identity.FeatureOperation, tenant identity.TenantID, expected uint64) TenantLifecycleRequest {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return TenantLifecycleRequest{CommandID: id, TenantID: tenant, ExpectedTenantVersion: expected, ActorVersion: 1, Caller: caller(op, tenant)}
	}
	state := func(tenant identity.TenantID) DirectoryAuthorityRecord {
		t.Helper()
		got, err := repo.GetDirectoryAuthority(ctx, DirectoryAuthorityQuery{GlobalAuthorityID: "deployment-a", TenantID: tenant})
		if err != nil {
			t.Fatal("read directory authority", err)
		}
		return got
	}
	counts := func() (transitions, audits, events int) {
		t.Helper()
		if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.tenant_lifecycle_transitions),(SELECT count(*) FROM public.tenant_test_audits WHERE succeeded),(SELECT count(*) FROM public.tenant_test_lifecycle)`).Scan(&transitions, &audits, &events); err != nil {
			t.Fatal(err)
		}
		return
	}
	disable, restore := identity.TenantDisableOperation(), identity.TenantRestoreOperation()

	// Wrong caller scope or a stale operator epoch claims nothing.
	for name, change := range map[string]func(*TenantLifecycleRequest){
		"other tenant resource":  func(r *TenantLifecycleRequest) { r.Caller.Request.Resource.ID = "tenant-b" },
		"user resource":          func(r *TenantLifecycleRequest) { r.Caller.Request.Resource.Type = "identity.user" },
		"other actor":            func(r *TenantLifecycleRequest) { r.Caller.Request.Subject.ID = "someone-else" },
		"stale operator epoch":   func(r *TenantLifecycleRequest) { r.ActorVersion = 2 },
		"target tenant decision": func(r *TenantLifecycleRequest) { r.Caller.Request.Tenant = "tenant-a" },
		"user subject kind":      func(r *TenantLifecycleRequest) { r.Caller.Request.Subject.Kind = authorization.SubjectUser },
		"stale policy revision":  func(r *TenantLifecycleRequest) { r.Caller.PolicyRevision = 8 },
	} {
		denied := request(disable, "tenant-a", 1)
		change(&denied)
		var forbidden identity.ForbiddenError
		if got, err := executor.Disable(ctx, denied); !errors.As(err, &forbidden) || got.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal(name, "acquired tenant lifecycle authority", err)
		}
	}
	var claims int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identity_command_id_claims`).Scan(&claims); err != nil || claims != 0 {
		t.Fatal("a denied caller consumed a command ID", claims, err)
	}

	// A failing required audit rolls the whole transition back.
	failed := request(disable, "tenant-a", 1)
	if got, err := compose(true).Disable(ctx, failed); err == nil || got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("audit failure committed a tenant transition")
	}
	if s := state("tenant-a"); !s.Enabled || s.TenantVersion != 1 {
		t.Fatal("rolled-back disable changed the tenant")
	}
	if tr, _, ev := counts(); tr != 0 || ev != 0 {
		t.Fatal("rolled-back disable left a journal row or event", tr, ev)
	}

	// Disable: version advances, tenant disabled, one audit and one event.
	first := request(disable, "tenant-a", 1)
	committed, err := executor.Disable(ctx, first)
	if err != nil || committed.Outcome != identity.CommitOutcomeCommitted || committed.Feature == nil || committed.Feature.Operation != disable ||
		committed.Feature.BeforeVersion != 1 || committed.Feature.AfterVersion != 2 || committed.Binding.RecordID != "tenant-a" || committed.Binding.UserID != "" {
		t.Fatal("tenant disable did not commit its exact receipt", err)
	}
	if s := state("tenant-a"); s.Enabled || s.TenantVersion != 2 {
		t.Fatal("disable did not disable and advance the tenant", s.Enabled, s.TenantVersion)
	}
	if s := state("tenant-b"); !s.Enabled || s.TenantVersion != 1 {
		t.Fatal("disable touched another tenant")
	}
	var eventType, subjectType, subjectID, user string
	var before, after int
	if err := pool.Raw().QueryRow(ctx, `SELECT event_type,subject_type,subject_id,user_id,before_version::int,after_version::int FROM public.tenant_test_lifecycle WHERE command_id=$1`, string(first.CommandID)).Scan(&eventType, &subjectType, &subjectID, &user, &before, &after); err != nil ||
		eventType != "tenant.disabled.v1" || subjectType != "tenant" || subjectID != "tenant-a" || user != "" || before != 1 || after != 2 {
		t.Fatal("disable did not stage the exact lifecycle event", err)
	}
	var action string
	if err := pool.Raw().QueryRow(ctx, `SELECT action,subject_type,subject_id FROM public.tenant_test_audits WHERE command_id=$1 AND succeeded`, string(first.CommandID)).Scan(&action, &subjectType, &subjectID); err != nil ||
		action != disable.OperationID || subjectType != "tenant" || subjectID != "tenant-a" {
		t.Fatal("disable did not stage the exact audit record", err)
	}

	// Replay, recovery and a changed intent under the same command ID.
	if replay, err := executor.Disable(ctx, first); err != nil || !reflect.DeepEqual(replay, committed) {
		t.Fatal("exact replay did not return the original receipt", err)
	}
	if recovered, err := compose(false).Recover(ctx, disable, "tenant-a", first.CommandID, first.Caller); err != nil || !reflect.DeepEqual(recovered, committed) {
		t.Fatal("fresh executor could not recover the original receipt", err)
	}
	// A plain Coordinator built with the host's unmodified policy carries no
	// control-plane decision tenant, so it can neither observe nor recover
	// tenant lifecycle commands, even with an allow-everything policy.
	allowAll := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, nil
	})}
	plainRegistry, err := NewContributorRegistry([]Contributor{repo, &tenantLifecycleAuditPhase{}, &tenantLifecycleOutboxPhase{}})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := NewCoordinator(pool, plainRegistry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second, CurrentFingerprintKeyVersion: 1,
		RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &allowAll, AdmissionPolicy: &allowAll})
	if err != nil {
		t.Fatal(err)
	}
	firstQuery := identity.RecoveryQuery{CommandID: first.CommandID, TenantID: "tenant-a", RecordID: "tenant-a", ActorID: "tenant-operator",
		ActorKind: authorization.SubjectServiceAccount, OperationID: disable.OperationID}
	for _, tenant := range []authorization.TenantID{"control-plane", "tenant-a"} {
		dc := first.Caller.Clone()
		dc.Request.Tenant = tenant
		var forbidden identity.ForbiddenError
		if got, err := plain.RecoverFeatureCommand(ctx, firstQuery, dc); !errors.As(err, &forbidden) || got.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("plain coordinator recovered a tenant lifecycle command", tenant, err)
		}
		if got, err := plain.ObserveCommandAdmission(ctx, firstQuery, dc); !errors.As(err, &forbidden) || got.Absent {
			t.Fatal("plain coordinator observed a tenant lifecycle command", tenant, err)
		}
	}
	changed := first
	changed.ExpectedTenantVersion = 2
	if got, _ := executor.Disable(ctx, changed); got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("same command ID accepted a changed expected version")
	}
	if tr, au, ev := counts(); tr != 1 || au != 1 || ev != 1 {
		t.Fatal("replay or changed intent added a transition", tr, au, ev)
	}

	// Disabling an already disabled tenant conflicts without effect.
	if got, err := executor.Disable(ctx, request(disable, "tenant-a", 2)); err == nil || got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("disabled tenant was disabled again")
	}

	// Restore re-enables with a new version; earlier admissions stay stale.
	restored, err := executor.Restore(ctx, request(restore, "tenant-a", 2))
	if err != nil || restored.Outcome != identity.CommitOutcomeCommitted || restored.Feature == nil || restored.Feature.AfterVersion != 3 {
		t.Fatal("tenant restore did not commit", err)
	}
	if s := state("tenant-a"); !s.Enabled || s.TenantVersion != 3 {
		t.Fatal("restore did not enable at a new version", s.Enabled, s.TenantVersion)
	}
	if got, err := executor.Disable(ctx, request(disable, "tenant-a", 1)); err == nil || got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a disable prepared before the restore still applied")
	}
	if got, err := executor.Restore(ctx, request(restore, "tenant-a", 2)); err == nil || got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a restore prepared before the restore applied twice")
	}

	// Concurrent transitions serialize on the tenant row: of two disables at
	// the same version exactly one commits, and a disable/restore race leaves
	// the journal, version and enabled state consistent.
	race := func(requests ...func() (identity.CommandResult, error)) int {
		t.Helper()
		var wg sync.WaitGroup
		results := make([]bool, len(requests))
		start := make(chan struct{})
		for i, run := range requests {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				got, err := run()
				results[i] = err == nil && got.Outcome == identity.CommitOutcomeCommitted
			}()
		}
		close(start)
		wg.Wait()
		n := 0
		for _, ok := range results {
			if ok {
				n++
			}
		}
		return n
	}
	a, b := request(disable, "tenant-a", 3), request(disable, "tenant-a", 3)
	if n := race(func() (identity.CommandResult, error) { return executor.Disable(ctx, a) }, func() (identity.CommandResult, error) { return executor.Disable(ctx, b) }); n != 1 {
		t.Fatal("concurrent disables at one version did not serialize to one winner", n)
	}
	if s := state("tenant-a"); s.Enabled || s.TenantVersion != 4 {
		t.Fatal("concurrent disable left an inconsistent tenant", s.Enabled, s.TenantVersion)
	}
	d, r := request(disable, "tenant-a", 5), request(restore, "tenant-a", 4)
	n := race(func() (identity.CommandResult, error) { return executor.Disable(ctx, d) }, func() (identity.CommandResult, error) { return executor.Restore(ctx, r) })
	s := state("tenant-a")
	var journal, latest int
	var latestEnabled bool
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*),max(after_version)::int,(SELECT enabled_after FROM identity.tenant_lifecycle_transitions WHERE tenant_id='tenant-a' ORDER BY after_version DESC LIMIT 1)
 FROM identity.tenant_lifecycle_transitions WHERE tenant_id='tenant-a'`).Scan(&journal, &latest, &latestEnabled); err != nil {
		t.Fatal(err)
	}
	if n < 1 || uint64(latest) != s.TenantVersion || latestEnabled != s.Enabled || journal != int(s.TenantVersion)-1 {
		t.Fatal("disable/restore race broke serialization", n, latest, s.TenantVersion, latestEnabled, s.Enabled, journal)
	}
	if tr, au, ev := counts(); tr != journal || au != journal || ev != journal {
		t.Fatal("transitions, audits and events diverged", tr, au, ev)
	}

	// A transition whose SQL commit fails stays pending with an unknown
	// outcome. Once its lease expires, recovery must settle it as not
	// committed from the participants' evidence, and a fresh command then
	// advances the tenant exactly once.
	if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_tenant_transition() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture commit failure';END$$;
CREATE CONSTRAINT TRIGGER reject_tenant_transition AFTER INSERT ON identity.tenant_lifecycle_transitions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.reject_tenant_transition()`); err != nil {
		t.Fatal(err)
	}
	crashed := request(disable, "tenant-b", 1)
	got, err := executor.Disable(ctx, crashed)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || got.Outcome != identity.CommitOutcomeUnknown {
		t.Fatal("failed commit did not report an unknown outcome", got.Outcome, err)
	}
	if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_tenant_transition ON identity.tenant_lifecycle_transitions;DROP FUNCTION public.reject_tenant_transition()`); err != nil {
		t.Fatal(err)
	}
	if s := state("tenant-b"); !s.Enabled || s.TenantVersion != 1 {
		t.Fatal("failed commit changed the tenant")
	}
	if got, err := compose(false).Recover(ctx, disable, "tenant-b", crashed.CommandID, crashed.Caller); err != nil || got.Outcome != identity.CommitOutcomeInProgress {
		t.Fatal("live pending transition was not reported in progress", got.Outcome, err)
	}
	commandKey, err := base64.RawURLEncoding.DecodeString(string(crashed.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, commandKey); err != nil {
		t.Fatal(err)
	}
	if got, err := compose(false).Recover(ctx, disable, "tenant-b", crashed.CommandID, crashed.Caller); got.Outcome != identity.CommitOutcomeNotCommitted || got.Feature == nil || got.Feature.Operation != disable {
		t.Fatal("expired pending transition was not settled as not committed", got.Outcome, err)
	}
	if got, err := executor.Disable(ctx, crashed); err == nil && got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a settled not-committed command was re-executed")
	}
	if s := state("tenant-b"); !s.Enabled || s.TenantVersion != 1 {
		t.Fatal("recovery or retry of the settled command advanced the tenant")
	}
	if got, err := executor.Disable(ctx, request(disable, "tenant-b", 1)); err != nil || got.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("fresh command after recovery did not commit", err)
	}
	if s := state("tenant-b"); s.Enabled || s.TenantVersion != 2 {
		t.Fatal("tenant advanced more than once across recovery", s.Enabled, s.TenantVersion)
	}
	var crashedRows int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.tenant_lifecycle_transitions WHERE command_id=$1)+(SELECT count(*) FROM public.tenant_test_lifecycle WHERE command_id=$2)`, commandKey, string(crashed.CommandID)).Scan(&crashedRows); err != nil || crashedRows != 0 {
		t.Fatal("the crashed command left a transition or event", crashedRows, err)
	}

	// The operator epoch is rechecked under lock: bump it inside the apply
	// transaction, after reservation, and the transition must not commit.
	if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.bump_tenant_operator() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 UPDATE authorization_subject_authorities SET version=version+1 WHERE tenant_id='control-plane' AND policy_namespace='tenant-operators' AND subject_id='tenant-operator';
 RETURN NEW; END$$;
CREATE TRIGGER bump_tenant_operator AFTER UPDATE ON identity.tenant_authorities FOR EACH ROW EXECUTE FUNCTION public.bump_tenant_operator()`); err != nil {
		t.Fatal(err)
	}
	bumped := request(restore, "tenant-b", 2)
	var bumpDenied identity.ForbiddenError
	if got, err := executor.Restore(ctx, bumped); !errors.As(err, &bumpDenied) || got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("operator epoch bumped after reservation did not stop the transition as Forbidden", err)
	}
	if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER bump_tenant_operator ON identity.tenant_authorities;DROP FUNCTION public.bump_tenant_operator()`); err != nil {
		t.Fatal(err)
	}
	if s := state("tenant-b"); s.Enabled || s.TenantVersion != 2 {
		t.Fatal("rolled-back transition changed the tenant", s.Enabled, s.TenantVersion)
	}
	// The terminal receipt keeps its classified denial.
	var denied identity.ForbiddenError
	if got, err := compose(false).Recover(ctx, restore, "tenant-b", bumped.CommandID, bumped.Caller); !errors.As(err, &denied) || got.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("epoch-denied transition did not record not committed", got.Outcome, err)
	}

	// The kernel commits the transition, its participants and the terminal
	// receipt in one transaction, so a pending journal with committed
	// participant evidence cannot arise from a crash; it means corruption.
	// Recovery only settles expired pending work as not committed and must
	// fail closed here (recovery.go: any status other than RecoveryNotCommitted
	// is Unavailable). The evidence is written directly to stage that state.
	if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_tenant_transition() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture commit failure';END$$;
CREATE CONSTRAINT TRIGGER reject_tenant_transition AFTER INSERT ON identity.tenant_lifecycle_transitions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.reject_tenant_transition()`); err != nil {
		t.Fatal(err)
	}
	lost := request(restore, "tenant-b", 2)
	if got, err := executor.Restore(ctx, lost); got.Outcome != identity.CommitOutcomeUnknown {
		t.Fatal("failed commit did not report an unknown outcome", got.Outcome, err)
	}
	if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_tenant_transition ON identity.tenant_lifecycle_transitions;DROP FUNCTION public.reject_tenant_transition()`); err != nil {
		t.Fatal(err)
	}
	lostKey, err := base64.RawURLEncoding.DecodeString(string(lost.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE identity.tenant_authorities SET version=3,enabled=true WHERE tenant_id='tenant-b' AND version=2 AND NOT enabled`, nil},
		{`INSERT INTO identity.tenant_lifecycle_transitions(command_id,tenant_id,operation,before_version,after_version,enabled_after,actor_id,actor_epoch)
 VALUES($1,'tenant-b','identity.tenant.restore',2,3,true,'tenant-operator',1)`, []any{lostKey}},
		{`INSERT INTO public.tenant_test_audits(event_id,command_id,action,subject_type,subject_id,succeeded) VALUES('lost-audit',$1,'identity.tenant.restore','tenant','tenant-b',true)`, []any{string(lost.CommandID)}},
		{`INSERT INTO public.tenant_test_lifecycle(event_id,command_id,tenant_id,user_id,event_type,subject_type,subject_id,before_version,after_version)
 VALUES('lost-event',$1,'tenant-b','','tenant.restored.v1','tenant','tenant-b',2,3)`, []any{string(lost.CommandID)}},
		{`UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, []any{lostKey}},
	} {
		if _, err := pool.Raw().Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal("stage lost acknowledgement evidence", err)
		}
	}
	var unavailable identity.UnavailableError
	if got, err := compose(false).Recover(ctx, restore, "tenant-b", lost.CommandID, lost.Caller); !errors.As(err, &unavailable) || got.Outcome == identity.CommitOutcomeCommitted || got.Outcome == identity.CommitOutcomeNotCommitted {
		t.Fatal("pending journal with committed evidence was settled instead of failing closed", got.Outcome, err)
	}
	if got, err := executor.Restore(ctx, lost); err == nil || got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("replay of an unsettled command applied it", got.Outcome, err)
	}
	if s := state("tenant-b"); !s.Enabled || s.TenantVersion != 3 {
		t.Fatal("recovery or replay advanced the tenant again", s.Enabled, s.TenantVersion)
	}

	// The operator may disable its own control-plane directory tenant: its
	// decisions and epoch live in go-authorization, not in tenant_authorities.
	if got, err := executor.Disable(ctx, request(disable, "control-plane", 1)); err != nil || got.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("operator could not disable the control-plane tenant", err)
	}
	if got, err := executor.Restore(ctx, request(restore, "control-plane", 2)); err != nil || got.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("operator lost authority after disabling its control-plane tenant", err)
	}
}
