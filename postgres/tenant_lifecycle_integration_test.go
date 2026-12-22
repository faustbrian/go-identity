//go:build integration

package postgres

import (
	"context"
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
	policy := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		// A broad grant still cannot replace the configured operator or tenant resource.
		return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, nil
	})}
	compose := func(auditFailure bool) *TenantLifecycleExecutor {
		t.Helper()
		executor, err := NewTenantLifecycleExecutor(TenantLifecycleExecutorConfig{
			Pool: pool, Audit: &tenantLifecycleAuditPhase{fail: auditFailure}, Lifecycle: &tenantLifecycleOutboxPhase{},
			Coordinator: CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second, CurrentFingerprintKeyVersion: 1,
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
		return authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: authorization.TenantID(tenant),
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
		"other tenant resource": func(r *TenantLifecycleRequest) { r.Caller.Request.Resource.ID = "tenant-b" },
		"user resource":         func(r *TenantLifecycleRequest) { r.Caller.Request.Resource.Type = "identity.user" },
		"other actor":           func(r *TenantLifecycleRequest) { r.Caller.Request.Subject.ID = "someone-else" },
		"stale operator epoch":  func(r *TenantLifecycleRequest) { r.ActorVersion = 2 },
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
}
