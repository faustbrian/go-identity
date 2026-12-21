//go:build integration

package postgres

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// This participant observes the new Kernel transaction/registration boundary.
// Its test-owned row is not a native grant or a full revocation acceptance.
// The downstream impersonation adapter must separately prove actual effects.
type statusImpersonationBoundaryParticipant struct {
	calls int
	work  Work
	scope StatusImpersonationScope
}

func (*statusImpersonationBoundaryParticipant) Descriptor() ContributorDescriptor {
	return statusImpersonationDescriptor()
}

func (p *statusImpersonationBoundaryParticipant) ApplyStatusImpersonation(ctx context.Context, w Work) error {
	scope, err := w.StatusImpersonationScope(ctx, p)
	if err != nil {
		return err
	}
	if _, err := w.StatusImpersonationScope(ctx, &statusImpersonationBoundaryParticipant{}); err == nil {
		return identity.ForbiddenError{}
	}
	p.calls++
	p.work, p.scope = w, scope
	_, err = w.Exec(ctx, `INSERT INTO public.identity_test_status_consumer(command_id,user_id) VALUES($1,$2)`, string(scope.CommandID), string(scope.UserID))
	return err
}

func (*statusImpersonationBoundaryParticipant) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryUnknown, nil
}

func TestStatusImpersonationOriginalWorkCheckpointPostgres(t *testing.T) {
	ctx, pool, repo := newAccountAuthorityStore(t)
	steps, err := (StatusImpersonationMigrationSource{Version: 40}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("selected checkpoint suffix", err)
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_status_consumer(command_id text PRIMARY KEY,user_id text NOT NULL);`); err != nil {
		t.Fatal(err)
	}
	p := &statusImpersonationBoundaryParticipant{}
	outbox := &domainLifecyclePhase{}
	registry, err := NewContributorRegistry([]Contributor{repo, &domainAuditPhase{}, outbox, p})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{
		MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute,
		CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	config := statusFixtureConfig()
	config.ConsumerContracts["identity/impersonation"] = StatusImpersonationContract()
	config.Impersonation = p
	owner, err := NewStatusUnitOfWork(coordinator, repo, config)
	if err != nil {
		t.Fatal(err)
	}
	command := func(user identity.UserID, version, authority uint64) identity.Command {
		t.Helper()
		binding := codecBinding()
		binding.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		binding.UserID, binding.OperationID, binding.SchemaID, binding.SchemaVersion = user, "identity.user.suspend", "identity-lifecycle", 1
		cmd, err := identity.NewUserStatusCommand(identity.UserStatusCommand{
			Binding: binding, ExpectedVersion: version, ExpectedAuthorityVersion: authority,
			StatusPolicyVersion: 1, TargetStatus: identity.StatusSuspended, Reason: "security",
		})
		if err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	assertCounts := func(effects, checkpoints, sources int) {
		t.Helper()
		var gotEffects, gotCheckpoints, gotSources int
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.identity_test_status_consumer),
 (SELECT count(*) FROM identity.status_impersonation_checkpoints),
 (SELECT count(*) FROM identity.status_cascades)`).Scan(&gotEffects, &gotCheckpoints, &gotSources); err != nil ||
			gotEffects != effects || gotCheckpoints != checkpoints || gotSources != sources {
			t.Fatal("partial or duplicate original effects", gotEffects, gotCheckpoints, gotSources, err)
		}
	}
	firstCommand := command("owner", 1, 1)
	first, err := owner.Execute(ctx, firstCommand)
	if err != nil || first.Outcome != identity.CommitOutcomeCommitted || first.Revocation == nil || p.calls != 1 {
		t.Fatal("selected original status did not commit", first.Outcome, err)
	}
	if p.scope.TenantID != first.Binding.TenantID || p.scope.UserID != first.Binding.UserID || p.scope.CommandID != first.Binding.CommandID ||
		p.scope.CascadeID != first.Revocation.CascadeID || p.scope.Generation != 1 || p.scope.AggregateVersion != 2 || p.scope.AuthorityVersion != 2 {
		t.Fatal("selected source lost exact transition binding")
	}
	if _, err := p.work.StatusImpersonationScope(ctx, p); err == nil {
		t.Fatal("retained Work supplied source authority after invocation")
	}
	assertCounts(1, 1, 1)
	for _, replay := range []func() (identity.CommandResult, error){
		func() (identity.CommandResult, error) { return owner.Execute(ctx, firstCommand) },
		func() (identity.CommandResult, error) {
			return owner.Recover(ctx, creationRecoveryQuery(first.Binding))
		},
	} {
		got, err := replay()
		if err != nil || !reflect.DeepEqual(got, first) || p.calls != 1 {
			t.Fatal("original replay/recovery repeated the consumer", err)
		}
	}
	assertCounts(1, 1, 1)

	// This failure occurs after both consumer effect and Kernel checkpoint.
	// The unchanged original command must recover known non-commit, not rerun.
	outbox.fail = true
	failedCommand := command("other", 1, 1)
	failed, err := owner.Execute(ctx, failedCommand)
	if err != nil || failed.Outcome != identity.CommitOutcomeNotCommitted || p.calls != 2 {
		t.Fatal("late failure was not an authoritative rollback", failed.Outcome, err)
	}
	assertCounts(1, 1, 1)
	state, err := repo.GetStatus(ctx, identity.UserStatusQuery{TenantID: "tenant-a", UserID: "other"})
	if err != nil || state.User.Status != identity.StatusActive || state.User.Version != 1 || state.AuthorityVersion != 1 {
		t.Fatal("rollback left source authority changed", err)
	}
	outbox.fail = false
	if recovered, err := owner.Recover(ctx, creationRecoveryQuery(failed.Binding)); err != nil || recovered.Outcome != identity.CommitOutcomeNotCommitted || p.calls != 2 {
		t.Fatal("original rollback recovery reran effects", err)
	}
	if _, err := owner.Execute(ctx, command("other", 1, 1)); err != nil {
		t.Fatal("fresh correctly admitted command after rollback", err)
	}
	assertCounts(2, 2, 2)

	// Default-off is still admission-only even with the native instance present
	// in the registry and its contract present in the immutable manifest.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','ordinary-status','active',1)`); err != nil {
		t.Fatal(err)
	}
	config.Impersonation = nil
	ordinary, err := NewStatusUnitOfWork(coordinator, repo, config)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := ordinary.Execute(ctx, command("ordinary-status", 1, 1)); err != nil || result.Outcome != identity.CommitOutcomeCommitted || p.calls != 3 {
		t.Fatal("default-off executed the native consumer", err)
	}
	assertCounts(2, 2, 3)
}

// This exact literal is the unchanged INSERT in applyStatusImpersonation.
// The evidence below directly binds it using the same concrete native types;
// it does not claim pgx tracer capture of the original Work execution.
const statusImpersonationCheckpointQueryEvidenceSQL = `INSERT INTO identity.status_impersonation_checkpoints
 (tenant_id,cascade_id,consumer_id,command_id,event_id,aggregate_version,authority_version,applied_at)
 SELECT c.tenant_id,c.cascade_id,m.consumer_id,c.command_id,c.trigger_event_id,c.aggregate_version,c.authority_version,$4
 FROM identity.status_cascades c JOIN identity.status_consumers m USING(tenant_id,cascade_id)
 WHERE c.tenant_id=$1 AND c.cascade_id=$2 AND c.command_id=$3
 AND c.operation IN ('identity.user.suspend','identity.admin.user-ban') AND c.generation=1
 AND c.trigger_event_type='identity.suspended.v1' AND c.trigger_schema_version=1
 AND m.consumer_id='identity/impersonation' AND m.state='pending'`

// The populated history models storage width/selectivity only. Genuine Work
// first supplies the exact original invocation IDs/time and durable checkpoint.
func TestStatusImpersonationCheckpointQueryEvidencePostgres(t *testing.T) {
	ctx, pool, repo := newAccountAuthorityStore(t)
	steps, err := (StatusImpersonationMigrationSource{Version: 40}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_status_consumer(command_id text PRIMARY KEY,user_id text NOT NULL);
INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT 'tenant-a','query-live-'||g,'active',1 FROM generate_series(1,3) g`); err != nil {
		t.Fatal(err)
	}
	p := &statusImpersonationBoundaryParticipant{}
	registry, err := NewContributorRegistry([]Contributor{repo, &domainAuditPhase{}, &domainLifecyclePhase{}, p})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{
		MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute,
		CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	config := statusFixtureConfig()
	config.ConsumerContracts["identity/impersonation"] = StatusImpersonationContract()
	config.Impersonation = p
	owner, err := NewStatusUnitOfWork(coordinator, repo, config)
	if err != nil {
		t.Fatal(err)
	}
	execute := func(user identity.UserID) (identity.CommandResult, time.Duration) {
		t.Helper()
		binding := codecBinding()
		binding.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		binding.UserID, binding.OperationID, binding.SchemaID, binding.SchemaVersion = user, "identity.user.suspend", "identity-lifecycle", 1
		command, err := identity.NewUserStatusCommand(identity.UserStatusCommand{
			Binding: binding, ExpectedVersion: 1, ExpectedAuthorityVersion: 1, StatusPolicyVersion: 1,
			TargetStatus: identity.StatusSuspended, Reason: "security",
		})
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		result, err := owner.Execute(ctx, command)
		elapsed := time.Since(started)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Revocation == nil {
			t.Fatal("original selected status operation", result.Outcome, err)
		}
		return result, elapsed
	}
	warm, _ := execute("owner")
	assertStatusImpersonationQueryCheckpoint(t, ctx, pool, warm, p.scope)
	query := statusImpersonationCheckpointQueryEvidenceSQL
	t.Logf("direct unchanged owner SQL:%s; direct native binding types:string,string,string,time.Time, derived from actual original invocation IDs/time; persisted original checkpoint verified; not tracer capture", query)
	seedStatusImpersonationQueryHistory(t, ctx, pool)

	var engine, columns, indexes string
	var sources, consumers, checkpoints int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('status_cascades','status_consumers','status_impersonation_checkpoints')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename IN ('status_cascades','status_consumers','status_impersonation_checkpoints')),
 (SELECT count(*) FROM identity.status_cascades),(SELECT count(*) FROM identity.status_consumers),(SELECT count(*) FROM identity.status_impersonation_checkpoints)`).Scan(&engine, &columns, &indexes, &sources, &consumers, &checkpoints); err != nil || sources != 5001 || consumers != 60012 || checkpoints != 4999 {
		t.Fatal("representative native storage shape", sources, consumers, checkpoints, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; sources=%d consumers=%d checkpoints=%d; synthetic history5000, dense tenant4990, sparse tenant10, full frozen manifest12; no concurrent load, ordinary planner", engine, columns, indexes, sources, consumers, checkpoints)
	connection, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := connection.Conn().Prepare(ctx, "status_impersonation_checkpoint_query", query)
	connection.Release()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("prepared parameter OIDs=%v", prepared.ParamOIDs)
	operationTimes := make([]time.Duration, 0, 3)
	for i := 1; i <= 3; i++ {
		before := p.calls
		result, elapsed := execute(identity.UserID(fmt.Sprintf("query-live-%d", i)))
		assertStatusImpersonationQueryCheckpoint(t, ctx, pool, result, p.scope)
		if p.calls != before+1 {
			t.Fatal("owning operation repeated its selected participant")
		}
		operationTimes = append(operationTimes, elapsed)
		t.Logf("original selected operation sample%d: client=%s; exact one original participant invocation and persisted checkpoint verified", i, elapsed)
	}
	slices.Sort(operationTimes)
	t.Logf("new query, no invented predecessor: complete selected status operation median=%s max=%s; operation includes original status/cascade/test participant/audit/outbox/journal and commit", operationTimes[1], operationTimes[2])
	for _, tc := range []struct {
		name    string
		ordinal int
		want    int64
	}{
		{"dense-hit", 4990, 1}, {"sparse-hit", 5000, 1},
		{"missing-cascade", 4990, 0}, {"foreign-tenant", 4990, 0}, {"wrong-command", 4990, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tenant, cascade, command string
			var at time.Time
			if err := pool.Raw().QueryRow(ctx, `SELECT tenant_id,cascade_id,command_id,requested_at FROM identity.status_cascades WHERE command_key=decode(lpad(to_hex($1::integer),32,'0'),'hex')`, tc.ordinal).Scan(&tenant, &cascade, &command, &at); err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "missing-cascade":
				cascade = string(mustStatusImpersonationQueryCascade(t))
			case "foreign-tenant":
				tenant = "foreign-query-tenant"
			case "wrong-command":
				command = string(mustStatusImpersonationQueryCascade(t))
			}
			args := []any{tenant, cascade, command, at}
			times := make([]time.Duration, 0, 3)
			for sample := 0; sample < 5; sample++ {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if sample == 0 {
					var plan string
					err = tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&plan)
					if err == nil {
						t.Log(plan)
					}
				} else {
					started := time.Now()
					tag, execErr := tx.Exec(ctx, query, args...)
					elapsed := time.Since(started)
					if sample > 1 { // Discard the first ordinary INSERT warmup.
						times = append(times, elapsed)
					}
					err = execErr
					if err == nil && tag.RowsAffected() != tc.want {
						t.Errorf("unexpected inserted rows=%d want=%d", tag.RowsAffected(), tc.want)
					}
				}
				cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
				rollbackErr := tx.Rollback(cleanup)
				cancel()
				if err != nil || rollbackErr != nil {
					t.Fatal("rollback-isolated exact query sample", err, rollbackErr)
				}
			}
			slices.Sort(times)
			t.Logf("INSERT rows=%d; 3 warm serial native-binding samples median=%s max=%s; client statement time excludes BEGIN/ROLLBACK/pool acquisition; EXPLAIN executes then rolls back", tc.want, times[1], times[2])
		})
	}
	t.Log("No sort/page/batch case: both exact source keys and fixed semantic consumer identify at most one inserted row; manifest remains12. Evidence is direct isolated warmed native storage/operation cost, not tracer-measured total query count, cold/concurrent/production throughput or actual native grant revocation.")
}

func assertStatusImpersonationQueryCheckpoint(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, scope StatusImpersonationScope) {
	t.Helper()
	args := []any{string(scope.TenantID), string(scope.CascadeID), string(scope.CommandID), scope.OccurredAt}
	if result.Revocation == nil || args[0] != string(result.Binding.TenantID) || args[1] != string(result.Revocation.CascadeID) || args[2] != string(result.Binding.CommandID) ||
		fmt.Sprintf("%T,%T,%T,%T", args[0], args[1], args[2], args[3]) != "string,string,string,time.Time" {
		t.Fatal("direct native arguments do not preserve the actual original invocation")
	}
	var matches int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.status_impersonation_checkpoints
 WHERE tenant_id=$1 AND cascade_id=$2 AND command_id=$3 AND applied_at=$4
 AND consumer_id='identity/impersonation' AND event_id=$5 AND aggregate_version=$6::text::numeric AND authority_version=$7::text::numeric`,
		append(args, scope.EventID, fmt.Sprint(scope.AggregateVersion), fmt.Sprint(scope.AuthorityVersion))...).Scan(&matches); err != nil || matches != 1 {
		t.Fatal("actual original Work checkpoint did not persist the exact invocation binding", matches, err)
	}
}

func mustStatusImpersonationQueryCascade(t *testing.T) identity.CascadeID {
	t.Helper()
	id, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func seedStatusImpersonationQueryHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	// These constrained rows model retained source/consumer/checkpoint volume.
	// They are never presented to command admission, recovery or a native owner.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('tenant-a','query-subject','active',1),('query-sparse','query-subject','active',1);
INSERT INTO identity.status_policies(tenant_id,policy_version,definition)
 SELECT 'query-sparse',policy_version,definition FROM identity.status_policies WHERE tenant_id='tenant-a';
WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(g),32,'0'),'hex'),CASE WHEN g<=4990 THEN 'tenant-a' ELSE 'query-sparse' END,
 'identity.user.suspend',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,5000) g
 RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims;
INSERT INTO identity.status_cascades
 (cascade_id,tenant_id,user_id,command_id,command_key,operation,generation,manifest_version,policy_version,authority_version,aggregate_version,
 trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state)
 SELECT translate(rtrim(encode(decode(lpad(to_hex(g+100000),32,'0'),'hex'),'base64'),'='),'+/','-_'),
 CASE WHEN g<=4990 THEN 'tenant-a' ELSE 'query-sparse' END,'query-subject',
 translate(rtrim(encode(decode(lpad(to_hex(g),32,'0'),'hex'),'base64'),'='),'+/','-_'),
 decode(lpad(to_hex(g),32,'0'),'hex'),'identity.user.suspend',1,'identity-lifecycle-consumers-v1',1,2,2,
 'synthetic-query-event-'||g,'identity.suspended.v1',1,now(),now()+interval '1 hour',false,1,'pending' FROM generate_series(1,5000) g`); err != nil {
		t.Fatal("representative constrained status history", err)
	}
	ids := (identity.UserStatusCommand{Binding: identity.CommandBinding{OperationID: "identity.user.suspend"}}).RequiredConsumers()
	contract := StatusImpersonationContract()
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.status_consumers
 (tenant_id,cascade_id,ordinal,consumer_id,contract_version,contract_fingerprint,state)
 SELECT c.tenant_id,c.cascade_id,m.ordinality-1,m.id,1,$2,'pending' FROM identity.status_cascades c
 CROSS JOIN unnest($1::text[]) WITH ORDINALITY AS m(id,ordinality) WHERE c.user_id='query-subject'`, ids, contract.Fingerprint[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.status_impersonation_checkpoints
 (tenant_id,cascade_id,consumer_id,command_id,event_id,aggregate_version,authority_version,applied_at)
 SELECT tenant_id,cascade_id,'identity/impersonation',command_id,trigger_event_id,aggregate_version,authority_version,requested_at
 FROM identity.status_cascades WHERE user_id='query-subject' AND command_key NOT IN (decode(lpad(to_hex(4990),32,'0'),'hex'),decode(lpad(to_hex(5000),32,'0'),'hex'));
ANALYZE identity.status_cascades; ANALYZE identity.status_consumers; ANALYZE identity.status_impersonation_checkpoints`); err != nil {
		t.Fatal(err)
	}
}
