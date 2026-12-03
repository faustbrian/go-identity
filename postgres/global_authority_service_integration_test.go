//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

type globalAuthorityAuditPhase struct{ domainAuditPhase }

func (p *globalAuthorityAuditPhase) PersistAudits(ctx context.Context, w Work) error {
	if err := p.domainAuditPhase.PersistAudits(ctx, w); err != nil {
		return err
	}
	records, err := w.StagedAudits()
	if err != nil {
		return err
	}
	for _, staged := range records {
		record := staged.Record
		if record.Subject().Type() != "deployment_authority" || record.Subject().ID() != "deployment-a" || record.Action() != identity.GlobalAuthorityAdvanceOperation || w.state.binding.UserID != "" {
			return identity.UnavailableError{}
		}
		if _, err := w.Exec(ctx, `UPDATE public.identity_test_audits SET succeeded=$1 WHERE event_id=$2`, record.Outcome() == audit.OutcomeSucceeded, record.ID()); err != nil {
			return err
		}
	}
	return nil
}

// This same-Work outbox seam preserves the complete native event rather than
// acknowledging any asynchronous consumer or introducing another epoch owner.
type globalAuthorityLifecyclePhase struct{ fail bool }

func (*globalAuthorityLifecyclePhase) Descriptor() ContributorDescriptor {
	return (&domainLifecyclePhase{}).Descriptor()
}

func (p *globalAuthorityLifecyclePhase) PersistLifecycle(ctx context.Context, w Work) error {
	events, err := w.StagedLifecycle()
	if err != nil {
		return err
	}
	if len(events) != 1 {
		return identity.UnavailableError{}
	}
	event := events[0]
	if event.TenantID != "control-plane" || event.UserID != "" || event.SubjectType != "deployment_authority" || event.SubjectID != "deployment-a" ||
		event.OperationID != identity.GlobalAuthorityAdvanceOperation || event.CascadeID == "" || event.CascadeGeneration != 1 ||
		(event.EventType != "authority.global_compromised.v1" && event.EventType != "authority.global_logged_out.v1") {
		return identity.UnavailableError{}
	}
	audits, err := w.StagedAudits()
	if err != nil || len(audits) != 1 {
		return identity.UnavailableError{}
	}
	record := audits[0].Record
	if record.Subject().Type() != "deployment_authority" || record.Subject().ID() != "deployment-a" || record.Action() != identity.GlobalAuthorityAdvanceOperation {
		return identity.UnavailableError{}
	}
	if _, err := w.Exec(ctx, `INSERT INTO public.identity_test_global_lifecycle
(event_id,command_id,partition_id,user_id,operation,event_type,subject_type,subject_id,before_version,after_version,cascade_id,generation,occurred_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::numeric,$10::numeric,$11,$12::numeric,$13)`,
		event.ID, string(event.CommandID), string(event.TenantID), string(event.UserID), event.OperationID,
		event.EventType, event.SubjectType, event.SubjectID, event.BeforeVersion, event.AfterVersion,
		string(event.CascadeID), event.CascadeGeneration, event.OccurredAt); err != nil {
		return err
	}
	if p.fail {
		return identity.UnavailableError{}
	}
	return nil
}

func TestGlobalAuthorityAdvanceNativeCommand(t *testing.T) {
	for _, mode := range []string{"compromise", "logout", "audit-failure", "outbox-failure"} {
		t.Run(mode, func(t *testing.T) {
			ctx, pool, repo := newAccountAuthorityStore(t)
			base := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
			source := GlobalAuthorityCascadeMigrationSource{Base: DirectoryAuthorityMigrationSource{
				Base: base, Version: 13, GlobalAuthorityID: "deployment-a", TenantIDs: []identity.TenantID{"control-plane", "tenant-a", "tenant-b"},
			}, Version: 14}
			history, err := source.Load(ctx)
			if err != nil {
				t.Fatal("load global authority migration history", err)
			}
			authorizationSchema, err := authority.AuthoritySchemaMigration(2)
			if err != nil {
				t.Fatal("load actor authority schema", err)
			}
			for _, sql := range []string{history[len(history)-2].UpSQL(), history[len(history)-1].UpSQL(), authorizationSchema.Up, `
INSERT INTO identity.global_authorities(authority_id,version) VALUES('deployment-b',1);
CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,succeeded boolean NOT NULL DEFAULT false);
CREATE TABLE public.identity_test_global_lifecycle(
 event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,partition_id text NOT NULL,user_id text NOT NULL,
 operation text NOT NULL,event_type text NOT NULL,subject_type text NOT NULL,subject_id text NOT NULL,
 before_version numeric NOT NULL,after_version numeric NOT NULL,cascade_id text NOT NULL,generation numeric NOT NULL,occurred_at timestamptz NOT NULL);`} {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal("begin global authority fixture migration", err)
				}
				if _, err := tx.Exec(ctx, sql); err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal("install global authority fixture migration", err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal("commit global authority fixture migration", err)
				}
			}
			bootstrap, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal("begin operator authority bootstrap", err)
			}
			defer bootstrap.Rollback(ctx)
			actorScope := authority.AuthorityScope{TenantID: "control-plane", PolicyNamespace: "global-operators", SubjectID: "global-operator"}
			if _, err := authority.InitializeAuthority(ctx, bootstrap, actorScope, time.Second); err != nil {
				t.Fatal("initialize native operator epoch", err)
			}
			if err := bootstrap.Commit(ctx); err != nil {
				t.Fatal("commit native operator epoch", err)
			}
			contracts := make(map[string]StatusConsumerContract)
			for _, consumer := range GlobalAuthorityAdvanceConsumers() {
				contracts[consumer] = StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("global-test:" + consumer))}
			}
			policy := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
				// Even a broad policy grant cannot replace the configured platform
				// actor, deployment resource, or control-plane partition.
				return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, nil
			})}
			config := GlobalAuthorityAdvanceServiceConfig{
				ControlPlaneTenantID: "control-plane", GlobalAuthorityID: "deployment-a", ActorID: "global-operator",
				ActorPolicyNamespace: "global-operators", PolicyID: "global-authority-operators", Policy: policy,
				RetentionPolicyVersion: 1, ConsumerContracts: contracts,
			}
			compose := func() *GlobalAuthorityAdvanceService {
				t.Helper()
				registry, err := NewContributorRegistry([]Contributor{repo, &globalAuthorityAuditPhase{domainAuditPhase{fail: mode == "audit-failure"}}, &globalAuthorityLifecyclePhase{fail: mode == "outbox-failure"}})
				if err != nil {
					t.Fatal("register native command contributors", err)
				}
				coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{
					MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second,
					CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}},
				})
				if err != nil {
					t.Fatal("compose native command coordinator", err)
				}
				service, err := NewGlobalAuthorityAdvanceService(coordinator, repo, config)
				if err != nil {
					t.Fatal("compose native global authority service", err)
				}
				return service
			}
			observe := func(want uint64) {
				t.Helper()
				for _, tc := range []struct {
					deployment string
					tenant     identity.TenantID
					version    uint64
				}{{"deployment-a", "tenant-a", want}, {"deployment-a", "tenant-b", want}, {"deployment-b", "tenant-a", 1}} {
					got, err := repo.GetDirectoryAuthority(ctx, DirectoryAuthorityQuery{GlobalAuthorityID: tc.deployment, TenantID: tc.tenant})
					if err != nil || got.GlobalVersion != tc.version || got.TenantVersion != 1 || !got.Enabled {
						t.Fatal("existing primary reader observed the wrong deployment or tenant epoch", err)
					}
				}
			}
			service := compose()
			commandID, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			reason, eventType := identity.GlobalAuthorityCompromise, "authority.global_compromised.v1"
			if mode == "logout" {
				reason, eventType = identity.GlobalAuthorityLogout, "authority.global_logged_out.v1"
			}
			request := GlobalAuthorityAdvanceRequest{CommandID: commandID, ExpectedGlobalVersion: 1, ActorVersion: 1, Reason: reason,
				Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
					Tenant: "control-plane", Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "global-operator"},
					Action: identity.GlobalAuthorityAdvanceOperation, Resource: authorization.Resource{Type: "identity.deployment-authority", ID: "deployment-a"},
				}}}
			for name, change := range map[string]func(*authorization.DecisionContext){
				"different deployment": func(dc *authorization.DecisionContext) { dc.Request.Resource.ID = "deployment-b" },
				"tenant partition":     func(dc *authorization.DecisionContext) { dc.Request.Tenant = "tenant-a" },
				"user resource":        func(dc *authorization.DecisionContext) { dc.Request.Resource.Type = "identity.user" },
				"different actor":      func(dc *authorization.DecisionContext) { dc.Request.Subject.ID = "tenant-operator" },
			} {
				denied := request
				denied.Caller = request.Caller.Clone()
				change(&denied.Caller)
				var forbidden identity.ForbiddenError
				if got, err := service.Advance(ctx, denied); !errors.As(err, &forbidden) || got.Outcome == identity.CommitOutcomeCommitted || got.GlobalAuthorityAdvance != nil {
					t.Fatalf("%s acquired configured deployment authority: %v", name, err)
				}
				observe(1)
			}
			staleActor := request
			staleActor.ActorVersion = 2
			var staleOperator identity.ForbiddenError
			if got, err := service.Advance(ctx, staleActor); !errors.As(err, &staleOperator) || got.Outcome == identity.CommitOutcomeCommitted || got.GlobalAuthorityAdvance != nil {
				t.Fatal("mismatched operator epoch acquired deployment authority", err)
			}
			var claims int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identity_command_id_claims`).Scan(&claims); err != nil || claims != 0 {
				t.Fatal("an unauthorized caller or stale operator consumed the command ID", err)
			}
			observe(1)
			committed, err := service.Advance(ctx, request)
			if mode == "audit-failure" || mode == "outbox-failure" {
				if err == nil || committed.Outcome == identity.CommitOutcomeCommitted || committed.GlobalAuthorityAdvance != nil || committed.AuditEventID != "" {
					t.Fatal("late contributor failure returned a successful boundary")
				}
				observe(1)
				var cascades, consumers, events, audits, successes int
				if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.global_authority_cascades),
 (SELECT count(*) FROM identity.global_authority_consumers),
 (SELECT count(*) FROM public.identity_test_global_lifecycle),
 (SELECT count(*) FROM public.identity_test_audits WHERE succeeded),
 (SELECT count(*) FROM identity.commands WHERE state='committed')`).Scan(&cascades, &consumers, &events, &audits, &successes); err != nil || cascades != 0 || consumers != 0 || events != 0 || audits != 0 || successes != 0 {
					t.Fatal("late failure retained an epoch-change admission or success effect", err)
				}
				if got, _ := compose().Recover(ctx, request.CommandID, request.Caller); got.Outcome == identity.CommitOutcomeCommitted || got.GlobalAuthorityAdvance != nil {
					t.Fatal("restart invented success after the failed transaction")
				}
				return
			}
			if err != nil || committed.Outcome != identity.CommitOutcomeCommitted || committed.Validate() != nil || committed.GlobalAuthorityAdvance == nil || committed.User != (identity.User{}) || committed.Binding.UserID != "" || committed.Binding.RecordID != "deployment-a" || committed.Binding.TenantID != "control-plane" {
				t.Fatal("native deployment command did not return its exact user-free receipt", err)
			}
			receipt := committed.GlobalAuthorityAdvance
			if receipt.BeforeVersion != 1 || receipt.AfterVersion != 2 || receipt.Generation != 1 || receipt.Status != identity.RevocationPending || receipt.ManifestVersion != "identity-lifecycle-consumers-v1" {
				t.Fatal("epoch denial was conflated with asynchronous consumer completion")
			}
			observe(2)
			if retry, err := service.Advance(ctx, request); err != nil || !reflect.DeepEqual(retry, committed) {
				t.Fatal("same command did not return the original historical receipt", err)
			}
			changed := request
			changed.ExpectedGlobalVersion = 2
			if got, _ := service.Advance(ctx, changed); got.Outcome != identity.CommitOutcomeConflict || got.GlobalAuthorityAdvance != nil || got.AuditEventID != "" {
				t.Fatal("the same command ID accepted a changed expected epoch")
			}
			restarted := compose()
			if recovered, err := restarted.Recover(ctx, request.CommandID, request.Caller); err != nil || !reflect.DeepEqual(recovered, committed) {
				t.Fatal("fresh service could not recover the original epoch-change receipt", err)
			}
			if replayed, err := restarted.Advance(ctx, request); err != nil || !reflect.DeepEqual(replayed, committed) {
				t.Fatal("fresh service replay advanced the epoch again", err)
			}
			foreign := request.Caller.Clone()
			foreign.Request.Resource.ID = "deployment-b"
			var forbidden identity.ForbiddenError
			if got, err := restarted.Recover(ctx, request.CommandID, foreign); !errors.As(err, &forbidden) || got.GlobalAuthorityAdvance != nil {
				t.Fatal("another deployment could observe the original command receipt", err)
			}
			var event StagedLifecycle
			if err := pool.Raw().QueryRow(ctx, `SELECT event_id,command_id,partition_id,user_id,operation,event_type,subject_type,subject_id,
 before_version::bigint,after_version::bigint,cascade_id,generation::bigint,occurred_at FROM public.identity_test_global_lifecycle`).Scan(
				&event.ID, &event.CommandID, &event.TenantID, &event.UserID, &event.OperationID, &event.EventType,
				&event.SubjectType, &event.SubjectID, &event.BeforeVersion, &event.AfterVersion, &event.CascadeID, &event.CascadeGeneration, &event.OccurredAt); err != nil ||
				event.ID != lifecycleEventID(request.CommandID, 0) || event.CommandID != request.CommandID || event.EventType != eventType || event.CascadeID != receipt.CascadeID ||
				event.BeforeVersion != 1 || event.AfterVersion != 2 || event.OccurredAt.IsZero() {
				t.Fatal("durable outbox lost the exact command, reason, or cascade binding", err)
			}
			var authorityID, before, after, generation, manifest, storedType, eventID, state, partition, operation string
			if err := pool.Raw().QueryRow(ctx, `SELECT authority_id,before_version::text,after_version::text,generation::text,manifest_version,event_type,event_id,state,partition_id,operation
 FROM identity.global_authority_cascades WHERE cascade_id=$1`, string(receipt.CascadeID)).Scan(&authorityID, &before, &after, &generation, &manifest, &storedType, &eventID, &state, &partition, &operation); err != nil ||
				authorityID != "deployment-a" || before != "1" || after != "2" || generation != "1" || manifest != receipt.ManifestVersion || storedType != eventType || eventID != event.ID || state != "pending" || partition != "control-plane" || operation != identity.GlobalAuthorityAdvanceOperation {
				t.Fatal("owner admission did not retain the exact pending generation", err)
			}
			rows, err := pool.Raw().Query(ctx, `SELECT consumer_id,contract_version,contract_fingerprint,state FROM identity.global_authority_consumers WHERE cascade_id=$1`, string(receipt.CascadeID))
			if err != nil {
				t.Fatal("read immutable consumer snapshot", err)
			}
			defer rows.Close()
			seen := make(map[string]bool)
			for rows.Next() {
				var consumer, state string
				var version uint32
				var fingerprint []byte
				if err := rows.Scan(&consumer, &version, &fingerprint, &state); err != nil {
					t.Fatal("decode immutable consumer snapshot", err)
				}
				contract, exists := contracts[consumer]
				if !exists || seen[consumer] || version != contract.Version || !reflect.DeepEqual(fingerprint, contract.Fingerprint[:]) || state != "pending" {
					t.Fatal("consumer snapshot invented, changed, duplicated, or acknowledged a consumer")
				}
				seen[consumer] = true
			}
			if err := rows.Err(); err != nil || len(seen) != len(contracts) {
				t.Fatal("consumer manifest was silently truncated", err)
			}
			rows.Close()
			var cascades, events, audits int
			if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.global_authority_cascades),
 (SELECT count(*) FROM public.identity_test_global_lifecycle),
 (SELECT count(*) FROM public.identity_test_audits)`).Scan(&cascades, &events, &audits); err != nil || cascades != 1 || events != 1 || audits != 1 {
				t.Fatal("retry or restart duplicated the command's committed effects", err)
			}
			observe(2)
		})
	}
}
