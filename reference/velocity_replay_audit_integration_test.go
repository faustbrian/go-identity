//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferenceVelocityReplayAuditUsesActualNativeTransaction(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	f := newLiveStores(t, ctx)
	if err := f.stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	config := f.config
	config.Velocity.LeaseDuration, config.Velocity.RecoveryTimeout = 2*time.Second, 1500*time.Millisecond
	config.Velocity.Tenants = nil
	for range 2 {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		config.Velocity.Tenants = append(config.Velocity.Tenants, string(id))
	}
	const actor identity.SubjectID = "AgICAgICAgICAgICAgICAg"
	const policy = "AwMDAwMDAwMDAwMDAwMDAw"
	config.Velocity.PublicationLifecycle = &reference.VelocityPublicationLifecycleConfiguration{WorkerActorID: actor, PolicyID: policy, ReplayAudit: true}
	stores, err := reference.ComposeStores(config, reference.ReferenceDependencies{PostgreSQL: f.pool})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := stores.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []struct {
		namespace string
		source    migrations.Source
	}{
		{"audit", referenceVelocityFiles(t, auditpg.Migrations())},
		{"outbox", referenceVelocityFiles(t, outboxpg.Migrations())},
		{"identity_outbox", identityoutbox.CanonicalLifecycleMigrationSource{}},
		{reference.VelocityPublicationLifecycleMigrationNamespace, stores.VelocityPublicationLifecycleMigrationSource()},
	} {
		selected, err := backend.ForNamespace(owner.namespace)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(owner.source, selected)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("existing selected native migration owner", err)
		}
	}
	for _, tenant := range config.Velocity.Tenants {
		if store, err := stores.RecoverVelocity(ctx, tenant); err == nil || store != nil {
			t.Fatal("fresh origin fabricated full-window coverage")
		}
	}
	// Only historical coverage age is seeded. All current lease/cut/ack,
	// native debit, replay history, audit, publication and activation are real.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE state='replaying'`); err != nil {
		t.Fatal(err)
	}
	waitExpired := func() {
		t.Helper()
		var expires, now time.Time
		if err := f.pool.Raw().QueryRow(ctx, `SELECT max(lease_expires_at),clock_timestamp() FROM risk_store.velocity_epochs WHERE state<>'retired'`).Scan(&expires, &now); err != nil {
			t.Fatal(err)
		}
		wait(ctx, t, expires.Sub(now)+20*time.Millisecond)
	}
	waitExpired()
	prepare := func(store risk.CounterStore, tenant, attempt string) risk.CounterCommand {
		t.Helper()
		coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: config.Velocity.Native.Policy, Keys: config.Velocity.Native.Keys, Store: store, Clock: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		command, err := coordinator.Prepare(risk.Context{Tenant: tenant, Operation: "identity.password.signin", Attempt: attempt}, risk.Subject{Network: "192.0.2.1", Device: "replay-device", IdentifierDigest: strings.Repeat("a", 64)}, risk.BeforeCredential)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	type retained struct {
		store    risk.CounterStore
		command  risk.CounterCommand
		snapshot []risk.Counter
	}
	originals := make([]retained, 2)
	for i, tenant := range config.Velocity.Tenants {
		store, err := stores.RecoverVelocity(ctx, tenant)
		if err != nil {
			t.Fatal("initial current graph activation", err)
		}
		command := prepare(store, tenant, "genuine-retained-replay")
		result, err := store.Mutate(ctx, command)
		outcome, snapshot, declarationErr := result.Declaration(command)
		if err != nil || declarationErr != nil || outcome != risk.CounterCommitted || len(snapshot) != 4 {
			t.Fatal("actual original native commit missing", err)
		}
		for _, counter := range snapshot {
			if counter.Value != 1 {
				t.Fatal("original debit not one")
			}
		}
		originals[i] = retained{store: store, command: command, snapshot: snapshot}
	}
	var beforeAudits int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE action='identity.risk_valkey.replay'`).Scan(&beforeAudits); err != nil || beforeAudits != 0 {
		t.Fatal("empty recovery invented a replay event", err)
	}
	waitExpired()
	for index, mode := range []string{"commit-and-replay", "audit-reject"} {
		t.Run(mode, func(t *testing.T) {
			tenant := config.Velocity.Tenants[index]
			original := originals[index]
			if mode == "audit-reject" {
				if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION audit.reject_reference_replay() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'injected replay audit rollback'; END$$; CREATE TRIGGER reject_reference_replay BEFORE INSERT ON audit.records FOR EACH ROW EXECUTE FUNCTION audit.reject_reference_replay()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER reject_reference_replay ON audit.records; DROP FUNCTION audit.reject_reference_replay()`); err != nil {
						t.Error(err)
					}
				}()
			}
			store, recoveryErr := stores.RecoverVelocity(ctx, tenant)
			var state string
			var epoch []byte
			var position int64
			var healthy, activated, confirmed *time.Time
			if err := f.pool.Raw().QueryRow(ctx, `SELECT state,epoch,applied_position,healthy_at,activated_at,publication_confirmed_at FROM risk_store.velocity_epochs WHERE tenant_id=$1 AND state<>'retired'`, tenant).Scan(&state, &epoch, &position, &healthy, &activated, &confirmed); err != nil {
				t.Fatal(err)
			}
			var audits, events int
			if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.risk_valkey.replay'),(SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'=$1)`, tenant).Scan(&audits, &events); err != nil {
				t.Fatal(err)
			}
			if mode == "audit-reject" {
				if recoveryErr == nil || store != nil || state != "replaying" || position != 0 || healthy != nil || activated != nil || confirmed != nil || audits != 0 || events != 1 {
					t.Fatal("replay audit rejection retained applied progress, publication or admission", recoveryErr)
				}
				denied := prepare(original.store, tenant, "after-denied-replay")
				if result, err := original.store.Mutate(ctx, denied); err == nil || result != (risk.CounterResult{}) {
					t.Fatal("old graph bypassed denied replay")
				}
				return
			}
			if recoveryErr != nil || store == nil || state != "healthy" || position <= 0 || healthy == nil || activated == nil || confirmed == nil || audits != 1 || events != 2 {
				t.Fatal("genuine replay audit/progress/publication not composed", recoveryErr)
			}
			var raw []byte
			if err := f.pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE tenant_id=$1 AND action='identity.risk_valkey.replay'`, tenant).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			record, err := audit.ParseCanonicalJSON(raw, audit.DefaultLimits())
			if err != nil || record.Action() != "identity.risk_valkey.replay" || record.Outcome() != audit.OutcomeSucceeded || record.Subject().Type() != "risk_velocity_epoch" || record.Subject().ID() != base64.RawURLEncoding.EncodeToString(epoch) || record.Context().TenantID() != tenant || record.Actor().ID() != string(actor) || record.Policy().Version != "3" || record.Attributes()["retention.class"] != "protected" || len(record.Attributes()) != 5 || !record.Changes().Redacted() {
				t.Fatal("original owner/trusted audit binding changed", err)
			}
			if _, err := identity.ParseCommandID(record.Attributes()["command.id"]); err != nil {
				t.Fatal("replay did not retain canonical service command")
			}
			for _, private := range []string{"192.0.2.1", "replay-device", "genuine-retained-replay"} {
				if strings.Contains(string(raw), private) {
					t.Fatal("replay audit leaked raw counter identity")
				}
			}
			replayed, err := store.Mutate(ctx, original.command)
			outcome, snapshot, declarationErr := replayed.Declaration(original.command)
			if err != nil || declarationErr != nil || outcome != risk.CounterCommitted || !sameCounters(snapshot, original.snapshot) {
				t.Fatal("restored original replay changed post-state/time", err)
			}
			next := prepare(store, tenant, "next-after-audited-replay")
			nextResult, err := store.Mutate(ctx, next)
			nextOutcome, nextSnapshot, declarationErr := nextResult.Declaration(next)
			if err != nil || declarationErr != nil || nextOutcome != risk.CounterCommitted || len(nextSnapshot) != 4 {
				t.Fatal("next actual native debit missing", err)
			}
			for _, counter := range nextSnapshot {
				if counter.Value != 2 {
					t.Fatal("audit/replay lost or doubled native count")
				}
			}
			var retainedRaw []byte
			if err := f.pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE tenant_id=$1 AND action='identity.risk_valkey.replay'`, tenant).Scan(&retainedRaw); err != nil || string(retainedRaw) != string(raw) {
				t.Fatal("ordinary replay rewrote original event", err)
			}
		})
	}
	var attempts int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.velocity_attempts`).Scan(&attempts); err != nil || attempts != 3 {
		t.Fatal("audited recovery/denial created replacement counter intent", err)
	}
}
