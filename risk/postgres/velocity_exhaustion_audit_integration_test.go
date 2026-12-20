//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

func TestVelocityExhaustionAuditSharesNativeTransaction(t *testing.T) {
	ctx, config, dsn, databaseName := velocityUnavailableAuditFixture(t)
	for _, mode := range []string{"commit-and-replay", "audit-failure", "native-failure", "lost-commit-ack", "cancelled", "foreign-owner", "wrong-receipt", "stale-history", "default-unchanged", "unaudited-existing", "at-limit", "below-limit", "unknown", "not-committed", "noncanonical-attempt"} {
		t.Run(mode, func(t *testing.T) {
			selected := config
			var fault *commitAckFault
			if mode == "lost-commit-ack" {
				selected.Pool, fault = newCommitAckPool(t, ctx, dsn, databaseName, nil)
			}
			journal, err := NewVelocityJournal(selected)
			if err != nil {
				t.Fatal(err)
			}
			commandID, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			attemptID := string(commandID)
			if mode == "noncanonical-attempt" {
				attemptID = "noncanonical-service-attempt"
			}
			var now time.Time
			if err := config.Pool.Raw().QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
				t.Fatal(err)
			}
			coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: selected.Policy, Keys: selected.Keys, Store: neverVelocityStore{}, Clock: func() time.Time { return now }, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			scope := risk.Context{Tenant: string(commandID), Operation: "identity.profile.get", Attempt: attemptID}
			subject, phase := risk.Subject{User: "subject"}, risk.BeforeReturn
			if mode == "commit-and-replay" {
				scope.Operation = "identity.password.signin"
				subject, phase = risk.Subject{Network: "2001:db8::1", Device: "device", IdentifierDigest: strings.Repeat("a", 64)}, risk.BeforeCredential
			}
			command, err := coordinator.Prepare(scope, subject, phase)
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := journal.RecordAttempt(ctx, command)
			if err != nil {
				t.Fatal(err)
			}
			binding := command.Bindings()
			outcome, value := risk.CounterCommitted, binding.Limit+1
			if mode == "at-limit" {
				value = binding.Limit
			}
			if mode == "below-limit" {
				value = binding.Limit - 1
			}
			if mode == "unknown" {
				outcome = risk.CounterUnknown
			}
			if mode == "not-committed" {
				outcome = risk.CounterNotCommitted
			}
			var snapshot []risk.Counter
			if outcome == risk.CounterCommitted {
				for _, target := range binding.Targets {
					snapshot = append(snapshot, risk.Counter{Kind: string(target.Dimension), Value: value, ObservedAt: now, WindowStartedAt: now.Add(-time.Second), WindowExpiresAt: now.Add(binding.Window - time.Second)})
				}
			}
			// This is an explicit typed native declaration, not proof of Valkey IO.
			result, err := risk.NewCounterResult(command, outcome, snapshot)
			if err != nil {
				t.Fatal(err)
			}
			readAttempt := func() string {
				t.Helper()
				var raw string
				if err := config.Pool.Raw().QueryRow(ctx, `SELECT to_jsonb(a)::text FROM risk_store.velocity_attempts a WHERE sequence=$1`, receipt.state.sequence).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				return raw
			}
			count := func() int {
				t.Helper()
				var n int
				if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id=$1`, string(commandID)).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			before := readAttempt()
			snapshotCount := func() int {
				t.Helper()
				var n int
				if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.velocity_snapshots WHERE sequence=$1`, receipt.state.sequence).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			beforeSnapshots := snapshotCount()
			attribution := VelocityExhaustionAuditInput{CorrelationID: commandID, WorkerActorID: identity.SubjectID(commandID), PolicyID: string(commandID)}
			original, err := journal.PrepareExhaustionAudit(ctx, receipt, result, attribution)
			if mode == "at-limit" || mode == "below-limit" || mode == "unknown" || mode == "not-committed" || mode == "noncanonical-attempt" {
				if err == nil || original.EventID() != "" || before != readAttempt() || count() != 0 || snapshotCount() != 0 {
					t.Fatal("non-exhausted or unsafe declaration acquired an audit intent", err)
				}
				return
			}
			if err != nil || original.EventID() == "" {
				t.Fatal("prepare original exhausted native receipt", err)
			}
			if mode == "audit-failure" {
				if _, err := config.Pool.Raw().Exec(ctx, `CREATE FUNCTION audit.fail_exhaustion() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'synthetic audit rollback'; END$$; CREATE TRIGGER fail_exhaustion BEFORE INSERT ON audit.records FOR EACH ROW EXECUTE FUNCTION audit.fail_exhaustion()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := config.Pool.Raw().Exec(ctx, `DROP TRIGGER fail_exhaustion ON audit.records; DROP FUNCTION audit.fail_exhaustion()`); err != nil {
						t.Error(err)
					}
				}()
			}
			if mode == "native-failure" {
				if _, err := config.Pool.Raw().Exec(ctx, `CREATE FUNCTION risk_store.fail_audited_exhaustion() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF EXISTS(SELECT 1 FROM audit.records WHERE tenant_id=NEW.tenant_id AND action='identity.risk_valkey.exhaust_window') THEN RAISE EXCEPTION 'synthetic terminal rollback after audit'; END IF; RETURN NEW; END$$; CREATE TRIGGER fail_audited_exhaustion BEFORE UPDATE ON risk_store.velocity_attempts FOR EACH ROW WHEN(NEW.outcome='committed') EXECUTE FUNCTION risk_store.fail_audited_exhaustion()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := config.Pool.Raw().Exec(ctx, `DROP TRIGGER fail_audited_exhaustion ON risk_store.velocity_attempts; DROP FUNCTION risk_store.fail_audited_exhaustion()`); err != nil {
						t.Error(err)
					}
				}()
			}
			if mode == "unaudited-existing" {
				if err := journal.RecordResult(ctx, receipt, outcome, snapshot); err != nil {
					t.Fatal(err)
				}
				before = readAttempt()
				beforeSnapshots = snapshotCount()
			}
			if mode == "stale-history" {
				if _, err := config.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_attempts SET replay_seal=set_byte(replay_seal,0,get_byte(replay_seal,0)#1) WHERE sequence=$1`, receipt.state.sequence); err != nil {
					t.Fatal(err)
				}
				before = readAttempt()
			}
			if fault != nil {
				fault.velocitySequence.Store(receipt.state.sequence)
			}
			switch mode {
			case "cancelled":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				err = journal.RecordExhaustionAudited(cancelled, original)
				if !errors.Is(err, context.Canceled) {
					t.Fatal("exhaustion lost caller cancellation", err)
				}
			case "foreign-owner":
				foreign, createErr := NewVelocityJournal(selected)
				if createErr != nil {
					t.Fatal(createErr)
				}
				err = foreign.RecordExhaustionAudited(ctx, original)
			case "wrong-receipt":
				changed, wrong := *original.state, *receipt.state
				wrong.sequence++
				changed.attempt = VelocityAttempt{state: &wrong}
				err = journal.RecordExhaustionAudited(ctx, VelocityExhaustionAudit{state: &changed})
			case "default-unchanged":
				err = journal.RecordResult(ctx, receipt, outcome, snapshot)
			default:
				err = journal.RecordExhaustionAudited(ctx, original)
			}
			if mode == "audit-failure" || mode == "native-failure" || mode == "cancelled" || mode == "foreign-owner" || mode == "wrong-receipt" || mode == "stale-history" || mode == "unaudited-existing" {
				if err == nil || before != readAttempt() || count() != 0 || snapshotCount() != beforeSnapshots {
					t.Fatal("denial changed original terminal history or persisted audit", err)
				}
				return
			}
			if fault != nil {
				var unknown identity.UnknownCommitError
				if !errors.As(err, &unknown) || unknown.CommandID != commandID || fault.hits.Load() != 1 {
					t.Fatal("lost successful COMMIT acknowledgement lost original command ambiguity", err)
				}
				fault.velocitySequence.Store(0)
			} else if err != nil {
				t.Fatal("exhausted terminal declaration failed", err)
			}
			stored, err := journal.ReadResult(ctx, command)
			if err != nil {
				t.Fatal("committed authenticated terminal history missing", err)
			}
			storedOutcome, storedSnapshot, err := stored.Declaration(command)
			if err != nil || storedOutcome != outcome || !velocitySnapshotsEqual(storedSnapshot, snapshot) {
				t.Fatal("terminal receipt changed original declared counts or windows", err)
			}
			if mode == "default-unchanged" {
				if count() != 0 {
					t.Fatal("ordinary RecordResult emitted selected audit")
				}
				return
			}
			var raw []byte
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE record_id=$1`, original.EventID()).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			record, err := audit.ParseCanonicalJSON(raw, audit.DefaultLimits())
			if err != nil || record.Action() != "identity.risk_valkey.exhaust_window" || record.Subject().Type() != "risk_velocity_attempt" || record.Subject().ID() != binding.Attempt || record.Subject().ID() != string(commandID) || record.Context().TenantID() != binding.Tenant || record.Attributes()["command.id"] != binding.Attempt || record.Attributes()["retention.class"] != "protected" || !record.Changes().Redacted() || len(record.Attributes()) != 5 {
				t.Fatal("exhaustion audit lost original native attempt/command or privacy binding", err)
			}
			before = readAttempt()
			if err := journal.RecordExhaustionAudited(ctx, original); err != nil || count() != 1 || before != readAttempt() {
				t.Fatal("original audited terminal replay changed history or duplicated audit", err)
			}
			var replay []byte
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE record_id=$1`, original.EventID()).Scan(&replay); err != nil || !bytes.Equal(raw, replay) {
				t.Fatal("replay changed canonical audit bytes", err)
			}
			fresh, err := journal.PrepareExhaustionAudit(ctx, receipt, result, attribution)
			if err != nil {
				t.Fatal(err)
			}
			if err := journal.RecordExhaustionAudited(ctx, fresh); err == nil || count() != 1 || before != readAttempt() {
				t.Fatal("fresh terminal replay invented another exhaustion event", err)
			}
		})
	}
}
