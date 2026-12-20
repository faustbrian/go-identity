//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

type velocityReplayAuditCase struct {
	r        VelocityRecovery
	l        VelocityRecoveryLease
	owned    risk.VelocityLease
	ack      risk.VelocityAcknowledgement
	position int64
}

// Only PostgreSQL is real here; native acknowledgement is explicitly simulated.
func prepareVelocityReplayAudit(t *testing.T, ctx context.Context, journal VelocityJournal, tenant string, epoch [16]byte, committed bool) velocityReplayAuditCase {
	t.Helper()
	var now time.Time
	if err := journal.state.pool.Raw().QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: journal.state.policy, Keys: journal.state.keys, Store: neverVelocityStore{}, Clock: func() time.Time { return now }, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	command, err := coordinator.Prepare(risk.Context{Tenant: tenant, Operation: "identity.profile.get", Attempt: "original"}, risk.Subject{User: "subject"}, risk.BeforeReturn)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := journal.RecordAttempt(ctx, command)
	if err != nil {
		t.Fatal(err)
	}
	outcome := risk.CounterNotCommitted
	var snapshot []risk.Counter
	if committed {
		outcome = risk.CounterCommitted
		for _, target := range command.Bindings().Targets {
			snapshot = append(snapshot, risk.Counter{Kind: string(target.Dimension), Value: 1, ObservedAt: now, WindowStartedAt: now.Add(-time.Second), WindowExpiresAt: now.Add(command.Bindings().Window - time.Second)})
		}
	}
	if err := journal.RecordResult(ctx, attempt, outcome, snapshot); err != nil {
		t.Fatal(err)
	}
	j, reader, native, verifier := risk.NewVelocityRecoveryAuthorities()
	r, err := NewVelocityRecovery(VelocityRecoveryConfig{Journal: journal, MaximumWindow: time.Hour, LeaseDuration: 20 * time.Second, JournalIssuer: j, NativeVerifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	f := velocityReplayAuditCase{r: r}
	f.l, err = r.Acquire(ctx, tenant, epoch)
	if err != nil {
		t.Fatal(err)
	}
	f.owned, err = r.OwnedLease(ctx, f.l)
	if err != nil {
		t.Fatal(err)
	}
	page, err := r.ReadPage(ctx, f.l, VelocityReplayCursor{}, 10)
	if err != nil || len(page.Records()) != 1 {
		t.Fatal("original terminal journal effect missing", err)
	}
	history, err := r.OwnedHistory(ctx, f.l, f.owned, page.Records()[0])
	if err != nil {
		t.Fatal(err)
	}
	facts, err := reader.History(ctx, f.owned, history)
	if err != nil {
		t.Fatal(err)
	}
	f.position = facts.Position
	f.ack, err = native.Acknowledge(ctx, f.owned, history)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestVelocityReplayAuditSharesNativeTransaction(t *testing.T) {
	ctx, config, dsn, databaseName := velocityUnavailableAuditFixture(t)
	for index, mode := range []string{"commit-and-replay", "committed-terminal", "audit-failure", "native-failure", "lost-commit-ack", "cancelled", "foreign-owner", "missing-native-replay", "default-unchanged", "unaudited-existing"} {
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
			command, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			f := prepareVelocityReplayAudit(t, ctx, journal, string(command), [16]byte{byte(index + 41)}, mode == "committed-terminal")
			attribution := VelocityReplayAuditInput{CommandID: command, CorrelationID: command, WorkerActorID: identity.SubjectID(command), PolicyID: string(command)}
			original, err := f.r.PrepareReplayAudit(ctx, f.l, f.owned, f.ack, attribution)
			if err != nil || original.EventID() == "" {
				t.Fatal("prepare exact original replay audit", err)
			}
			readEpoch := func() string {
				t.Helper()
				var raw string
				if err := config.Pool.Raw().QueryRow(ctx, `SELECT to_jsonb(e)::text FROM risk_store.velocity_epochs e WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, string(command), journal.state.namespace, f.l.state.epoch[:]).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				return raw
			}
			count := func(id string) int {
				t.Helper()
				var n int
				if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE record_id=$1`, id).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			before := readEpoch()
			if mode == "audit-failure" {
				if _, err := config.Pool.Raw().Exec(ctx, `CREATE FUNCTION audit.fail_replay_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'synthetic audit rollback'; END$$; CREATE TRIGGER fail_replay_audit BEFORE INSERT ON audit.records FOR EACH ROW EXECUTE FUNCTION audit.fail_replay_audit()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := config.Pool.Raw().Exec(ctx, `DROP TRIGGER fail_replay_audit ON audit.records; DROP FUNCTION audit.fail_replay_audit()`); err != nil {
						t.Error(err)
					}
				}()
			}
			if mode == "native-failure" {
				if _, err := config.Pool.Raw().Exec(ctx, `CREATE FUNCTION risk_store.fail_audited_replay() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF EXISTS(SELECT 1 FROM audit.records WHERE tenant_id=NEW.tenant_id AND action='identity.risk_valkey.replay') THEN RAISE EXCEPTION 'synthetic native rollback after audit'; END IF; RETURN NEW; END$$; CREATE TRIGGER fail_audited_replay BEFORE UPDATE ON risk_store.velocity_epochs FOR EACH ROW WHEN(NEW.applied_position>0) EXECUTE FUNCTION risk_store.fail_audited_replay()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := config.Pool.Raw().Exec(ctx, `DROP TRIGGER fail_audited_replay ON risk_store.velocity_epochs; DROP FUNCTION risk_store.fail_audited_replay()`); err != nil {
						t.Error(err)
					}
				}()
			}
			if mode == "unaudited-existing" {
				if err := f.r.RecordApplied(ctx, f.l, f.owned, f.ack); err != nil {
					t.Fatal(err)
				}
				before = readEpoch()
			}
			if fault != nil {
				fault.velocityApplied.Store(f.position)
			}
			switch mode {
			case "cancelled":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				err = f.r.RecordAppliedAudited(cancelled, original)
				if !errors.Is(err, context.Canceled) {
					t.Fatal("replay lost cancellation", err)
				}
			case "foreign-owner":
				err = (VelocityRecovery{state: &velocityRecovery{journal: journal.state}}).RecordAppliedAudited(ctx, original)
			case "missing-native-replay":
				altered := *original.state
				altered.ack = risk.VelocityAcknowledgement{}
				err = f.r.RecordAppliedAudited(ctx, VelocityReplayAudit{state: &altered})
			case "default-unchanged":
				err = f.r.RecordApplied(ctx, f.l, f.owned, f.ack)
			default:
				err = f.r.RecordAppliedAudited(ctx, original)
			}
			if mode == "audit-failure" || mode == "native-failure" || mode == "cancelled" || mode == "foreign-owner" || mode == "missing-native-replay" || mode == "unaudited-existing" {
				if err == nil || before != readEpoch() || count(original.EventID()) != 0 {
					t.Fatal("denial changed applied progress or persisted audit", err)
				}
				return
			}
			if mode == "lost-commit-ack" {
				var unknown identity.UnknownCommitError
				if !errors.As(err, &unknown) || unknown.CommandID != command || fault.hits.Load() != 1 {
					t.Fatal("lost commit acknowledgement lost original command ambiguity", err)
				}
				fault.velocityApplied.Store(0)
			} else if err != nil {
				t.Fatal("replay acknowledgement failed", err)
			}
			cursor, err := f.r.ResumeApplied(ctx, f.l)
			if err != nil {
				t.Fatal("committed applied cursor missing", err)
			}
			remaining, err := f.r.ReadPage(ctx, f.l, cursor, 10)
			if err != nil || len(remaining.Records()) != 0 {
				t.Fatal("recorded effect remained replayable", err)
			}
			var originalEpoch, appliedEpoch map[string]any
			if err := json.Unmarshal([]byte(before), &originalEpoch); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(readEpoch()), &appliedEpoch); err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{"applied_generation", "applied_position", "applied_seal"} {
				delete(originalEpoch, field)
				delete(appliedEpoch, field)
			}
			if !reflect.DeepEqual(originalEpoch, appliedEpoch) {
				t.Fatal("replay changed original epoch, expiry, cut or publication facts")
			}
			var state string
			var healthy, activated *time.Time
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT state,healthy_at,activated_at FROM risk_store.velocity_epochs WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, string(command), journal.state.namespace, f.l.state.epoch[:]).Scan(&state, &healthy, &activated); err != nil || state != "replaying" || healthy != nil || activated != nil {
				t.Fatal("audit granted healthy admission", err)
			}
			if mode == "default-unchanged" {
				if count(original.EventID()) != 0 {
					t.Fatal("default confirmation implicitly emitted selected audit")
				}
				return
			}
			var raw []byte
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE record_id=$1`, original.EventID()).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			record, err := audit.ParseCanonicalJSON(raw, audit.DefaultLimits())
			if err != nil || record.Action() != "identity.risk_valkey.replay" || record.Subject().ID() != base64.RawURLEncoding.EncodeToString(f.l.state.epoch[:]) || record.Context().TenantID() != string(command) || record.Attributes()["command.id"] != string(command) || record.Attributes()["retention.class"] != "protected" || !record.Changes().Redacted() || len(record.Attributes()) != 5 {
				t.Fatal("replay event lost safe exact attribution", err)
			}
			before = readEpoch()
			if err := f.r.RecordAppliedAudited(ctx, original); err != nil || count(original.EventID()) != 1 || before != readEpoch() {
				t.Fatal("exact replay changed audit or native confirmation", err)
			}
			var replay []byte
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE record_id=$1`, original.EventID()).Scan(&replay); err != nil || !bytes.Equal(raw, replay) {
				t.Fatal("replay changed canonical bytes", err)
			}
			fresh, err := f.r.PrepareReplayAudit(ctx, f.l, f.owned, f.ack, attribution)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.r.RecordAppliedAudited(ctx, fresh); err == nil || count(fresh.EventID()) != 0 || count(original.EventID()) != 1 || !reflect.DeepEqual(before, readEpoch()) {
				t.Fatal("fresh replay invented a second replay event", err)
			}
		})
	}
}
