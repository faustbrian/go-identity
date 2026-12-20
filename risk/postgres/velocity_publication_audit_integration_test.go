//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// Only PostgreSQL is real here. The existing native acknowledgement authority
// simulates a publication; this test does not claim Valkey interoperability.
func prepareVelocityPublicationAudit(t *testing.T, ctx context.Context, journal VelocityJournal, tenant string, epoch [16]byte) velocityActivationCase {
	t.Helper()
	j, _, native, verifier := risk.NewVelocityRecoveryAuthorities()
	r, err := NewVelocityRecovery(VelocityRecoveryConfig{Journal: journal, MaximumWindow: time.Hour, LeaseDuration: 20 * time.Second, JournalIssuer: j, NativeVerifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	f := velocityActivationCase{r: r, native: native}
	f.l, err = r.Acquire(ctx, tenant, epoch)
	if err != nil {
		t.Fatal(err)
	}
	f.owned, err = r.OwnedLease(ctx, f.l)
	if err != nil {
		t.Fatal(err)
	}
	// Controlled fixture provenance only; production cannot backdate coverage.
	if _, err := journal.state.pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '1 hour 1 second' WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, tenant, journal.state.namespace, epoch[:]); err != nil {
		t.Fatal(err)
	}
	f.cut, err = r.PrepareCoveredClosure(ctx, f.l)
	if err != nil {
		t.Fatal(err)
	}
	f.closed, err = r.OwnedClosure(ctx, f.l, f.owned, f.cut)
	if err != nil {
		t.Fatal(err)
	}
	f.published, err = native.AcknowledgePublication(ctx, f.owned, f.closed)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestVelocityPublicationAuditSharesNativeTransaction(t *testing.T) {
	ctx, config, dsn, databaseName := velocityUnavailableAuditFixture(t)
	for index, mode := range []string{"commit-and-replay", "audit-failure", "native-failure", "lost-commit-ack", "cancelled", "foreign-owner", "missing-native-publication", "default-unchanged", "unaudited-existing"} {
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
			f := prepareVelocityPublicationAudit(t, ctx, journal, string(command), [16]byte{byte(index + 41)})
			attribution := VelocityPublicationAuditInput{CommandID: command, CorrelationID: command, WorkerActorID: identity.SubjectID(command), PolicyID: string(command)}
			original, err := f.r.PreparePublicationAudit(ctx, f.l, f.owned, f.cut, f.closed, f.published, attribution)
			if err != nil || original.EventID() == "" {
				t.Fatal("prepare exact original publication audit", err)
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
				if _, err := config.Pool.Raw().Exec(ctx, `CREATE FUNCTION audit.fail_publication_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'synthetic audit rollback'; END$$; CREATE TRIGGER fail_publication_audit BEFORE INSERT ON audit.records FOR EACH ROW EXECUTE FUNCTION audit.fail_publication_audit()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := config.Pool.Raw().Exec(ctx, `DROP TRIGGER fail_publication_audit ON audit.records; DROP FUNCTION audit.fail_publication_audit()`); err != nil {
						t.Error(err)
					}
				}()
			}
			if mode == "native-failure" {
				if _, err := config.Pool.Raw().Exec(ctx, `CREATE FUNCTION risk_store.fail_audited_publication() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF EXISTS(SELECT 1 FROM audit.records WHERE tenant_id=NEW.tenant_id AND action='identity.risk_valkey.publish_epoch') THEN RAISE EXCEPTION 'synthetic native rollback after audit'; END IF; RETURN NEW; END$$; CREATE TRIGGER fail_audited_publication BEFORE UPDATE ON risk_store.velocity_epochs FOR EACH ROW WHEN(NEW.publication_id IS NOT NULL) EXECUTE FUNCTION risk_store.fail_audited_publication()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := config.Pool.Raw().Exec(ctx, `DROP TRIGGER fail_audited_publication ON risk_store.velocity_epochs; DROP FUNCTION risk_store.fail_audited_publication()`); err != nil {
						t.Error(err)
					}
				}()
			}
			if mode == "unaudited-existing" {
				if err := f.r.ConfirmPublication(ctx, f.l, f.owned, f.cut, f.closed, f.published); err != nil {
					t.Fatal(err)
				}
				before = readEpoch()
			}
			if fault != nil {
				fault.velocityPublication.Store(&f.l.state.epoch)
			}
			switch mode {
			case "cancelled":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				err = f.r.ConfirmPublicationAudited(cancelled, original)
				if !errors.Is(err, context.Canceled) {
					t.Fatal("publication lost cancellation", err)
				}
			case "foreign-owner":
				err = (VelocityRecovery{state: &velocityRecovery{journal: journal.state}}).ConfirmPublicationAudited(ctx, original)
			case "missing-native-publication":
				altered := *original.state
				altered.publication = risk.VelocityPublication{}
				err = f.r.ConfirmPublicationAudited(ctx, VelocityPublicationAudit{state: &altered})
			case "default-unchanged":
				err = f.r.ConfirmPublication(ctx, f.l, f.owned, f.cut, f.closed, f.published)
			default:
				err = f.r.ConfirmPublicationAudited(ctx, original)
			}
			if mode == "audit-failure" || mode == "native-failure" || mode == "cancelled" || mode == "foreign-owner" || mode == "missing-native-publication" || mode == "unaudited-existing" {
				if err == nil || before != readEpoch() || count(original.EventID()) != 0 {
					t.Fatal("denial changed native confirmation or persisted audit", err)
				}
				return
			}
			if mode == "lost-commit-ack" {
				var unknown identity.UnknownCommitError
				if !errors.As(err, &unknown) || unknown.CommandID != command || fault.hits.Load() != 1 {
					t.Fatal("lost commit acknowledgement lost original command ambiguity", err)
				}
				fault.velocityPublication.Store(nil)
			} else if err != nil {
				t.Fatal("publication confirmation failed", err)
			}
			if err := f.r.CheckPublication(ctx, f.l, f.owned, f.cut, f.closed, f.published); err != nil {
				t.Fatal("committed primary confirmation missing", err)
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
			if err != nil || record.Action() != "identity.risk_valkey.publish_epoch" || record.Subject().ID() != base64.RawURLEncoding.EncodeToString(f.l.state.epoch[:]) || record.Context().TenantID() != string(command) || record.Attributes()["command.id"] != string(command) || record.Attributes()["retention.class"] != "protected" || !record.Changes().Redacted() || len(record.Attributes()) != 5 {
				t.Fatal("publication event lost safe exact attribution", err)
			}
			before = readEpoch()
			if err := f.r.ConfirmPublicationAudited(ctx, original); err != nil || count(original.EventID()) != 1 || before != readEpoch() {
				t.Fatal("exact replay changed audit or native confirmation", err)
			}
			var replay []byte
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE record_id=$1`, original.EventID()).Scan(&replay); err != nil || !bytes.Equal(raw, replay) {
				t.Fatal("replay changed canonical bytes", err)
			}
			fresh, err := f.r.PreparePublicationAudit(ctx, f.l, f.owned, f.cut, f.closed, f.published, attribution)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.r.ConfirmPublicationAudited(ctx, fresh); err == nil || count(fresh.EventID()) != 0 || count(original.EventID()) != 1 || !reflect.DeepEqual(before, readEpoch()) {
				t.Fatal("fresh replay invented a second publication event", err)
			}
		})
	}
}
