//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	valkey "github.com/faustbrian/go-identity/risk/valkey"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestPublicationLifecycleUsesActualPostgresAndTLSValkey(t *testing.T) {
	ctx, config, _, _ := velocityUnavailableAuditFixture(t)
	installPublicationLifecycle(t, ctx, config)
	endpoint := os.Getenv("IDENTITY_RISK_VALKEY_TEST_ENDPOINT")
	if !strings.HasPrefix(endpoint, "rediss://localhost:") {
		t.Fatal("explicit loopback TLS Valkey required")
	}
	readInput := func(name string) []byte {
		t.Helper()
		path := os.Getenv(name)
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 16384 {
			t.Fatal("bounded private fixture input required")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("private fixture input unavailable")
		}
		return data
	}
	credential, err := valkey.NewCredential("default", readInput("IDENTITY_RISK_VALKEY_TEST_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("invalid fixture credential")
	}
	native, err := valkey.NewVelocityRecovery(valkey.VelocityRecoveryConfig{
		Namespace: config.Namespace, ReplaySecret: config.JournalKey, Policy: config.Policy, Keys: config.Keys,
		Endpoint: endpoint, TLS: &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS13},
		TrustPEM: readInput("IDENTITY_RISK_VALKEY_TEST_CA"), Credential: credential,
		Timeout: 2 * time.Second, PoolSize: 1, Topology: "standalone",
	})
	if err != nil {
		t.Fatal("native recovery configuration", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := native.Close(bounded); err != nil {
			t.Error("owned TLS native cleanup", err)
		}
	})
	issuer, verifier, err := native.PrimaryAuthorities()
	if err != nil {
		t.Fatal(err)
	}
	journal, err := NewVelocityJournal(config)
	if err != nil {
		t.Fatal(err)
	}
	primary, err := NewVelocityRecovery(VelocityRecoveryConfig{Journal: journal, MaximumWindow: time.Hour, LeaseDuration: 20 * time.Second, JournalIssuer: issuer, NativeVerifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"original-publication-and-confirmation-replay", "cross-epoch-closure", "stale-original-custody"} {
		t.Run(mode, func(t *testing.T) {
			command, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			tenant := string(command)
			var epoch [16]byte
			if _, err := rand.Read(epoch[:]); err != nil {
				t.Fatal(err)
			}
			lease, err := primary.Acquire(ctx, tenant, epoch)
			if err != nil {
				t.Fatal("actual primary acquisition", err)
			}
			owned, err := primary.OwnedLease(ctx, lease)
			if err != nil {
				t.Fatal("actual primary lease export", err)
			}
			// Only historical coverage age is fixture-seeded. All current lease,
			// cut, publication and confirmation custody comes from actual owners.
			if _, err := config.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '1 hour 1 second' WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, tenant, journal.state.namespace, epoch[:]); err != nil {
				t.Fatal(err)
			}
			cut, err := primary.PrepareCoveredClosure(ctx, lease)
			if err != nil {
				t.Fatal("actual primary covered closure", err)
			}
			closed, err := primary.OwnedClosure(ctx, lease, owned, cut)
			if err != nil {
				t.Fatal(err)
			}
			if err := native.Fence(ctx, owned, risk.VelocityLease{}); err != nil {
				t.Fatal("actual TLS fence", err)
			}
			primaryState := func() string {
				t.Helper()
				var raw string
				if err := config.Pool.Raw().QueryRow(ctx, `SELECT to_jsonb(e)::text FROM risk_store.velocity_epochs e WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, tenant, journal.state.namespace, epoch[:]).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				return raw
			}
			if mode == "cross-epoch-closure" {
				otherTenant, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				otherEpoch := epoch
				otherEpoch[0] ^= 0xff
				otherLease, err := primary.Acquire(ctx, string(otherTenant), otherEpoch)
				if err != nil {
					t.Fatal(err)
				}
				otherOwned, err := primary.OwnedLease(ctx, otherLease)
				if err != nil {
					t.Fatal(err)
				}
				before := primaryState()
				if publication, err := native.Publish(ctx, otherOwned, closed); err == nil || publication != (risk.VelocityPublication{}) || before != primaryState() {
					t.Fatal("cross-epoch closure produced publication or changed native primary custody", err)
				}
			}
			publication, err := native.Publish(ctx, owned, closed)
			if err != nil {
				t.Fatal("actual TLS publication acknowledgement", err)
			}
			bound, err := verifier.Publication(ctx, owned, closed, publication)
			if err != nil {
				t.Fatal("real native acknowledgement did not verify", err)
			}
			republished, err := native.Publish(ctx, owned, closed)
			if err != nil {
				t.Fatal("exact native published-marker replay", err)
			}
			replayBound, err := verifier.Publication(ctx, owned, closed, republished)
			if err != nil || !reflect.DeepEqual(bound, replayBound) {
				t.Fatal("native publication replay changed original cut", err)
			}
			attribution := VelocityPublicationAuditInput{CommandID: command, CorrelationID: command, WorkerActorID: identity.SubjectID(command), PolicyID: string(command)}
			audit, err := primary.PreparePublicationAudit(ctx, lease, owned, cut, closed, publication, attribution)
			if err != nil {
				t.Fatal(err)
			}
			original, err := primary.PreparePublicationLifecycle(ctx, audit, writer)
			if err != nil {
				t.Fatal(err)
			}
			if err := primary.ConfirmPublicationLifecycle(ctx, original); err != nil {
				t.Fatal("native primary lifecycle confirmation", err)
			}
			confirmation, err := primary.OwnedConfirmation(ctx, lease, owned, cut, closed, publication)
			if err != nil {
				t.Fatal("actual primary confirmation export", err)
			}
			if ack, err := native.Confirm(ctx, owned, closed, publication, confirmation); err != nil || ack == (risk.VelocityNativeConfirmation{}) {
				t.Fatal("actual TLS published-to-confirmed acknowledgement", err)
			}
			var raw []byte
			var confirmed time.Time
			var revision, state string
			var healthy, activated *time.Time
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$1`, tenant).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT publication_confirmed_at,lifecycle_revision::text,state,healthy_at,activated_at FROM risk_store.velocity_epochs WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, tenant, journal.state.namespace, epoch[:]).Scan(&confirmed, &revision, &state, &healthy, &activated); err != nil {
				t.Fatal(err)
			}
			envelope, err := identity.ParseLifecycleEnvelopeV1(raw)
			if err != nil {
				t.Fatal(err)
			}
			record := envelope.Record()
			if record.EventID != original.EventID() || record.CommandID != command || record.TenantID != identity.TenantID(command) || record.AggregateID != identity.SubjectID(base64.RawURLEncoding.EncodeToString(epoch[:])) || record.Schema != identity.LifecycleRiskEpochPublishedV1 || record.AggregateVersion != 1 || record.EpochPublished.BeforeVersion != 0 || record.OccurredAtMicroseconds != confirmed.UnixMicro() || revision != "1" || state != "replaying" || healthy != nil || activated != nil {
				t.Fatal("real acknowledgement changed lifecycle binding or granted healthy admission")
			}
			before := primaryState()
			if err := primary.ConfirmPublicationLifecycle(ctx, original); err != nil || before != primaryState() {
				t.Fatal("original lifecycle replay changed confirmation time or revision", err)
			}
			if ack, err := native.Confirm(ctx, owned, closed, publication, confirmation); err != nil || ack == (risk.VelocityNativeConfirmation{}) {
				t.Fatal("exact native confirmation replay failed", err)
			}
			fresh, err := primary.PreparePublicationLifecycle(ctx, audit, writer)
			if err != nil {
				t.Fatal(err)
			}
			if err := primary.ConfirmPublicationLifecycle(ctx, fresh); err == nil || before != primaryState() {
				t.Fatal("fresh event replaced original native confirmation")
			}
			if mode == "stale-original-custody" {
				if _, err := primary.Renew(ctx, lease); err != nil {
					t.Fatal(err)
				}
				before = primaryState()
				if ack, err := native.Confirm(ctx, owned, closed, publication, confirmation); err == nil || ack != (risk.VelocityNativeConfirmation{}) {
					t.Fatal("superseded primary custody retained native confirmation")
				}
				if err := primary.ConfirmPublicationLifecycle(ctx, original); err == nil || before != primaryState() {
					t.Fatal("superseded original intent rewrote native primary state")
				}
			}
			var retained []byte
			var outboxCount, auditCount, bindingCount int
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$1`, tenant).Scan(&retained); err != nil || !bytes.Equal(raw, retained) {
				t.Fatal("original canonical outbox bytes changed", err)
			}
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$1),(SELECT count(*) FROM audit.records WHERE record_id=$2),(SELECT count(*) FROM public.identity_outbox_bindings WHERE canonical_event_id=$3)`, tenant, audit.EventID(), string(original.EventID())).Scan(&outboxCount, &auditCount, &bindingCount); err != nil || outboxCount != 1 || auditCount != 1 || bindingCount != 1 {
				t.Fatal("original replay duplicated native canonical event or audit", err)
			}
		})
	}
}
