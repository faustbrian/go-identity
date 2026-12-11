//go:build integration

package postgres

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// Invoke only in the native admission fixture's isolated pending-status mode,
// after its committed recovery and persisted admission invariants. This shares
// that real admission, journal and restarted service; it does not bootstrap one.
func proveUserAnonymizePendingStatus(t *testing.T, ctx context.Context, pool *database.Pool,
	service *UserAnonymizeService[struct{}], binding identity.CommandBinding, caller authorization.DecisionContext,
	result identity.CommandResult, contracts map[string]StatusConsumerContract, setAllow func(bool),
) {
	t.Helper()
	admission := result.UserAnonymize
	if admission == nil || !admission.LegalHold || result.Binding != binding {
		t.Fatal("status fixture requires the original held native admission")
	}
	scope := UserAnonymizeCascadeScope{TenantID: binding.TenantID, UserID: binding.UserID,
		CascadeID: admission.CascadeID, Generation: admission.Generation}
	generation := strconv.FormatUint(scope.Generation, 10)

	steps, err := (UserAnonymizeSessionApplicationMigrationSource{Version: 17}).Load(ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load the existing owner application history prerequisite", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	if _, err := tx.Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install the existing owner application history", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	var requested, deadline time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT requested_at,deadline FROM identity.user_anonymize_cascades
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric`,
		string(scope.TenantID), string(scope.CascadeID), generation).Scan(&requested, &deadline); err != nil {
		t.Fatal("read the real admission's ordinary deadline", err)
	}
	if deadline.Sub(requested) != time.Hour {
		t.Fatal("status fixture requires the native one-hour admission deadline")
	}
	var initialApplications int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric`,
		string(scope.TenantID), string(scope.CascadeID), generation).Scan(&initialApplications); err != nil || initialApplications != 0 {
		t.Fatal("the native pending status fixture must begin without any owner applications", err)
	}

	readStatus := func(held bool, holdVersion uint64, breached bool, appliedAt *time.Time) {
		t.Helper()
		var before, after time.Time
		if err := pool.Raw().QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&before); err != nil {
			t.Fatal("bound status with the primary PostgreSQL clock", err)
		}
		got, err := service.Status(ctx, binding, caller)
		if err != nil {
			t.Fatal("current administrator reads admitted pending status", err)
		}
		if err := pool.Raw().QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&after); err != nil {
			t.Fatal("bound status observation with the primary PostgreSQL clock", err)
		}
		if got.CascadeID != admission.CascadeID || got.Generation != admission.Generation ||
			got.ManifestVersion != admission.ManifestVersion || got.RetentionPolicyVersion != admission.RetentionPolicyVersion ||
			got.State != identity.RevocationPending || got.LegalHold != held || got.LegalHoldVersion != holdVersion {
			t.Fatal("status substituted the admission or current hold, or invented a terminal state")
		}
		if got.ObservedAt.Location() != time.UTC || got.Deadline.Location() != time.UTC ||
			got.ObservedAt.Before(before) || got.ObservedAt.After(after) || !got.Deadline.Equal(deadline) ||
			got.DeadlineBreached != breached || got.DeadlineBreached != !got.ObservedAt.Before(got.Deadline) {
			t.Fatal("status did not report the primary PostgreSQL observation and deadline")
		}
		ids := identity.UserAnonymizeConsumers()
		if len(got.Consumers) != 28 || len(ids) != 28 {
			t.Fatal("status truncated the frozen 28-owner manifest")
		}
		applications := 0
		for i, consumer := range got.Consumers {
			if consumer.ID != ids[i] || consumer.ContractVersion != contracts[ids[i]].Version {
				t.Fatal("status changed the frozen consumer order or contract version")
			}
			if consumer.OwnerAppliedAt != nil {
				applications++
				if appliedAt == nil || consumer.ID != userAnonymizeAppliedSessionConsumer ||
					!consumer.OwnerAppliedAt.Equal(*appliedAt) || consumer.OwnerAppliedAt.Location() != time.UTC {
					t.Fatal("status attributed another owner's application or changed its PostgreSQL instant")
				}
			}
		}
		wantApplications := 0
		if appliedAt != nil {
			wantApplications = 1
		}
		if applications != wantApplications {
			t.Fatal("status did not retain exactly the recorded owner applications")
		}
		if recovered, err := service.Recover(ctx, binding, caller); err != nil || !reflect.DeepEqual(recovered, result) {
			t.Fatal("status changed the original immutable pending receipt", err)
		}
	}
	readStatus(true, admission.LegalHoldVersion, false, nil)

	// This is canonical synthetic consumer evidence at the existing trusted
	// test source boundary. Apply records only the identity-owner journal; this
	// fixture does not run session cleanup or claim any consumer mutation.
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_applied_session_source(
 tenant_id text NOT NULL,user_id text NOT NULL,cascade_id text NOT NULL,generation numeric NOT NULL,consumer_id text NOT NULL,wire bytea NOT NULL,
 PRIMARY KEY(tenant_id,user_id,cascade_id,generation,consumer_id))`); err != nil {
		t.Fatal("install the existing test completion source boundary", err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x5E})
	if err != nil {
		t.Fatal(err)
	}
	var occurredAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&occurredAt); err != nil {
		t.Fatal(err)
	}
	contract := contracts[userAnonymizeAppliedSessionConsumer]
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: userAnonymizeAppliedSessionConsumer,
		ContractVersion: contract.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: lifecycleEventID(binding.CommandID, 0), EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: occurredAt.UnixMicro(),
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_applied_session_source
 VALUES($1,$2,$3,$4::text::numeric,$5,$6)`, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), generation,
		userAnonymizeAppliedSessionConsumer, wire); err != nil {
		t.Fatal("persist canonical synthetic session completion evidence", err)
	}
	owner, err := NewUserAnonymizeSessionApplication(pool, UserAnonymizeSessionApplicationConfig{
		ConsumerContract: contract, RetentionPolicyVersion: admission.RetentionPolicyVersion,
		MaximumDuration: 4 * time.Second, Completion: testUserAnonymizeNativeSessionSource{key: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	applied, err := owner.Apply(ctx, scope)
	if err != nil || applied.AppliedAt.IsZero() || applied.AcknowledgementDigest != ack.Record().Digest || applied.EvidenceKeyVersion != 5 {
		t.Fatal("record only the exact legitimate session-owner journal application", err)
	}
	readStatus(true, admission.LegalHoldVersion, false, &applied.AppliedAt)

	// The native hold semantics advance the hold version on release, but only
	// placement advances privacy. The original held admission remains immutable.
	tag, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold AND legal_hold_version=$3::text::numeric AND privacy_epoch=$4::text::numeric`,
		string(scope.TenantID), string(scope.UserID), strconv.FormatUint(admission.LegalHoldVersion, 10), strconv.FormatUint(admission.PrivacyEpoch, 10))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release the isolated fixture's current hold exactly once without advancing privacy", err)
	}
	readStatus(false, admission.LegalHoldVersion+1, false, &applied.AppliedAt)

	// Simulate elapsed time only in this disposable fixture's cascade timestamps.
	// Preserve the admitted duration; do not rewrite the receipt, requested event,
	// actual owner application instant, or PostgreSQL clock.
	if err := pool.Raw().QueryRow(ctx, `UPDATE identity.user_anonymize_cascades
 SET requested_at=pg_catalog.statement_timestamp()-interval '2 hours',deadline=pg_catalog.statement_timestamp()-interval '1 hour'
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending'
 RETURNING deadline`, string(scope.TenantID), string(scope.CascadeID), generation).Scan(&deadline); err != nil {
		t.Fatal("simulate an exceeded ordinary deadline in the isolated pending fixture", err)
	}
	readStatus(false, admission.LegalHoldVersion+1, true, &applied.AppliedAt)

	var forbidden identity.ForbiddenError
	setAllow(false)
	got, err := service.Status(ctx, binding, caller)
	setAllow(true)
	if !errors.As(err, &forbidden) || !reflect.DeepEqual(got, UserAnonymizeStatus{}) {
		t.Fatal("changed current policy disclosed status instead of a zero result", err)
	}
	other := caller.Clone()
	other.Request.Subject.ID = "other-admin"
	if got, err := service.Status(ctx, binding, other); !errors.As(err, &forbidden) || !reflect.DeepEqual(got, UserAnonymizeStatus{}) {
		t.Fatal("another actor disclosed status instead of a zero result", err)
	}
	readStatus(false, admission.LegalHoldVersion+1, true, &applied.AppliedAt)

	var consumers, applications int
	var state, disposition string
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.user_anonymize_consumers WHERE tenant_id=$1 AND cascade_id=$3 AND generation=$4::text::numeric),
 (SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE tenant_id=$1 AND cascade_id=$3 AND generation=$4::text::numeric),
 c.state,u.privacy_disposition FROM identity.user_anonymize_cascades c
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(c.tenant_id,c.user_id)
 WHERE c.tenant_id=$1 AND c.user_id=$2 AND c.cascade_id=$3 AND c.generation=$4::text::numeric`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), generation).Scan(&consumers, &applications, &state, &disposition); err != nil ||
		consumers != 28 || applications != 1 || state != "pending" || disposition != "anonymization-pending" {
		t.Fatal("status, hold release and elapsed deadline must preserve one owner application and pending admission", err)
	}
	// An inconsistent frozen row is an unavailable snapshot, not an ordinary
	// missed application. Only this disposable terminal fixture is modified.
	tag, err = pool.Raw().Exec(ctx, `UPDATE identity.user_anonymize_consumers SET contract_fingerprint=decode(repeat('5a',32),'hex')
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND ordinal=0`,
		string(scope.TenantID), string(scope.CascadeID), generation)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("prepare one inconsistent frozen contract in the disposable fixture", err)
	}
	var unavailable identity.UnavailableError
	if got, err := service.Status(ctx, binding, caller); !errors.As(err, &unavailable) || !reflect.DeepEqual(got, UserAnonymizeStatus{}) {
		t.Fatal("an inconsistent manifest must not disclose partial native status", err)
	}
	if recovered, err := service.Recover(ctx, binding, caller); err != nil || !reflect.DeepEqual(recovered, result) {
		t.Fatal("unavailable status did not preserve the original receipt", err)
	}
}
