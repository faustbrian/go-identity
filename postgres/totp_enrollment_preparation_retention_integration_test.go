//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Opaque bytes represent native encrypted preparation at the real retention
// owner. This fixture neither generates credentials nor applies a factor.
func TestTOTPEnrollmentPreparationRetentionRequiresActiveSubject(t *testing.T) {
	for _, suspended := range []bool{false, true} {
		name := "active-self"
		if suspended {
			name = "anonymization-admitted"
		}
		t.Run(name, func(t *testing.T) {
			ctx, pool, c, q, reservation, owner := totpEnrollmentRetentionFixture(t)
			if suspended {
				if tag, err := pool.Raw().Exec(ctx, suspendTOTPEnrollmentSubjectSQL); err != nil || tag.RowsAffected() != 1 {
					t.Fatal("mark the exact subject suspended and anonymization-pending after generation start", err)
				}
			}
			before := totpEnrollmentRetentionCustody(t, ctx, pool, q)
			output := bytes.Repeat([]byte{0x5a}, 64)
			err := c.retainFeaturePreparation(ctx, q, reservation.journal, owner, output)
			if suspended {
				assertTOTPEnrollmentRetainedOutput(t, ctx, pool, q, nil)
				if err == nil {
					t.Fatal("inactive enrollment subject accepted new preparation")
				}
			} else {
				if err != nil {
					t.Fatal("active self enrollment could not retain its original preparation", err)
				}
				assertTOTPEnrollmentRetainedOutput(t, ctx, pool, q, output)
			}
			if after := totpEnrollmentRetentionCustody(t, ctx, pool, q); after != before {
				t.Fatal("retention changed original claim, journal, declaration or subject custody")
			}
		})
	}
}

func TestTOTPEnrollmentPreparationRetentionSerializesSubjectSuspension(t *testing.T) {
	ctx, pool, c, q, reservation, owner := totpEnrollmentRetentionFixture(t)
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	var workers sync.WaitGroup
	release := make(chan struct{})
	var releaseOnce sync.Once
	finishRetention := func() { releaseOnce.Do(func() { close(release) }) }
	defer func() {
		finishRetention()
		cancel()
		workers.Wait()
	}()
	retaining := make(chan uint32, 1)
	retained := make(chan error, 1)
	c.preparationCommit = func(call context.Context, tx pgx.Tx) error {
		retaining <- tx.Conn().PgConn().PID()
		select {
		case <-release:
			return tx.Commit(call)
		case <-call.Done():
			return call.Err()
		}
	}
	output := bytes.Repeat([]byte{0x6b}, 64)
	workers.Go(func() {
		retained <- c.retainFeaturePreparation(bounded, q, reservation.journal, owner, output)
	})
	var retentionPID uint32
	select {
	case retentionPID = <-retaining:
	case err := <-retained:
		t.Fatal("active subject could not reach retained-output commit", err)
	case <-bounded.Done():
		t.Fatal("retention did not reach its bounded commit", bounded.Err())
	}
	writer, err := pool.Raw().Begin(bounded)
	if err != nil {
		t.Fatal("begin exact-subject suspension", err)
	}
	writerPID := writer.Conn().PgConn().PID()
	suspended := make(chan error, 1)
	workers.Go(func() {
		defer rollbackPreparation(writer)
		tag, updateErr := writer.Exec(bounded, suspendTOTPEnrollmentSubjectSQL)
		if updateErr == nil && tag.RowsAffected() != 1 {
			updateErr = identity.ConflictError{}
		}
		if updateErr == nil {
			updateErr = writer.Commit(bounded)
		}
		suspended <- updateErr
	})
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blockedByRetention bool
		if err := pool.Raw().QueryRow(bounded, `SELECT $1::integer=ANY(pg_blocking_pids($2::integer))`, int64(retentionPID), int64(writerPID)).Scan(&blockedByRetention); err != nil {
			t.Fatal("observe the exact subject-lock dependency", err)
		}
		if blockedByRetention {
			break
		}
		select {
		case err := <-suspended:
			t.Fatal("subject suspension bypassed retention's share lock", err)
		case <-ticker.C:
		case <-bounded.Done():
			t.Fatal("subject suspension did not wait for retention", bounded.Err())
		}
	}
	finishRetention()
	if err := <-retained; err != nil {
		t.Fatal("earlier retained-output transaction did not commit", err)
	}
	if err := <-suspended; err != nil {
		t.Fatal("later subject suspension did not commit", err)
	}
	assertTOTPEnrollmentRetainedOutput(t, ctx, pool, q, output)
	var status, disposition string
	if err := pool.Raw().QueryRow(ctx, `SELECT status,privacy_disposition FROM identity.users
 WHERE tenant_id='totp-retention' AND user_id='subject'`).Scan(&status, &disposition); err != nil || status != "suspended" || disposition != "anonymization-pending" {
		t.Fatal("later suspension lost its authoritative result", err)
	}
}

const suspendTOTPEnrollmentSubjectSQL = `UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',
 version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id='totp-retention' AND user_id='subject' AND status='active' AND privacy_disposition='idle'`

func totpEnrollmentRetentionFixture(t *testing.T) (context.Context, *database.Pool, *Coordinator, claimRequest, preparationReservation, [16]byte) {
	t.Helper()
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	preparation := PreparationMigrationSource{Base: privacy, Version: 12}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 13}
	counters := CounterPreparationMigrationSource{Base: admission, Version: 14}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeFenceMigrationSource{Base: counters, Version: 15, ValidationVersion: 16})
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES
 ('totp-retention','subject','active',1),('totp-retention','unrelated','suspended',1),('other-tenant','subject','suspended',1)`); err != nil {
		t.Fatal("install active self subject and unrelated inactive controls", err)
	}
	spec := featureCodecSpec()
	spec.Operation = totpEnrollmentOutputOperation()
	spec.Binding.TenantID, spec.Binding.UserID, spec.Binding.ActorID = "totp-retention", "subject", "subject"
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	var err error
	spec.Binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	factor, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	spec.Binding.RecordID = string(factor)
	spec.Fields = []identity.FeatureField{{Name: "factor.method", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "totp"}}}
	original := featureCodecCommand(t, spec)
	c, _, plan := featurePlanFixture(t)
	c.pool = pool
	q, err := prepareClaim(original, c.keys.retained[c.keys.current])
	if err != nil || q.source == nil || q.feature == nil || *q.feature != totpEnrollmentOutputOperation() {
		t.Fatal("freeze exact native enrollment operation and typed method", err)
	}
	plan.Feature = &FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: spec.Operation}
	plan.Contributors[3] = plan.Feature.Contributor
	plan.Contributors = append(plan.Contributors, (&commandCounterProbe{}).Descriptor())
	plan.SubjectType = "factor"
	plan.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{3}}
	plan.Lifecycle = &LifecyclePlan{EventType: "factor.enrollment-created.v1", BeforeVersion: 0, AfterVersion: 1}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = spec.Operation.OperationID, "protected"
	declaration, err := encodeFeaturePlan(spec.Binding, claimFingerprint(c.keys.retained[c.keys.current], q.canonical), plan)
	if err != nil {
		t.Fatal("encode original native declaration", err)
	}
	owner := [16]byte{0x71}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackPreparation(tx)
	disposition, err := lockCommandClaim(ctx, tx, q, c.keys)
	if err != nil || disposition != claimNew {
		t.Fatal("reserve immutable original enrollment claim", err)
	}
	reservation, err := reservePreparationJournal(ctx, tx, q, disposition, owner, time.Minute, 4)
	if err != nil || !reservation.generate || reservation.journal.disposition != journalOwned || reservation.journal.generation != 1 {
		t.Fatal("reserve native pending enrollment journal", err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
	if _, err := tx.Exec(ctx, `UPDATE identity.commands SET preparation_declaration=$2 WHERE command_id=$1`, key, declaration); err != nil {
		t.Fatal("retain original counter preparation declaration", err)
	}
	if err := startJournalPreparation(ctx, tx, q, reservation.journal, owner); err != nil {
		t.Fatal("mark generation before retaining output", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("acknowledge original enrollment preparation start", err)
	}
	assertTOTPEnrollmentRetainedOutput(t, ctx, pool, q, nil)
	return ctx, pool, c, q, reservation, owner
}

func assertTOTPEnrollmentRetainedOutput(t *testing.T, ctx context.Context, pool *database.Pool, q claimRequest, expected []byte) {
	t.Helper()
	key, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
	var output []byte
	var generation *string
	if err := pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext,preparation_ciphertext_generation::text FROM identity.commands
 WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(q.tenant), q.purpose, key).Scan(&output, &generation); err != nil {
		t.Fatal("read original enrollment output", err)
	}
	if !bytes.Equal(output, expected) || expected == nil && generation != nil || expected != nil && (generation == nil || *generation != "1") {
		t.Fatal("enrollment output retention violated subject status or original generation")
	}
}

func totpEnrollmentRetentionCustody(t *testing.T, ctx context.Context, pool *database.Pool, q claimRequest) string {
	t.Helper()
	key, _ := base64.RawURLEncoding.DecodeString(string(q.commandID))
	var snapshot string
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT to_jsonb(k) FROM identity.identity_command_id_claims k WHERE command_id=$1),
 (SELECT to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation'] FROM identity.commands c WHERE command_id=$1),
 (SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u))::text`, key).Scan(&snapshot); err != nil {
		t.Fatal("snapshot original claim, journal and subject custody", err)
	}
	return snapshot
}
