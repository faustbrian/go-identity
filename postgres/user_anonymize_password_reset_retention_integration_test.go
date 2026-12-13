//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"sync"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// These tests stop at the real claim/journal retention boundary. Opaque output
// stands for the native owner's encrypted preparation, not usable reset or
// session material; no restoration, attachment or proof consumption is invoked.
func TestUserAnonymizePasswordResetSubjectOutputRetention(t *testing.T) {
	ctx, pool := passwordResetRetentionDatabase(t)
	for _, purpose := range []string{
		"identity.password.reset-complete",
		"identity.phone.password-reset-complete",
		"identity.phone.password-reset-request",
	} {
		t.Run(purpose, func(t *testing.T) {
			for _, suspended := range []string{"target", "caller"} {
				t.Run("suspended-"+suspended, func(t *testing.T) {
					if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status='active'
 WHERE tenant_id='reset-retention' AND user_id IN ('target','caller')`); err != nil {
						t.Fatal("restore independent active subject and caller", err)
					}
					c, q, reservation, owner := reservePasswordResetRetention(t, ctx, pool, purpose)
					assertPasswordResetRetentionJournal(t, ctx, pool, q, nil)
					output := bytes.Repeat([]byte{0x5a}, 64)
					if tag, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status='suspended'
 WHERE tenant_id='reset-retention' AND user_id=$1 AND status='active'`, suspended); err != nil || tag.RowsAffected() != 1 {
						t.Fatal("suspend exact account after acknowledged generation start", err)
					}
					before := passwordResetRetentionCustody(t, ctx, pool, q)
					err := c.retainFeaturePreparation(ctx, q, reservation.journal, owner, output)
					if suspended == "target" {
						// Check storage first so the unfixed implementation fails on
						// the privacy defect, not merely a different error mapping.
						assertPasswordResetRetentionJournal(t, ctx, pool, q, nil)
						if err == nil {
							t.Fatal("suspended reset target accepted newly generated output")
						}
					} else {
						if err != nil {
							t.Fatal("different suspended caller prevented active-target retention", err)
						}
						assertPasswordResetRetentionJournal(t, ctx, pool, q, output)
					}
					if after := passwordResetRetentionCustody(t, ctx, pool, q); after != before {
						t.Fatal("retention changed immutable claim, subject, credential or replacement custody")
					}
				})
			}
		})
	}
}

func TestUserAnonymizePasswordResetRetentionSerializesSubjectSuspension(t *testing.T) {
	ctx, pool := passwordResetRetentionDatabase(t)
	c, q, reservation, owner := reservePasswordResetRetention(t, ctx, pool, "identity.phone.password-reset-request")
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
		t.Fatal("active subject could not reach retained-output commit boundary", err)
	case <-bounded.Done():
		t.Fatal("retention did not reach its bounded commit boundary", bounded.Err())
	}
	writer, err := pool.Raw().Begin(bounded)
	if err != nil {
		t.Fatal("begin competing exact-subject suspension", err)
	}
	writerPID := writer.Conn().PgConn().PID()
	suspended := make(chan error, 1)
	workers.Go(func() {
		defer rollbackPreparation(writer)
		tag, updateErr := writer.Exec(bounded, `UPDATE identity.users SET status='suspended'
 WHERE tenant_id='reset-retention' AND user_id='target' AND status='active'`)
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
			t.Fatal("observe native subject suspension lock dependency", err)
		}
		if blockedByRetention {
			break
		}
		select {
		case err := <-suspended:
			t.Fatal("subject suspension bypassed the retained native share lock", err)
		case <-ticker.C:
		case <-bounded.Done():
			t.Fatal("subject suspension never waited for the retention transaction", bounded.Err())
		}
	}
	// Retention owns the earlier ordering: its output may commit, then the
	// waiting status mutation suspends the same target without touching output.
	finishRetention()
	if err := <-retained; err != nil {
		t.Fatal("earlier retained-output transaction did not commit", err)
	}
	if err := <-suspended; err != nil {
		t.Fatal("waiting exact-subject suspension did not commit", err)
	}
	assertPasswordResetRetentionJournal(t, ctx, pool, q, output)
	var status string
	if err := pool.Raw().QueryRow(ctx, `SELECT status FROM identity.users
 WHERE tenant_id='reset-retention' AND user_id='target'`).Scan(&status); err != nil || status != "suspended" {
		t.Fatal("later suspension did not preserve its authoritative result", err)
	}
}

func passwordResetRetentionDatabase(t *testing.T) (context.Context, *database.Pool) {
	t.Helper()
	ctx, pool := lifecyclePositionDatabase(t)
	status := StatusMigrationSource{Base: MigrationSource{}, Version: 10}
	credentials := CredentialMigrationSource{Base: status, Version: 11}
	replacements := CredentialReplacementMigrationSource{Base: credentials, Version: 12}
	reset := CredentialResetMigrationSource{Base: replacements, Version: 13}
	preparation := PreparationMigrationSource{Base: reset, Version: 14}
	installUnlinkPreparationHistory(t, ctx, pool, AdmissionPreparationMigrationSource{Base: preparation, Version: 15})
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES
 ('reset-retention','target','active',1),('reset-retention','caller','active',1),
 ('reset-retention','unrelated','suspended',1),('other-tenant','target','active',1);
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 VALUES('reset-retention','target','password',1,'identity/password',7,true)`); err != nil {
		t.Fatal("install real target, distinct caller and isolation controls", err)
	}
	return ctx, pool
}

func reservePasswordResetRetention(t *testing.T, ctx context.Context, pool *database.Pool, purpose string) (*Coordinator, claimRequest, preparationReservation, [16]byte) {
	t.Helper()
	spec := passwordResetCodecSpec()
	if purpose == "identity.phone.password-reset-complete" {
		spec = phoneResetCodecSpec()
	} else if purpose == "identity.phone.password-reset-request" {
		_, request, _ := riskReservationFixture(t, &riskReservationProbe{})
		spec, _ = request.Feature()
	}
	spec.Binding.TenantID, spec.Binding.UserID = "reset-retention", "target"
	spec.Binding.ActorID, spec.Binding.RecordID = "caller", "password"
	var err error
	spec.Binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	var original identity.Command
	if purpose == "identity.phone.password-reset-request" {
		original = featureCodecCommand(t, spec)
	} else {
		proof, _ := passwordResetCodecProof(t, 1)
		secret, err := primitive.NewSecret([]byte("opaque original reset input"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(secret.Destroy)
		if purpose == "identity.phone.password-reset-complete" {
			phone, err := auth.NewOneTimeCode("123456")
			if err != nil {
				t.Fatal(err)
			}
			factor, err := auth.NewOneTimeCode("654321")
			if err != nil {
				t.Fatal(err)
			}
			original, err = identity.NewFeaturePhonePasswordResetInputCommand(spec, secret, proof, phone, factor)
		} else {
			original, err = identity.NewFeaturePasswordResetInputCommand(spec, secret, proof)
		}
		if err != nil {
			t.Fatal("construct exact native reset input custody", err)
		}
	}
	c, _, _ := coordinatorFixture(t)
	c.pool = pool
	q, err := prepareClaim(original, c.keys.retained[c.keys.current])
	if err != nil || q.source == nil || q.purpose != purpose {
		t.Fatal("freeze exact original reset claim", err)
	}
	bound, ok := commandFeature(*q.source)
	if !ok || bound.Binding != spec.Binding || bound.Binding.UserID == identity.UserID(bound.Binding.ActorID) || bound.Binding.AnonymousFlowID != "" {
		t.Fatal("original reset claim lost distinct subject and caller")
	}
	owner := [16]byte{0x71}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackPreparation(tx)
	disposition, err := lockCommandClaim(ctx, tx, q, c.keys)
	if err != nil || disposition != claimNew {
		t.Fatal("reserve immutable original reset claim", err)
	}
	reservation, err := reservePreparationJournal(ctx, tx, q, disposition, owner, time.Minute, 2)
	if err != nil || !reservation.generate || reservation.journal.disposition != journalOwned || reservation.journal.generation != 1 {
		t.Fatal("reserve native pending reset journal", err)
	}
	if err := startJournalPreparation(ctx, tx, q, reservation.journal, owner); err != nil {
		t.Fatal("mark original generation before output retention", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("acknowledge original reset preparation start", err)
	}
	return c, q, reservation, owner
}

func assertPasswordResetRetentionJournal(t *testing.T, ctx context.Context, pool *database.Pool, q claimRequest, output []byte) {
	t.Helper()
	key, err := base64.RawURLEncoding.DecodeString(string(q.commandID))
	if err != nil {
		t.Fatal(err)
	}
	var state, generation, started string
	var outputGeneration *string
	var profile int16
	var ciphertext, plan, result []byte
	var terminal bool
	if err := pool.Raw().QueryRow(ctx, `SELECT state,generation::text,preparation_started_generation::text,
 preparation_profile,preparation_ciphertext,preparation_ciphertext_generation::text,command_plan,result,terminal_at IS NOT NULL
 FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(q.tenant), q.purpose, key).
		Scan(&state, &generation, &started, &profile, &ciphertext, &outputGeneration, &plan, &result, &terminal); err != nil {
		t.Fatal("read original reset preparation custody", err)
	}
	if state != "pending" || generation != "1" || started != "1" || profile != 2 || plan != nil || result != nil || terminal {
		t.Fatal("retention changed the original pending generation or attached command effects")
	}
	if !bytes.Equal(ciphertext, output) {
		t.Fatal("reset output retention violated exact target status or original ciphertext")
	}
	if output == nil && outputGeneration != nil || output != nil && (outputGeneration == nil || *outputGeneration != "1") {
		t.Fatal("reset ciphertext lost its exact original generation provenance")
	}
}

func passwordResetRetentionCustody(t *testing.T, ctx context.Context, pool *database.Pool, q claimRequest) string {
	t.Helper()
	key, err := base64.RawURLEncoding.DecodeString(string(q.commandID))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot string
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'claim',(SELECT to_jsonb(c) FROM identity.identity_command_id_claims c WHERE command_id=$1),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'credentials',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,user_id,credential_id) FROM identity.credential_references c),
 'replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity.credential_replacements r))::text`, key).Scan(&snapshot); err != nil {
		t.Fatal("snapshot immutable reset claim and native authority custody", err)
	}
	return snapshot
}
