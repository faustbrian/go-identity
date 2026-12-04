//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizePendingNativeAccountAndGeneration(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	base := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: base, Version: 12}
	fence := UserAnonymizeFenceMigrationSource{Base: credentials, Version: 13, ValidationVersion: 14}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 15})
	spec := anonymizationProofIntent()
	const seed = `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,identifier_version,credential_version,legal_hold,legal_hold_version,status_expires_at)
 VALUES('test-tenant','target-user','active',3,5,7,17,19,true,9,NULL),
 ('test-tenant','banned-user','banned',3,5,7,17,19,false,9,now()+interval '1 day'),
 ('test-tenant','test-admin','active',1,1,1,1,1,false,1,NULL),
 ('other-tenant','target-user','active',3,5,7,17,19,true,9,NULL)`
	if _, err := pool.Raw().Exec(ctx, seed); err != nil {
		t.Fatal("seed actual target, actor and unrelated accounts", err)
	}
	snapshot, err := freezeUserAnonymizeConsumers(testUserAnonymizeContracts())
	if err != nil {
		t.Fatal(err)
	}
	spec.ConsumerManifestSHA256, err = UserAnonymizeConsumerManifestDigest(testUserAnonymizeContracts())
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		name         string
		edit         func(*identity.UserAnonymizeCommandSpec)
		commit, deny bool
	}{
		{name: "stale hold", edit: func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedLegalHoldVersion-- }, deny: true},
		{name: "other tenant user only", edit: func(s *identity.UserAnonymizeCommandSpec) { s.Binding.TenantID = "absent-tenant" }, deny: true},
		{name: "sibling rollback", edit: func(s *identity.UserAnonymizeCommandSpec) { s.Binding.UserID = "banned-user" }},
		{name: "held active account", commit: true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			candidate := spec
			if variant.edit != nil {
				variant.edit(&candidate)
			}
			command, err := identity.NewUserAnonymizeCommand(candidate)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			seedPendingAnonymizeCommand(t, ctx, tx, candidate.Binding)
			w := pendingAnonymizeFixtureWork(ctx, tx, command, candidate)
			pending, err := admitUserAnonymizePending(ctx, w, snapshot, time.Hour)
			if variant.deny {
				if !errors.As(err, new(identity.ForbiddenError)) || pending != (identity.UserAnonymizeReceipt{}) || w.state.lifecycle.record != nil || w.state.failed == nil {
					t.Fatal("ineligible target produced a receipt or event", err)
				}
				return
			}
			if err != nil || pending.Status != identity.RevocationPending || pending.LegalHold != variant.commit || pending.LegalHoldVersion != 9 ||
				pending.Generation != 1 || pending.UserVersion != 4 || pending.AuthorityVersion != 6 || pending.PrivacyEpoch != 8 {
				t.Fatal("native storage did not produce the exact pending outcome", err)
			}
			staged := w.state.lifecycle.record
			if staged == nil || staged.EventType != userAnonymizeRequestedEvent || staged.CascadeID != pending.CascadeID || staged.CascadeGeneration != 1 || staged.SubjectID != string(candidate.Binding.UserID) {
				t.Fatal("requested outbox event was not staged for the same target and generation")
			}
			var status, disposition, aggregate, authority, privacy, identifier, credential string
			var noExpiry, held bool
			if err := tx.QueryRow(ctx, `SELECT status,privacy_disposition,version::text,authority_version::text,privacy_epoch::text,
 identifier_version::text,credential_version::text,status_expires_at IS NULL,legal_hold FROM identity.users WHERE tenant_id=$1 AND user_id=$2`,
				string(candidate.Binding.TenantID), string(candidate.Binding.UserID)).Scan(&status, &disposition, &aggregate, &authority, &privacy, &identifier, &credential, &noExpiry, &held); err != nil {
				t.Fatal("read staged account state", err)
			}
			wantStatus := "banned"
			if variant.commit {
				wantStatus = "suspended"
			}
			if status != wantStatus || disposition != "anonymization-pending" || aggregate != "4" || authority != "6" || privacy != "8" || identifier != "18" || credential != "20" || !noExpiry || held != variant.commit {
				t.Fatal("account state did not deny authentication and advance only the protected target checkpoints")
			}
			var owners int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_cascades p
 JOIN identity.user_anonymize_consumers c USING(tenant_id,cascade_id,generation)
 WHERE p.tenant_id=$1 AND p.cascade_id=$2 AND p.user_id=$3 AND p.state='pending'
 AND p.trigger_event_id=$4 AND p.requested_at=$5 AND p.deadline=$6 AND p.manifest_fingerprint=$7`,
				string(candidate.Binding.TenantID), string(pending.CascadeID), string(candidate.Binding.UserID), staged.ID,
				staged.OccurredAt, staged.OccurredAt.Add(time.Hour), candidate.ConsumerManifestSHA256[:]).Scan(&owners); err != nil || owners != 28 {
				t.Fatal("pending snapshot disagrees with its event/command", err, owners)
			}
			if variant.commit {
				// Fixture-only closure of application SQL; full coordinated commit
				// must include proof, external fences, audit and the actual outbox.
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	var touched, remnant, owners int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.users WHERE privacy_disposition='anonymization-pending'),
 (SELECT count(*) FROM identity.user_anonymize_cascades),
 (SELECT count(*) FROM identity.user_anonymize_consumers)`).Scan(&touched, &remnant, &owners); err != nil || touched != 1 || remnant != 1 || owners != 28 {
		t.Fatal("aborted or unrelated scope retained effects", err, touched, remnant, owners)
	}
}

func pendingAnonymizeFixtureWork(ctx context.Context, tx pgx.Tx, command identity.Command, spec identity.UserAnonymizeCommandSpec) Work {
	return Work{state: &workState{ctx: ctx, tx: tx, binding: spec.Binding, generation: 1,
		lifecycle: &workLifecycle{plan: userAnonymizeLifecyclePlan(spec)},
		execution: &domainExecution{reservation: &reservationState{request: claimRequest{source: &command}}}}}
}

func seedPendingAnonymizeCommand(t *testing.T, ctx context.Context, tx pgx.Tx, b identity.CommandBinding) {
	t.Helper()
	key, err := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `WITH claimed AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('01','hex')) RETURNING command_id,tenant_id,purpose
) INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claimed`,
		key, string(b.TenantID), b.OperationID); err != nil {
		t.Fatal("seed original journal ownership inside the test transaction", err)
	}
}
