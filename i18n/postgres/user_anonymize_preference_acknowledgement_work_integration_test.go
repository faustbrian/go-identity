//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestReadUserAnonymizePreferenceCompletionBorrowsNativeOwnerTransaction(t *testing.T) {
	for _, applicable := range []bool{true, false} {
		name := "applied-checkpoint-four"
		if !applicable {
			name = "not-applicable-checkpoint-one"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			pool, config, credentials := preferenceFixture(t, ctx)
			store, err := NewPreferenceStore(pool, config, credentials)
			if err != nil {
				t.Fatal(err)
			}
			key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
			var original identity.CommandID
			for index, locale := range []string{"fi", "en", "fi"} {
				command, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				if index == 0 {
					original = command
				}
				if _, err := store.SetPreference(ctx, i18n.PreferenceCommand{Key: key, ExpectedVersion: uint64(index), Locale: locale, ConsentNoticeVersion: 7, CommandID: command}); err != nil {
					t.Fatal("retain genuine native preference history", err)
				}
			}
			if !applicable {
				key.SubjectID = "no-preference"
				preferenceExec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('locale-tenant','no-preference','active',1)`)
			}
			workerConfig := preferenceAnonymizationConfig(t)
			scope := preferenceAnonymizationAdmission(t, ctx, pool, key, original, workerConfig)
			installPreferenceAnonymization(t, ctx, pool)
			worker, err := NewUserAnonymizePreferenceContributor(pool, workerConfig)
			if err != nil {
				t.Fatal(err)
			}
			preferenceExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='locale-tenant' AND user_id='`+string(key.SubjectID)+`'`)
			first, err := worker.Contribute(ctx, scope, 8)
			if err != nil || !first.Acknowledgement.Valid() {
				t.Fatal("commit the real native preference completion", err)
			}
			wantStatus, wantCheckpoint := identity.LifecycleAcknowledgementApplied, uint64(4)
			if !applicable {
				wantStatus, wantCheckpoint = identity.LifecycleAcknowledgementNotApplicable, 1
			}
			if first.Acknowledgement.Record().Status != wantStatus || first.Acknowledgement.Record().CheckpointVersion != wantCheckpoint {
				t.Fatal("fixture did not retain the intended native applicability and checkpoint")
			}
			rotatedKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(6, [32]byte{6})
			if err != nil {
				t.Fatal(err)
			}
			workerConfig.CurrentKeyVersion = 6
			workerConfig.RetainedKeys[6] = rotatedKey
			restarted, err := NewUserAnonymizePreferenceContributor(pool, workerConfig)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, restarted.selection); err != nil {
				t.Fatal("owner must hold the original pending admission lock on the same primary", err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('locale-tenant','borrowed-rollback-probe','active',1)`); err != nil {
				t.Fatal("stage caller-owned rollback probe", err)
			}
			ack, err := restarted.ReadUserAnonymizePreferenceCompletion(ctx, tx, scope)
			if err != nil || !ack.Valid() || ack.Record() != first.Acknowledgement.Record() {
				t.Fatal("borrowed owner read must recover the exact original retained-key acknowledgement", err)
			}
			for _, kind := range []string{"foreign-tenant", "foreign-user", "foreign-cascade", "foreign-generation"} {
				wrong := scope
				switch kind {
				case "foreign-tenant":
					wrong.TenantID = "another-tenant"
				case "foreign-user":
					wrong.UserID = "another-user"
				case "foreign-cascade":
					wrong.CascadeID = "AwMDAwMDAwMDAwMDAwMDAw"
				case "foreign-generation":
					wrong.Generation++
				}
				if ack, err := restarted.ReadUserAnonymizePreferenceCompletion(ctx, tx, wrong); !errors.Is(err, ErrPreferenceAnonymizationCheckpointAbsent) || ack.Valid() {
					t.Fatal("borrowed completion crossed its original scope", kind, err)
				}
			}
			var stillOpen int
			if err := tx.QueryRow(ctx, `SELECT 1`).Scan(&stillOpen); err != nil || stillOpen != 1 {
				t.Fatal("borrowed read consumed the caller's transaction", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal("caller must still own rollback after all borrowed reads", err)
			}
			var probePresent bool
			if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.users WHERE tenant_id='locale-tenant' AND user_id='borrowed-rollback-probe')`).Scan(&probePresent); err != nil || probePresent {
				t.Fatal("borrowed read committed caller-owned work", err)
			}
		})
	}
}
