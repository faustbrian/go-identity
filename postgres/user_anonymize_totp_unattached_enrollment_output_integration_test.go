//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Uses the real existing audited terminalizer on the kernel-equivalent native
// retained-input fixture. The original owner is opaque, not production native
// TOTP cryptography; genuine producer/codec composition is separate Reference proof.
func TestTOTPUnattachedEnrollmentOutputNativeErasureAndReadableRetry(t *testing.T) {
	f, owner, receipt := settledTOTPUnattachedOutputFixture(t)
	selection := UserAnonymizeTOTPEnrollmentOutputSelection{Contract: f.selection.Contract, RetentionPolicyVersion: f.selection.RetentionPolicyVersion}
	before := preservedTOTPUnattachedOutput(t, f, f.pool.Raw())
	history, err := (UserAnonymizeTOTPUnattachedEnrollmentOutputMigrationSource{Version: 30, ValidationVersion: 31}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Holds must work before either optional migration or input inspection.
	held := f.begin(t)
	if _, err := held.Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	owner.calls = 0
	got, err := f.coordinator.StageUserAnonymizeTOTPUnattachedEnrollmentOutputErasure(f.ctx, held, f.scope, f.originals[0], selection, owner)
	if err != nil || got != UserAnonymizeTOTPUnattachedEnrollmentOutputHeld || owner.calls != 0 {
		t.Fatal("hold reached optional schema or sealed input", got, err)
	}
	if err := held.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, history[0].UpSQL()); err != nil {
		t.Fatal("expand unattached output marker", err)
	}
	probe := f.begin(t)
	got, err = f.coordinator.StageUserAnonymizeTOTPUnattachedEnrollmentOutputErasure(f.ctx, probe, f.scope, f.originals[0], selection, owner)
	if err == nil || got != 0 || owner.calls != 0 {
		t.Fatal("unvalidated schema granted output disposal or opened input", got, err)
	}
	if err := probe.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, history[1].UpSQL()); err != nil {
		t.Fatal("validate unattached output marker", err)
	}
	if preservedTOTPUnattachedOutput(t, f, f.pool.Raw()) != before {
		t.Fatal("schema changed original settlement or input custody")
	}
	stage := func(tx pgx.Tx) {
		t.Helper()
		got, err := f.coordinator.StageUserAnonymizeTOTPUnattachedEnrollmentOutputErasure(f.ctx, tx, f.scope, f.originals[0], selection, owner)
		if err != nil || got != UserAnonymizeTOTPUnattachedEnrollmentOutputStaged {
			t.Fatal("exact authenticated settled output was not disposed", got, err)
		}
		assertTOTPUnattachedOutputDisposed(t, f, tx)
		if preservedTOTPUnattachedOutput(t, f, tx) != before {
			t.Fatal("erasure changed declaration, original provenance/fence, audit, receipt or sealed input")
		}
		read, err := recoverTOTPUnattachedFixture(f, tx, owner)
		if err != nil || read.Held || !reflect.DeepEqual(read.Receipt, receipt) {
			t.Fatal("erased original lost exact credential-free noncommit readability", read, err)
		}
	}
	rolledBack := f.begin(t)
	stage(rolledBack)
	if err := rolledBack.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
	var output bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1`, key).Scan(&output); err != nil || !output {
		t.Fatal("caller rollback lost retained generated output", err)
	}
	for range 2 {
		tx := f.begin(t)
		stage(tx)
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if owner.applied != 0 || owner.generated != 0 || owner.restored != 0 || owner.recovered != 0 {
		t.Fatal("erasure or erased replay executed an original participant")
	}
	// The predecessor committed-enrollment exception must still work after the
	// new trigger adds its distinct unattached dependency-failure transition.
	legacy := f.begin(t)
	if got, err := StageUserAnonymizeTOTPEnrollmentOutputErasure(f.ctx, legacy, f.scope, f.foreign, selection); err != nil || got.Status != UserAnonymizeTOTPEnrollmentOutputStaged {
		t.Fatal("new predicate broke committed enrollment output erasure", got, err)
	}
}

func TestTOTPUnattachedEnrollmentOutputNativeRefusals(t *testing.T) {
	for _, variant := range []string{"pending-live", "pending-stale", "other-method", "owner-error", "foreign-owner", "foreign-user", "foreign-contract", "foreign-retention", "unmarked-absence"} {
		t.Run(variant, func(t *testing.T) {
			var f *totpAbortedDiscoveryFixture
			var owner *totpUnattachedRecoveryOwner
			if strings.HasPrefix(variant, "pending-") {
				f, owner, _ = newTOTPUnattachedEnrollmentFixture(t)
				if variant == "pending-stale" {
					staleTOTPUnattachedFixture(t, f)
				}
			} else {
				f, owner, _ = settledTOTPUnattachedOutputFixture(t)
			}
			installTOTPUnattachedOutputHistory(t, f.ctx, f.pool)
			selection := UserAnonymizeTOTPEnrollmentOutputSelection{Contract: f.selection.Contract, RetentionPolicyVersion: f.selection.RetentionPolicyVersion}
			scope := f.scope
			selected := RequestKeyPreparationContributor(owner)
			tx := f.begin(t)
			switch variant {
			case "other-method":
				owner.matched = false
			case "owner-error":
				owner.mode = "error"
			case "foreign-owner":
				selected = &totpUnattachedRecoveryOwner{}
			case "foreign-user":
				scope.UserID = "other"
			case "foreign-contract":
				selection.Contract.Version++
			case "foreign-retention":
				selection.RetentionPolicyVersion++
			case "unmarked-absence":
				key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
				if _, err := tx.Exec(f.ctx, `ALTER TABLE identity.commands DISABLE TRIGGER identity_command_preparation_immutable;
 UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL WHERE command_id=$1`, pgx.QueryExecModeSimpleProtocol, key); err != nil {
					t.Fatal(err)
				}
			}
			before := f.snapshot(t, tx)
			got, err := f.coordinator.StageUserAnonymizeTOTPUnattachedEnrollmentOutputErasure(f.ctx, tx, scope, f.originals[0], selection, selected)
			if err == nil || got != 0 || f.snapshot(t, tx) != before {
				t.Fatal("incompatible or pending custody acquired disposal or changed state", got, err)
			}
		})
	}
}

func TestTOTPUnattachedEnrollmentOutputNativeMigrationPreservesPriorProfiles(t *testing.T) {
	// Each fixture owns a real predecessor disposition and its installed guard.
	// The new migration must preserve that predicate, not reconstruct its branches.
	for _, profile := range []string{"step-up", "URI", "attached-denied"} {
		t.Run(profile, func(t *testing.T) {
			var ctx context.Context
			var pool *database.Pool
			var scope UserAnonymizeCascadeScope
			var key []byte
			var prior migrations.Source
			var denied *totpAbortedDiscoveryFixture
			switch profile {
			case "step-up":
				ctx, pool, scope, key = totpStepUpOutputMigrationDatabase(t)
				prior = UserAnonymizeTOTPStepUpOutputMigrationSource{Version: 24, ValidationVersion: 25}
			case "URI":
				ctx, pool, scope, key = totpURIOutputMigrationDatabase(t)
				prior = UserAnonymizeTOTPURIOutputMigrationSource{Version: 24, ValidationVersion: 25}
			case "attached-denied":
				denied = newTOTPAbortedEnrollmentDiscoveryFixture(t, 1, 0, nil)
				ctx, pool, scope = denied.ctx, denied.pool, denied.scope
				key, _ = base64.RawURLEncoding.DecodeString(string(denied.originals[0]))
			}
			if prior != nil {
				history, err := prior.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range history {
					if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
						t.Fatal(err)
					}
				}
			}
			readGuard := func() (string, string, uint32) {
				t.Helper()
				var definition, body string
				var node uint32
				if err := pool.Raw().QueryRow(ctx, `SELECT pg_get_triggerdef(t.oid),p.prosrc,c.relfilenode
 FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid JOIN pg_class c ON c.oid=t.tgrelid
 WHERE t.tgrelid='identity.commands'::regclass AND t.tgname='identity_command_preparation_immutable'`).Scan(&definition, &body, &node); err != nil {
					t.Fatal(err)
				}
				start := strings.Index(definition, " WHEN (")
				end := strings.LastIndex(definition, " EXECUTE FUNCTION")
				if start < 0 || end <= start {
					t.Fatal("selected predecessor guard has no bounded predicate")
				}
				return definition[start+6 : end], body, node
			}
			predicate, body, node := readGuard()
			installTOTPUnattachedOutputHistory(t, ctx, pool)
			current, currentBody, currentNode := readGuard()
			normalize := strings.NewReplacer("(", "", ")", "", " ", "", "\n", "")
			if !strings.Contains(normalize.Replace(current), normalize.Replace(predicate)) || body != currentBody || node != currentNode {
				t.Fatal("additive marker lost prior predicate/body or rewrote populated command heap")
			}
			selection := UserAnonymizeTOTPEnrollmentOutputSelection{Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackPreparation(tx)
			original := identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
			switch profile {
			case "step-up":
				got, err := StageUserAnonymizeTOTPStepUpOutputErasure(ctx, tx, scope, original, UserAnonymizeTOTPStepUpOutputSelection{Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion})
				if err != nil || got.Status != UserAnonymizeTOTPStepUpOutputStaged {
					t.Fatal("new predicate broke step-up disposal", got, err)
				}
			case "URI":
				got, err := StageUserAnonymizeTOTPURIOutputErasure(ctx, tx, scope, original, UserAnonymizeTOTPURIOutputSelection{Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion})
				if err != nil || got.Status != UserAnonymizeTOTPURIOutputStaged {
					t.Fatal("new predicate broke URI disposal", got, err)
				}
			case "attached-denied":
				got, err := denied.coordinator.StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure(ctx, tx, scope, original, selection, denied.owner)
				if err != nil || got != UserAnonymizeTOTPAbortedEnrollmentOutputStaged {
					t.Fatal("new predicate broke attached-denied disposal", got, err)
				}
			}
		})
	}
}

func settledTOTPUnattachedOutputFixture(t *testing.T) (*totpAbortedDiscoveryFixture, *totpUnattachedRecoveryOwner, identity.CommandResult) {
	t.Helper()
	f, owner, _ := newTOTPUnattachedEnrollmentFixture(t)
	staleTOTPUnattachedFixture(t, f)
	tx := f.begin(t)
	got, err := recoverTOTPUnattachedFixture(f, tx, owner)
	if err != nil || got.Receipt.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("settle actual original before output disposal", got, err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return f, owner, got.Receipt
}

func installTOTPUnattachedOutputHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	history, err := (UserAnonymizeTOTPUnattachedEnrollmentOutputMigrationSource{Version: 30, ValidationVersion: 31}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install new unattached output disposition", err)
		}
	}
}

func preservedTOTPUnattachedOutput(t *testing.T, f *totpAbortedDiscoveryFixture, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) string {
	t.Helper()
	var out string
	if err := q.QueryRow(f.ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
 'totp_unattached_enrollment_output_erased_cascade_id','totp_unattached_enrollment_output_erased_generation'] ORDER BY command_id) FROM identity.commands j),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY command_id) FROM identity.request_key_mappings m),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY event_id) FROM public.identity_test_audits a),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.totp_factors f),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id) FROM identity.user_anonymize_cascades c))::text`).Scan(&out); err != nil {
		t.Fatal("observe immutable original custody", err)
	}
	return out
}

func assertTOTPUnattachedOutputDisposed(t *testing.T, f *totpAbortedDiscoveryFixture, tx pgx.Tx) {
	t.Helper()
	key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
	var disposed bool
	if err := tx.QueryRow(f.ctx, `SELECT preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND totp_unattached_enrollment_output_erased_cascade_id=$2 AND totp_unattached_enrollment_output_erased_generation=$3::numeric
 AND preparation_started_generation=2 AND generation=4 AND state='aborted' AND terminal_class='dependency-failure'
 AND command_plan IS NULL AND preparation_declaration IS NOT NULL FROM identity.commands WHERE command_id=$1`, key, string(f.scope.CascadeID), f.scope.Generation).Scan(&disposed); err != nil || !disposed {
		t.Fatal("output pair/marker did not preserve original unattached settlement", err)
	}
}
