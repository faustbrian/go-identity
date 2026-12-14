//go:build integration

package postgres

import (
	"encoding/base64"
	"errors"
	"reflect"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestTOTPUnattachedEnrollmentOutputDiscoveryNativeDispatchLifecycle(t *testing.T) {
	// This actual kernel settlement/erasure pipeline uses a lawful opaque native
	// owner, not production TOTP cryptography. Reference owns genuine codec proof.
	f, owner, _ := newTOTPUnattachedEnrollmentFixture(t)
	installTOTPUnattachedOutputHistory(t, f.ctx, f.pool)
	list := func(want bool) {
		t.Helper()
		tx := f.begin(t)
		before := f.snapshot(t, tx)
		got, err := f.coordinator.ListUserAnonymizeTOTPUnattachedEnrollmentOutputCandidates(f.ctx, tx, f.scope, f.selection, "", 16, owner)
		if err != nil || got.Held || got.More || got.NextAfter != "" || len(got.Originals) != 0 && !slices.Equal(got.Originals, f.originals) || (len(got.Originals) == 1) != want || f.snapshot(t, tx) != before {
			t.Fatal("native list changed custody or selected wrong retained original", got, err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	list(true)
	live := f.begin(t)
	got, err := recoverTOTPUnattachedFixture(f, live, owner)
	if err != nil || got.Receipt.Outcome != identity.CommitOutcomeInProgress {
		t.Fatal("discovery reset the original live lease or implied noncommit", got, err)
	}
	if err := live.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	staleTOTPUnattachedFixture(t, f)
	list(true)
	settle := f.begin(t)
	settled, err := recoverTOTPUnattachedFixture(f, settle, owner)
	if err != nil || settled.Receipt.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("separate exact settlement refused discovered original", settled, err)
	}
	if err := settle.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	list(true)
	erase := f.begin(t)
	selection := UserAnonymizeTOTPEnrollmentOutputSelection{Contract: f.selection.Contract, RetentionPolicyVersion: f.selection.RetentionPolicyVersion}
	status, err := f.coordinator.StageUserAnonymizeTOTPUnattachedEnrollmentOutputErasure(f.ctx, erase, f.scope, f.originals[0], selection, owner)
	if err != nil || status != UserAnonymizeTOTPUnattachedEnrollmentOutputStaged {
		t.Fatal("separate exact eraser refused settled discovery original", status, err)
	}
	if err := erase.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	owner.calls = 0
	list(false)
	list(false)
	if owner.calls != 2 {
		t.Fatal("disposed retry skipped authentication of original TOTP custody")
	}
	read := f.begin(t)
	receipt, err := recoverTOTPUnattachedFixture(f, read, owner)
	if err != nil || !reflect.DeepEqual(receipt.Receipt, settled.Receipt) || owner.applied != 0 || owner.generated != 0 || owner.restored != 0 || owner.recovered != 0 {
		t.Fatal("discovery recreated output or changed credential-free original recovery", receipt, err)
	}
}

func TestTOTPUnattachedEnrollmentOutputDiscoveryNativeSparsePages(t *testing.T) {
	// This is storage traversal, not an operator checkpoint. Pending candidates
	// must settle and erase before their page's progress can be retained.
	f := newTOTPUnattachedDiscoveryFixture(t, 19, 16, nil)
	tx := f.begin(t)
	before := f.snapshot(t, tx)
	first, err := listTOTPUnattachedDiscoveryFixture(f, tx, "", 16)
	if err != nil || len(first.Originals) != 0 || !first.More || first.NextAfter != f.originals[15] || len(f.owner.seen) != 0 {
		t.Fatal("mapping-only page was not bounded before local authentication", first, err)
	}
	second, err := listTOTPUnattachedDiscoveryFixture(f, tx, first.NextAfter, 2)
	if err != nil || !slices.Equal(second.Originals, f.originals[16:18]) || !second.More || second.NextAfter != f.originals[17] || !slices.Equal(f.owner.seen, f.originals[16:18]) {
		t.Fatal("digest-order cursor lost sparse candidates or authenticated lookahead", second, err)
	}
	last, err := listTOTPUnattachedDiscoveryFixture(f, tx, second.NextAfter, 2)
	if err != nil || !slices.Equal(last.Originals, f.originals[18:]) || last.More || last.NextAfter != "" {
		t.Fatal("sparse candidate tail did not terminate", last, err)
	}
	empty, err := listTOTPUnattachedDiscoveryFixture(f, tx, f.originals[18], 2)
	if err != nil || len(empty.Originals) != 0 || empty.More || empty.NextAfter != "" || f.snapshot(t, tx) != before {
		t.Fatal("empty tail or native page changed custody", empty, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	retry, err := listTOTPUnattachedDiscoveryFixture(f, f.begin(t), first.NextAfter, 2)
	if err != nil || !reflect.DeepEqual(retry, second) {
		t.Fatal("caller rollback changed trusted cursor replay", retry, err)
	}
}

func TestTOTPUnattachedEnrollmentOutputDiscoveryNativeAdmissionAndCursors(t *testing.T) {
	f := newTOTPUnattachedDiscoveryFixture(t, 1, 0, nil)
	for _, variant := range []string{"foreign-user", "foreign-tenant", "generation", "contract", "retention", "foreign-owner", "foreign-cursor", "missing-cursor"} {
		t.Run(variant, func(t *testing.T) {
			scope, selection, after := f.scope, f.selection, identity.CommandID("")
			owner := RequestKeyPreparationContributor(f.owner)
			switch variant {
			case "foreign-user":
				scope.UserID = "other"
			case "foreign-tenant":
				scope.TenantID = "other"
			case "generation":
				scope.Generation++
			case "contract":
				selection.Contract.Version++
			case "retention":
				selection.RetentionPolicyVersion++
			case "foreign-owner":
				owner = &totpAbortedEnrollmentOwner{}
			case "foreign-cursor":
				after = f.foreign
			case "missing-cursor":
				after = "AAAAAAAAAAAAAAAAAAAAAQ"
			}
			tx := f.begin(t)
			before := f.snapshot(t, tx)
			got, err := f.coordinator.ListUserAnonymizeTOTPUnattachedEnrollmentOutputCandidates(f.ctx, tx, scope, selection, after, 16, owner)
			assertTOTPUnattachedDiscoveryUnknown(t, got, err)
			if len(f.owner.seen) != 0 || f.snapshot(t, tx) != before {
				t.Fatal("invalid admission or foreign cursor inspected input or changed custody")
			}
		})
	}
}

func TestTOTPUnattachedEnrollmentOutputDiscoveryNativeHoldBeforeOptionalStorage(t *testing.T) {
	f, owner, _ := newTOTPUnattachedEnrollmentFixture(t)
	tx := f.begin(t)
	if _, err := tx.Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	before := f.snapshot(t, tx)
	got, err := f.coordinator.ListUserAnonymizeTOTPUnattachedEnrollmentOutputCandidates(f.ctx, tx, f.scope, f.selection, "AAAAAAAAAAAAAAAAAAAAAQ", 1, owner)
	if err != nil || !got.Held || len(got.Originals) != 0 || got.More || got.NextAfter != "" || owner.calls != 0 || f.snapshot(t, tx) != before {
		t.Fatal("hold reached optional schema, input or cursor resolution", got, err)
	}
	invalid, err := f.coordinator.ListUserAnonymizeTOTPUnattachedEnrollmentOutputCandidates(f.ctx, tx, f.scope, f.selection, "", 1, &totpUnattachedRecoveryOwner{})
	assertTOTPUnattachedDiscoveryUnknown(t, invalid, err)
}

func TestTOTPUnattachedEnrollmentOutputDiscoveryNativeNoOriginalLocks(t *testing.T) {
	f := newTOTPUnattachedDiscoveryFixture(t, 1, 0, nil)
	key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
	locked := f.begin(t)
	if _, err := locked.Exec(f.ctx, `SELECT command_id FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATE;
 SELECT command_id FROM identity.commands WHERE command_id=$1 FOR UPDATE;
 SELECT command_id FROM identity.request_key_mappings WHERE command_id=$1 FOR UPDATE`, pgx.QueryExecModeSimpleProtocol, key); err != nil {
		t.Fatal(err)
	}
	got, err := listTOTPUnattachedDiscoveryFixture(f, f.begin(t), "", 1)
	if err != nil || !slices.Equal(got.Originals, f.originals) || got.More || got.Held {
		t.Fatal("root-held discovery waited for or acquired original locks", got, err)
	}
}

func TestTOTPUnattachedEnrollmentOutputDiscoveryNativeCustodyPartitions(t *testing.T) {
	for _, mode := range []string{"attached", "different-user", "malformed-declaration", "different-method", "owner-error", "owner-panic", "never-started", "started-no-output", "claimed-no-journal"} {
		t.Run(mode, func(t *testing.T) {
			f := newTOTPUnattachedDiscoveryFixture(t, 2, 0, func(o *commandObservation, index int) {
				if index != 1 {
					return
				}
				switch mode {
				case "attached":
					o.plan = o.declaration
				case "different-user":
					binding, operation, err := decodeObservedScope(o.scope)
					if err != nil {
						t.Fatal(err)
					}
					binding.UserID, binding.ActorID = "other", "other"
					o.scope = commandSafeFields(binding, operation)
				case "malformed-declaration":
					o.declaration = []byte(`{}`)
				}
			})
			if mode == "different-method" || mode == "owner-error" || mode == "owner-panic" {
				f.owner.reject = f.originals[1]
				switch mode {
				case "different-method":
					f.owner.mode = "different-method"
				case "owner-panic":
					f.owner.mode = "panic"
				default:
					f.owner.mode = "error"
				}
			}
			tx := f.begin(t)
			key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[1]))
			switch mode {
			case "never-started", "started-no-output":
				// These are explicit retained-history alternatives, not an attempt
				// to run or regenerate an interrupted preparation.
				if _, err := tx.Exec(f.ctx, `ALTER TABLE identity.commands DISABLE TRIGGER identity_command_preparation_immutable`); err != nil {
					t.Fatal(err)
				}
				statement := `UPDATE identity.commands SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL WHERE command_id=$1`
				if mode == "never-started" {
					statement = `UPDATE identity.commands SET preparation_started_generation=NULL,preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL WHERE command_id=$1`
				}
				if _, err := tx.Exec(f.ctx, statement, key); err != nil {
					t.Fatal(err)
				}
			case "claimed-no-journal":
				if _, err := tx.Exec(f.ctx, `DELETE FROM identity.commands WHERE command_id=$1`, key); err != nil {
					t.Fatal("retain an incoherent claimed-without-journal snapshot", err)
				}
			}
			before := f.snapshot(t, tx)
			got, err := listTOTPUnattachedDiscoveryFixture(f, tx, "", 16)
			if mode == "attached" || mode == "never-started" {
				if err != nil || !slices.Equal(got.Originals, f.originals[:1]) || got.More || got.Held || !slices.Equal(f.owner.seen, f.originals[:1]) {
					t.Fatal("outside retained-unattached profile entered candidates or input authentication", got, err)
				}
			} else {
				assertTOTPUnattachedDiscoveryUnknown(t, got, err)
			}
			if f.snapshot(t, tx) != before {
				t.Fatal("observation changed original history")
			}
		})
	}
}

func TestTOTPUnattachedEnrollmentOutputDiscoveryNativeProvenanceConstraint(t *testing.T) {
	f := newTOTPUnattachedDiscoveryFixture(t, 1, 0, nil)
	tx := f.begin(t)
	before := f.snapshot(t, tx)
	invalid, err := tx.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The installed shape forbids mismatched provenance even without the
	// immutable-update trigger. Do not invent an impossible discovery snapshot.
	if _, err := invalid.Exec(f.ctx, `ALTER TABLE identity.commands DISABLE TRIGGER identity_command_preparation_immutable`); err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
	_, err = invalid.Exec(f.ctx, `UPDATE identity.commands SET preparation_ciphertext_generation=3 WHERE command_id=$1`, key)
	var constraint *pgconn.PgError
	if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "identity_preparation_shape" {
		t.Fatal("installed preparation shape admitted mismatched output provenance", err)
	}
	if err := invalid.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	got, err := listTOTPUnattachedDiscoveryFixture(f, tx, "", 1)
	if err != nil || !slices.Equal(got.Originals, f.originals) || got.More || got.Held || f.snapshot(t, tx) != before {
		t.Fatal("refused provenance mutation changed the valid original", got, err)
	}
}

func newTOTPUnattachedDiscoveryFixture(t *testing.T, count, skipped int, change func(*commandObservation, int)) *totpAbortedDiscoveryFixture {
	t.Helper()
	f := newTOTPAbortedEnrollmentDiscoveryFixture(t, count, skipped, func(o *commandObservation, index int) {
		o.state, o.class, o.resultVersion, o.result, o.plan = new("pending"), nil, nil, nil, nil
		if change != nil {
			change(o, index)
		}
	})
	installTOTPUnattachedOutputHistory(t, f.ctx, f.pool)
	return f
}

func listTOTPUnattachedDiscoveryFixture(f *totpAbortedDiscoveryFixture, tx pgx.Tx, after identity.CommandID, limit int) (UserAnonymizeTOTPUnattachedEnrollmentOutputCandidates, error) {
	return f.coordinator.ListUserAnonymizeTOTPUnattachedEnrollmentOutputCandidates(f.ctx, tx, f.scope, f.selection, after, limit, f.owner)
}

func assertTOTPUnattachedDiscoveryUnknown(t *testing.T, got UserAnonymizeTOTPUnattachedEnrollmentOutputCandidates, err error) {
	t.Helper()
	if err == nil || len(got.Originals) != 0 || got.NextAfter != "" || got.More || got.Held {
		t.Fatal("ambiguous original custody disclosed a partial page", got, err)
	}
}
