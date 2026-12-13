//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// Kernel-only benign storage fixture. The native MFA owner and Reference own
// actual input authentication, protected execution and atomic failure auditing.
func TestTOTPAbortedEnrollmentOutputNativeTransaction(t *testing.T) {
	ctx, pool, scope, committed, _ := totpEnrollmentOutputDatabase(t)
	history, err := (UserAnonymizeTOTPEnrollmentOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	original, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	_, command, o := totpAbortedEnrollmentObservationFor(t, "totp", scope, original)
	spec, _ := command.Feature()
	c, owner, mapping := totpAbortedEnrollmentMapping(t, spec.Binding)
	key, _ := base64.RawURLEncoding.DecodeString(string(original))
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.mfa.enable',$3,1,$4);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$2,'identity.mfa.enable','aborted',3,3,$1,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp(),
 1,'denied',$5,clock_timestamp(),$6,4,2,2,decode(repeat('5a',64),'hex'),$6);
INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES($7,$8);
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 VALUES($7,$2,$9,'user','POST','identity.mfa.enable',decode(repeat('04',32),'hex'),$1,$10,1,$11,$12,$13)`,
		pgx.QueryExecModeSimpleProtocol, key, string(scope.TenantID), o.fingerprint, o.scope, o.result, o.plan,
		c.requestKeys.Namespace, mapping[5], mapping[0], mapping[2], mapping[1], mapping[4], mapping[6]); err != nil {
		t.Fatal("retain exact denied journal and independent sealed-input mapping", err)
	}
	selection := UserAnonymizeTOTPEnrollmentOutputSelection{Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7}
	type observation struct{ output, input, receipt, plan, claim, noFactor, marked bool }
	read := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) observation {
		t.Helper()
		var got observation
		if err := q.QueryRow(ctx, `SELECT j.preparation_ciphertext IS NOT NULL,
 m.request_preparation_ciphertext=$2 AND to_jsonb(m)->>'request_preparation_erased_by' IS NULL,
 j.state='aborted' AND j.terminal_class='denied' AND j.result_version=1 AND j.result=$3 AND j.terminal_at IS NOT NULL,
 j.command_plan=$4 AND j.preparation_declaration=$4 AND j.preparation_started_generation=2 AND j.generation=3,
 k.safe_fields=$5 AND k.fingerprint=$6 AND k.fingerprint_key_version=1 AND NOT k.retired,
 NOT EXISTS(SELECT 1 FROM identity_mfa.totp_factors f WHERE f.created_command_id=j.command_id),
 coalesce(to_jsonb(j)->>'totp_aborted_enrollment_output_erased_cascade_id'=$7
 AND to_jsonb(j)->>'totp_aborted_enrollment_output_erased_generation'='1',false)
 FROM identity.commands j JOIN identity.identity_command_id_claims k USING(command_id)
 JOIN identity.request_key_mappings m USING(command_id) WHERE j.command_id=$1`,
			key, mapping[6], o.result, o.plan, o.scope, o.fingerprint, string(scope.CascadeID)).Scan(
			&got.output, &got.input, &got.receipt, &got.plan, &got.claim, &got.noFactor, &got.marked); err != nil {
			t.Fatal("observe original disposition booleans", err)
		}
		return got
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	stage := func(tx pgx.Tx) (UserAnonymizeTOTPAbortedEnrollmentOutputStatus, error) {
		return c.StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure(ctx, tx, scope, original, selection, owner)
	}
	newHistory, err := (UserAnonymizeTOTPAbortedEnrollmentOutputMigrationSource{Version: 22, ValidationVersion: 23}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, newHistory[0].UpSQL()); err != nil {
		t.Fatal("expand additive denied-output history", err)
	}
	probe := begin()
	if got, err := stage(probe); got != 0 || err == nil || owner.calls != 0 {
		t.Fatal("unvalidated schema reached sealed input", got, err)
	}
	if err := probe.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, newHistory[1].UpSQL()); err != nil {
		t.Fatal(err)
	}
	baseline := observation{output: true, input: true, receipt: true, plan: true, claim: true, noFactor: true}
	if got := read(pool.Raw()); got != baseline {
		t.Fatal("migration changed original custody", got)
	}

	t.Run("current-hold", func(t *testing.T) {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
			t.Fatal(err)
		}
		tx := begin()
		if got, err := stage(tx); err != nil || got != UserAnonymizeTOTPAbortedEnrollmentOutputHeld || owner.calls != 0 {
			t.Fatal("hold did not precede input inspection", got, err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if got := read(pool.Raw()); got != baseline {
			t.Fatal("hold changed original custody", got)
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=3 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("wrong-method", func(t *testing.T) {
		owner.matched = false
		defer func() { owner.matched = true }()
		tx := begin()
		if got, err := stage(tx); got != 0 || err == nil {
			t.Fatal("non-TOTP input acquired output disposal", got, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if got := read(pool.Raw()); got != baseline {
			t.Fatal("rejected input changed custody", got)
		}
	})
	t.Run("frozen-contract", func(t *testing.T) {
		foreign := selection
		foreign.Contract.Fingerprint[0]++
		tx := begin()
		if got, err := c.StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure(ctx, tx, scope, original, foreign, owner); got != 0 || err == nil {
			t.Fatal("changed frozen contract acquired custody", got, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if got := read(pool.Raw()); got != baseline {
			t.Fatal("changed contract changed custody", got)
		}
	})
	t.Run("nonterminal", func(t *testing.T) {
		pendingID, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		_, _, pending := totpAbortedEnrollmentObservationFor(t, "totp", scope, pendingID)
		pendingKey, _ := base64.RawURLEncoding.DecodeString(string(pendingID))
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.mfa.enable',$3,1,$4);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$2,'identity.mfa.enable','pending',3,3,$1,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp(),
 $5,4,2,2,decode(repeat('5a',64),'hex'),$5)`, pgx.QueryExecModeSimpleProtocol, pendingKey, string(scope.TenantID), pending.fingerprint, pending.scope, pending.plan); err != nil {
			t.Fatal(err)
		}
		tx := begin()
		if got, err := c.StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure(ctx, tx, scope, pendingID, selection, owner); got != 0 || err == nil {
			t.Fatal("pending original entered denied partition", got, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		var intact bool
		if err := pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext IS NOT NULL AND state='pending'
 AND totp_aborted_enrollment_output_erased_cascade_id IS NULL FROM identity.commands WHERE command_id=$1`, pendingKey).Scan(&intact); err != nil || !intact {
			t.Fatal("nonterminal original changed", err)
		}
	})
	t.Run("point-query-cost", func(t *testing.T) {
		corpus := begin()
		totpAbortedEnrollmentOutputPointQueryProof(t, ctx, corpus, key, c, scope, selection, owner)
		if err := corpus.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	})
	rolledBack := begin()
	if got, err := stage(rolledBack); err != nil || got != UserAnonymizeTOTPAbortedEnrollmentOutputStaged {
		t.Fatal("stage exact denied output", got, err)
	}
	want := baseline
	want.output, want.marked = false, true
	if got := read(rolledBack); got != want {
		t.Fatal("staged output changed retained input/receipt", got)
	}
	if err := rolledBack.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got := read(pool.Raw()); got != baseline {
		t.Fatal("outer rollback lost original output", got)
	}
	for range 2 {
		tx := begin()
		if got, err := stage(tx); err != nil || got != UserAnonymizeTOTPAbortedEnrollmentOutputStaged {
			t.Fatal("commit/retry exact denied output", got, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if got := read(pool.Raw()); got != want {
			t.Fatal("commit/retry changed retained original", got)
		}
	}
	q, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	replay := begin()
	if disposition, err := lockCommandClaim(ctx, replay, q, c.keys); err != nil || disposition != claimReplay {
		t.Fatal("match exact original replay claim", disposition, err)
	}
	reserved, err := reservePreparationJournal(ctx, replay, q, claimReplay, [16]byte{1}, time.Second, 4)
	if err != nil || reserved.journal.disposition != journalTerminal || reserved.journal.result == nil || reserved.journal.result.Outcome != identity.CommitOutcomeNotCommitted || reserved.generate || len(reserved.output) != 0 {
		t.Fatal("disposed denied original lost exact terminal replay", err)
	}
	if err := replay.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	committedSpec, _ := committed.Feature()
	refused := begin()
	if got, err := c.StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure(ctx, refused, scope, committedSpec.Binding.CommandID, selection, owner); got != 0 || err == nil {
		t.Fatal("committed output entered denied partition", got, err)
	}
	if err := refused.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// The additive preparation predicate must preserve the already-selected
	// committed-output exception and its distinct native factor attribution.
	predecessor := begin()
	if got, err := StageUserAnonymizeTOTPEnrollmentOutputErasure(ctx, predecessor, scope, committedSpec.Binding.CommandID, selection); err != nil || got.Status != UserAnonymizeTOTPEnrollmentOutputStaged {
		t.Fatal("additive denied marker weakened prior successful disposition", got, err)
	}
	if err := predecessor.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
}
