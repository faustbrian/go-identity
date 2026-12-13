//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeOTPEnrollmentOutputRejectsUnprovedOriginal(t *testing.T) {
	ctx, pool, scope, command, plan := otpEnrollmentOutputDatabase(t)
	history, err := (UserAnonymizeOTPEnrollmentOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	for _, variant := range []string{"pending", "aborted", "wrong-profile", "wrong-lifecycle", "corrupt-plan", "corrupt-receipt", "retired-claim", "foreign-claim-subject", "foreign-claim-factor", "missing-output"} {
		t.Run(variant, func(t *testing.T) {
			id := insertOTPEnrollmentOutputVariant(t, ctx, pool, scope, command, plan, variant)
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackPreparation(tx) }()
			got, err := StageUserAnonymizeOTPEnrollmentOutputErasure(ctx, tx, scope, id, UserAnonymizeOTPEnrollmentOutputSelection{
				Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7,
			})
			if variant == "retired-claim" {
				if err != nil || got.Status != UserAnonymizeOTPEnrollmentOutputAbsent {
					t.Fatal("retired identity was treated as retained native custody", got, err)
				}
			} else if err == nil || got != (UserAnonymizeOTPEnrollmentOutputResult{}) {
				t.Fatal("unproved original obtained generated-output disposition", variant, err)
			}
			key, _ := base64.RawURLEncoding.DecodeString(string(id))
			var marked bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.commands
 WHERE command_id=$1 AND otp_enrollment_output_erased_cascade_id IS NOT NULL)`, key).Scan(&marked); err != nil || marked {
				t.Fatal("denied original retained a disposition effect", err)
			}
		})
	}
}

func insertOTPEnrollmentOutputVariant(t *testing.T, ctx context.Context, pool *database.Pool, scope UserAnonymizeCascadeScope, original identity.Command, plan CommandPlan, variant string) identity.CommandID {
	t.Helper()
	spec, _ := original.Feature()
	var err error
	spec.Binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if variant == "retired-claim" {
		// Claim retirement removes scoped bindings only after the terminal
		// journal payload is removed (claims_schema.go); it cannot coexist
		// with a retained command/factor linked by the native foreign keys.
		key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,retired) VALUES($1,true)`, key); err != nil {
			t.Fatal("insert correctly retired command identity", err)
		}
		return spec.Binding.CommandID
	}
	factor, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	spec.Binding.RecordID = string(factor)
	if variant == "foreign-claim-subject" {
		spec.Binding.UserID = "other-user"
	}
	if variant == "foreign-claim-factor" {
		spec.Binding.RecordID = "other-factor"
	}
	command := featureCodecCommand(t, spec)
	q, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, q.canonical)
	if variant == "wrong-lifecycle" {
		life := *plan.Lifecycle
		life.EventType = "factor.other-created.v1"
		plan.Lifecycle = &life
	}
	encoded, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	result := identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "original-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}}
	state, class := "committed", "committed"
	if variant == "aborted" {
		state, class, result.Outcome, result.Feature.AfterVersion = "aborted", "denied", identity.CommitOutcomeNotCommitted, 0
		result.AuditEventID = ""
	}
	wire, err := encodeJournalResult(q, result)
	if err != nil {
		t.Fatal(err)
	}
	if variant == "corrupt-plan" {
		encoded = []byte{0xa0}
	}
	if variant == "corrupt-receipt" {
		wire = []byte{0xa0}
	}
	if variant == "pending" {
		state, class, wire = "pending", "", nil
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields,retired)
 VALUES($1,$2,'identity.mfa.enable',$3,1,$4,$5);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$2,'identity.mfa.enable',$6,3,3,$1,now(),now(),now(),now(),
 CASE WHEN $6<>'pending' THEN 1 END,NULLIF($7,''),$8,CASE WHEN $6<>'pending' THEN now() END,
 $9,CASE WHEN $13 THEN 3 ELSE 4 END,2,CASE WHEN $10 THEN NULL ELSE 2 END,CASE WHEN $10 THEN NULL ELSE decode(repeat('5a',64),'hex') END,$9);
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,identifier_id,created_purpose,created_command_id)
 VALUES($2,$11,$12,1,'retained-recipient','identity.mfa.enable',$1)`, pgx.QueryExecModeSimpleProtocol,
		key, string(scope.TenantID), fingerprint[:], q.safeFields, variant == "retired-claim", state, class, wire, encoded,
		variant == "missing-output", string(scope.UserID), string(factor), variant == "wrong-profile"); err != nil {
		t.Fatal("insert independently identified original variant", variant, err)
	}
	return spec.Binding.CommandID
}
