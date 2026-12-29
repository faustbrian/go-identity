//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// TestReferencePostgresUserAnonymizationMFACompletion runs the MFA material
// cleanup journey on genuine TOTP and OTP targets, then records each target's
// identity/mfa acknowledgement and its owner application.
func TestReferencePostgresUserAnonymizationMFACompletion(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, regeneration: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, anonymizeMFAMaterialCleanup: true,
		anonymizeMFACompletion: true,
	}, true)
}

const referenceMFAAnonymizationKeyVersion = 13

func selectReferenceMFACompletion(t *testing.T, selected *reference.UserAnonymizationConfiguration) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceMFAAnonymizationKeyVersion, [32]byte{0x6d})
	if err != nil {
		t.Fatal(err)
	}
	selectReferenceMFAMaterialCleanup(selected, false)
	selected.EnableMFAContinuationScopeSweep = true
	selected.MFACompletion = &reference.UserAnonymizationMFACompletionConfig{
		CurrentKeyVersion: referenceMFAAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceMFAAnonymizationKeyVersion: key},
	}
}

// proveReferenceMFACompletion runs after the material pages erased both
// targets' factors, proofs, recovery codes and known outputs.
func proveReferenceMFACompletion(t *testing.T, ctx context.Context, f liveStores, admissions ...identity.CommandResult) {
	t.Helper()
	stores, features := f.recomposeMFACompletion()
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stores.Close(bounded); err != nil {
			t.Error("close the MFA completion graph", err)
		}
	})
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("MFA completion initialized without its acknowledgement storage")
	}
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "identity/mfa/postgres"})
	request.CommandID = "migration_mfa_completion_01"
	var err error
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("mfa-completion-rollout"))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply the MFA completion and owner-application history", err)
	}
	// The continuation-scope index builds concurrently, outside the plan.
	installReferencePasswordAnonymizationOriginIndex(t, ctx, features, f.pool, stores.UserAnonymizationMFAContinuationScopeIndexMigrationSource,
		reference.UserAnonymizationMFAContinuationScopeIndexNamespace)
	if err := features.Initialize(ctx); err != nil {
		var steps []string
		for _, step := range request.Plan.Steps {
			steps = append(steps, step.ID)
		}
		left, planErr := stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: []reference.ModuleID{"identity/postgres", "identity/mfa/postgres"}})
		t.Fatal("initialize the MFA completion graph", err, steps, len(left.Plan.Steps), planErr)
	}
	worker, err := features.UserAnonymizationMFAMaterial()
	if err != nil {
		t.Fatal("MFA completion graph did not expose its worker", err)
	}
	continuations, err := features.UserAnonymizationMFAContinuationScopes()
	if err != nil {
		t.Fatal("MFA completion graph did not expose its continuation-scope worker", err)
	}
	stepUp, err := features.UserAnonymizationTOTPStepUpOutputs()
	if err != nil {
		t.Fatal("MFA completion did not select the TOTP step-up output eraser", err)
	}
	provisioning, err := features.UserAnonymizationTOTPProvisioningOutputs()
	if err != nil {
		t.Fatal("MFA completion did not select the TOTP URI output eraser", err)
	}
	aborted, err := features.UserAnonymizationTOTPAbortedEnrollmentOutputs()
	if err != nil {
		t.Fatal("MFA completion did not select the aborted TOTP enrollment output eraser", err)
	}
	unattached, err := features.UserAnonymizationTOTPUnattachedEnrollmentOutputs()
	if err != nil {
		t.Fatal("MFA completion did not select the unattached TOTP enrollment output eraser", err)
	}
	for i, admitted := range admissions {
		r := admitted.UserAnonymize
		scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
		if _, err := worker.ApplyToOwner(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) {
			t.Fatal("the owner did not report the absent MFA acknowledgement as pending", err)
		}
		if _, err := worker.CompletionStatus(ctx, scope); !errors.Is(err, mfapg.ErrUserAnonymizeMFACompletionAbsent) {
			t.Fatal("an absent MFA acknowledgement was readable", err)
		}
		var orphan, expired []byte
		if i == 0 {
			orphan = seedReferenceMFAUnclaimedInput(t, ctx, f, scope, 0x01, false)
			expired = seedReferenceMFAUnclaimedInput(t, ctx, f, scope, 0x02, true)
			setReferenceUserLegalHold(t, ctx, f, scope, true)
			held, err := worker.Complete(ctx, scope)
			if err != nil || held.State != mfapg.UserAnonymizeMFACompletionPending || !held.Held || held.Acknowledgement.Valid() {
				t.Fatal("a held target recorded an MFA acknowledgement", held.State, held.Held, err)
			}
			setReferenceUserLegalHold(t, ctx, f, scope, false)
			if remaining, err := worker.Complete(ctx, scope); err != nil || remaining.State != mfapg.UserAnonymizeMFACompletionPending || remaining.Held || remaining.Acknowledgement.Valid() {
				t.Fatal("an unclaimed MFA input did not leave the consumer pending", remaining.State, err)
			}
		}
		keys, err := worker.SweepSecurityKeys(ctx, scope, mfapg.UserAnonymizeSecurityKeyPage{Limit: 8})
		if err != nil || keys.Held || keys.More {
			t.Fatal("security-key sweep", keys.Held, keys.More, err)
		}
		if f.securityKeyStepUpProof != nil {
			// The TOTP target holds one signed step-up proof; the sweep
			// erases it, through the composed step-up or the retained eraser.
			want := uint16(0)
			if i == 0 {
				want = 1
			}
			proofs, err := worker.SweepSecurityKeyVerification(ctx, scope, mfapg.UserAnonymizeSecurityKeyVerificationPage{Limit: 64})
			if err != nil || proofs.Held || proofs.More || proofs.Erased != want {
				t.Fatal("security-key step-up proof sweep", i, proofs.Erased, err)
			}
			if i == 0 {
				var remains bool
				if err := f.pool.Raw().QueryRow(ctx, `SELECT record IS NOT NULL FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1`, *f.securityKeyStepUpProof).Scan(&remains); err != nil || remains {
					t.Fatal("the target's step-up proof record survived the sweep", err)
				}
			}
		}
		// The material pages dispose only known originals; sweep every
		// generated enrollment and regeneration output as dispatch would.
		if page, err := worker.SweepTOTPEnrollmentOutputs(ctx, scope, mfapg.UserAnonymizeTOTPEnrollmentOutputPage{Limit: 64}); err != nil || page.Held || page.More {
			t.Fatal("TOTP enrollment output sweep", page.Held, page.More, err)
		}
		if page, err := worker.SweepOTPEnrollmentOutputs(ctx, scope, mfapg.UserAnonymizeOTPEnrollmentOutputPage{Limit: 64}); err != nil || page.Held || page.More {
			t.Fatal("OTP enrollment output sweep", page.Held, page.More, err)
		}
		if page, err := worker.SweepRecoveryRegenerationOutputs(ctx, scope, mfapg.UserAnonymizeRecoveryRegenerationOutputPage{Limit: 64}); err != nil || page.Held || page.More {
			t.Fatal("recovery regeneration output sweep", page.Held, page.More, err)
		}
		if page, err := worker.SweepOTPOutputs(ctx, scope, mfapg.UserAnonymizeOTPOutputPage{Limit: 64}); err != nil || page.Held || page.More {
			t.Fatal("OTP output sweep", page.Held, page.More, err)
		}
		if page, err := worker.SweepRequestInputs(ctx, scope, mfapg.UserAnonymizeRequestInputPage{Limit: 64}); err != nil || page.Held || page.More {
			t.Fatal("MFA request input sweep", page.Held, page.More, err)
		}
		found, err := aborted.Discover(ctx, scope, "", 16)
		if err != nil || found.Held || found.More {
			t.Fatal("aborted TOTP enrollment output discovery", found.Held, found.More, err)
		}
		for _, original := range found.Originals {
			if _, err := aborted.Erase(ctx, scope, original); err != nil {
				t.Fatal("aborted TOTP enrollment output erasure", err)
			}
		}
		pending, err := unattached.Discover(ctx, scope, "", 16)
		if err != nil || pending.Held || pending.More {
			t.Fatal("unattached TOTP enrollment output discovery", pending.Held, pending.More, err)
		}
		for _, original := range pending.Originals {
			if _, err := unattached.Recover(ctx, scope, original); err != nil {
				t.Fatal("unattached TOTP enrollment recovery", err)
			}
			if _, err := unattached.Erase(ctx, scope, original); err != nil {
				t.Fatal("unattached TOTP enrollment output erasure", err)
			}
		}
		if page, err := stepUp.Sweep(ctx, scope, mfapg.UserAnonymizeTOTPStepUpOutputPage{Limit: 64}); err != nil || page.Held || page.More {
			t.Fatal("TOTP step-up output sweep", page.Held, page.More, err)
		}
		if page, err := provisioning.Sweep(ctx, scope, mfapg.UserAnonymizeTOTPURIOutputPage{Limit: 64}); err != nil || page.Held || page.More {
			t.Fatal("TOTP URI output sweep", page.Held, page.More, err)
		}
		retained := describeReferenceMFAResidual(t, ctx, f, scope)["continuations"]
		if retained > 0 {
			remaining, err := worker.Complete(ctx, scope)
			if err != nil || remaining.State != mfapg.UserAnonymizeMFACompletionPending || remaining.Held || remaining.Acknowledgement.Valid() {
				t.Fatal("MFA completion ignored a remaining continuation scope", remaining.State, err)
			}
		}
		scopes, err := continuations.Sweep(ctx, scope, "", 64)
		if err != nil || scopes.Held || scopes.More || int(scopes.Erased) != retained {
			t.Fatal("continuation-scope sweep", scopes.Held, scopes.More, scopes.Erased, retained, err)
		}
		if orphan != nil {
			var retired bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.identity_command_id_claims WHERE command_id=$1 AND retired AND mfa_preparation_retired_by IS NOT NULL)
 AND EXISTS(SELECT 1 FROM identity.request_key_mappings WHERE command_id=$1 AND request_preparation_ciphertext IS NULL)`, orphan).Scan(&retired); err != nil || !retired {
				t.Fatal("the unclaimed MFA input was not retired and erased", err)
			}
			if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.mfa.otp-send',decode(repeat('01',32),'hex'),1,decode('a0','hex'))`, orphan, string(scope.TenantID)); err == nil {
				t.Fatal("a retired MFA command ID was claimed for execution")
			}
		}
		if expired != nil {
			var erased bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.identity_command_id_claims WHERE command_id=$1 AND retired AND mfa_preparation_retired_by IS NULL)
 AND EXISTS(SELECT 1 FROM identity.request_key_mappings WHERE command_id=$1 AND request_preparation_ciphertext IS NULL)`, expired).Scan(&erased); err != nil || !erased {
				t.Fatal("the input of an expired MFA key was not erased under its existing retirement", err)
			}
		}
		completed, err := worker.Complete(ctx, scope)
		if err != nil || completed.State != mfapg.UserAnonymizeMFACompletionApplied {
			t.Fatal("MFA completion after every sweep", completed.State, err, describeReferenceMFAResidual(t, ctx, f, scope))
		}
		record := completed.Acknowledgement.Record()
		if record.ConsumerID != "identity/mfa" || record.Status != identity.LifecycleAcknowledgementApplied || record.CascadeID != scope.CascadeID ||
			record.CheckpointVersion != 1 || record.MutationVersion != 1 || record.EvidenceKeyVersion != referenceMFAAnonymizationKeyVersion {
			t.Fatal("MFA acknowledgement does not describe this exact completion")
		}
		if again, err := worker.Complete(ctx, scope); err != nil || again.Acknowledgement.Record() != record {
			t.Fatal("MFA completion replay changed the original evidence", err)
		}
		if status, err := worker.CompletionStatus(ctx, scope); err != nil || status.Record() != record {
			t.Fatal("MFA completion status changed the original evidence", err)
		}
		if _, err := worker.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeMFAApplicationAbsent) {
			t.Fatal("an unrecorded MFA owner application was readable", err)
		}
		applied, err := worker.ApplyToOwner(ctx, scope)
		if err != nil || applied.AppliedAt.IsZero() || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion {
			t.Fatal("MFA owner application", err)
		}
		if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
			t.Fatal("MFA owner application replay changed", err)
		}
		if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
			t.Fatal("MFA owner application status changed", err)
		}
		var rows int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3 AND consumer_id='identity/mfa'`, string(scope.TenantID), string(scope.CascadeID), int64(scope.Generation)).Scan(&rows); err != nil || rows != 1 {
			t.Fatal("MFA owner application rows", rows, err)
		}
	}
}

func setReferenceUserLegalHold(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, hold bool) {
	t.Helper()
	// As the native hold writer does, only a placement advances privacy.
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=legal_hold_version+1,
 privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold<>$3`, string(scope.TenantID), string(scope.UserID), hold)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("change the target's fixture hold", hold, err)
	}
}

// describeReferenceMFAResidual names the material kinds still present, so a
// pending completion reports which eraser has work left.
func describeReferenceMFAResidual(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope) map[string]int {
	t.Helper()
	counts := map[string]int{}
	for name, sql := range map[string]string{
		"totp":          `SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND (state<>3 OR encrypted_secret IS NOT NULL OR last_step IS NOT NULL)`,
		"otp":           `SELECT count(*) FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND state<>3`,
		"totp-proofs":   `SELECT count(*) FROM identity_mfa.factor_verifications WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL`,
		"otp-proofs":    `SELECT count(*) FROM identity_mfa.otp_factor_verifications WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL`,
		"recovery":      `SELECT count(*) FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2 AND state<>3`,
		"continuations": `SELECT count(*) FROM identity_mfa.continuations WHERE tenant_id=$1 AND user_id=$2 AND original_scope IS NOT NULL`,
		"trusted":       `SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2`,
		"labels": `SELECT (SELECT count(*) FROM identity_mfa.totp_factors t WHERE tenant_id=$1 AND user_id=$2 AND COALESCE(to_jsonb(t)->>'label','')<>'')+
 (SELECT count(*) FROM identity_mfa.otp_factors t WHERE tenant_id=$1 AND user_id=$2 AND (identifier_id IS NOT NULL OR verification_version IS NOT NULL OR COALESCE(to_jsonb(t)->>'label','')<>''))`,
		"codes": `SELECT count(*) FROM identity_mfa.recovery_codes c JOIN identity_mfa.recovery_sets s USING(tenant_id,set_id) WHERE s.tenant_id=$1 AND s.user_id=$2 AND c.digest IS NOT NULL`,
		"enable-outputs": `SELECT count(*) FROM identity.commands c JOIN (SELECT created_command_id id,created_purpose p FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2
 UNION ALL SELECT created_command_id,created_purpose FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2
 UNION ALL SELECT created_command_id,created_purpose FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2) o ON c.tenant_id=$1 AND c.purpose=o.p AND c.command_id=o.id
 WHERE c.state='committed' AND c.preparation_ciphertext IS NOT NULL`,
		"uri-outputs": `SELECT count(*) FROM identity.commands c JOIN identity_mfa.totp_factors t ON c.tenant_id=t.tenant_id AND c.purpose=t.reveal_purpose AND c.command_id=t.reveal_command_id
 WHERE t.tenant_id=$1 AND t.user_id=$2 AND c.state='committed' AND c.preparation_ciphertext IS NOT NULL`,
		"stepup-outputs": `SELECT count(*) FROM identity.commands c JOIN identity_mfa.factor_verifications v ON c.tenant_id=v.tenant_id AND c.purpose=v.purpose AND c.command_id=v.command_id
 WHERE v.tenant_id=$1 AND v.user_id=$2 AND c.state='committed' AND c.preparation_ciphertext IS NOT NULL`,
	} {
		var n int
		if err := f.pool.Raw().QueryRow(ctx, sql, string(scope.TenantID), string(scope.UserID)).Scan(&n); err != nil {
			counts[name] = -1
			continue
		}
		counts[name] = n
	}
	rows, err := f.pool.Raw().Query(ctx, `SELECT o.p,count(*)::int FROM identity.commands c JOIN (SELECT created_command_id id,created_purpose p FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2
 UNION ALL SELECT created_command_id,created_purpose FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2
 UNION ALL SELECT created_command_id,'recovery:'||created_purpose FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2) o ON c.tenant_id=$1 AND c.purpose=replace(o.p,'recovery:','') AND c.command_id=o.id
 WHERE c.state='committed' AND c.preparation_ciphertext IS NOT NULL GROUP BY o.p`, string(scope.TenantID), string(scope.UserID))
	if err == nil {
		for rows.Next() {
			var purpose string
			var n int
			if rows.Scan(&purpose, &n) == nil {
				counts["output:"+purpose] = n
			}
		}
		rows.Close()
	}
	return counts
}

// seedReferenceMFAUnclaimedInput resolves an MFA key without executing it: a
// sealed otp-send mapping of the target with no command, and with a retired
// claim from another owner when retired is set.
func seedReferenceMFAUnclaimedInput(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, n byte, retired bool) []byte {
	t.Helper()
	key := make([]byte, 16)
	key[0], key[15] = 0x7c, n
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,
 request_preparation_identity,request_preparation_ciphertext)
 SELECT namespace,$2,$3,'user','POST','identity.mfa.otp-send',decode(lpad(encode($1,'hex'),64,'0'),'hex'),$1,decode(repeat('01',32),'hex'),1,decode('a0','hex'),
 decode(repeat('06',32),'hex'),decode(repeat('5f',96),'hex') FROM identity.request_key_namespaces ORDER BY namespace LIMIT 1`, key, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("seed an unclaimed MFA request input", err)
	}
	if retired {
		// As request-key expiry does: retire the ID, leave the sealed input.
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,retired) VALUES($1,true)`, key); err != nil {
			t.Fatal("seed an expired MFA key", err)
		}
	}
	return key
}
