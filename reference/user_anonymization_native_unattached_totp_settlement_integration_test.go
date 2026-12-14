//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresUserAnonymizationTOTPUnattachedEnrollmentRecovery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeTOTPUnattachedEnrollmentRecovery: true,
	}, true)
}

func TestReferencePostgresUserAnonymizationTOTPUnattachedEnrollmentOutputDiscoveryAndErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeTOTPUnattachedEnrollmentRecovery: true, anonymizeReferenceTOTPUnattachedOutputs: true,
	}, true)
}

func proveReferenceNativeTOTPUnattachedSettlement(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, admitted identity.CommandResult, original identity.CommandID) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending ||
		admitted.Binding.ActorID == "" || admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) ||
		c.UserAnonymization == nil || c.MFAEnrollment == nil || receipt.RetentionPolicyVersion != c.UserAnonymization.RetentionPolicyVersion {
		t.Fatal("native settlement requires the exact independently admitted held target and selected MFA owner")
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil || len(command) != 16 {
		t.Fatal("native settlement requires the genuine unattached enrollment original")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa", Contract: c.UserAnonymization.ConsumerContracts["identity/mfa"],
		RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion}
	worker, err := features.UserAnonymizationTOTPUnattachedEnrollmentOutputs()
	var owner *mfapg.TOTPEnrollmentService
	if c.UserAnonymization.TOTPUnattachedEnrollmentOutputs != nil {
		if err != nil || worker == nil {
			t.Fatal("obtain the selected production cleanup worker", err)
		}
	} else {
		var unavailable identity.UnavailableError
		if worker != nil || !errors.As(err, &unavailable) {
			t.Fatal("the unselected graph must not expose output cleanup", err)
		}
		owner, err = reference.NativeTOTPEnrollmentRecoveryForIntegration(features)
		if err != nil || owner == nil {
			t.Fatal("borrow the genuine graph-owned native enrollment recovery", err)
		}
	}
	observe := func(q referenceNativeTOTPQuery) referenceNativeTOTPUnattachedSettlementSnapshot {
		t.Helper()
		return observeReferenceNativeTOTPUnattachedSettlement(t, ctx, q, scope, command, false)
	}
	before := observe(f.pool.Raw())
	if !before.pending || before.settled || before.auditCount != 0 {
		t.Fatal("the genuine unattached enrollment must still be pending without a terminal receipt or audit")
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	recoverOriginal := func() (kernel.UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult, referenceNativeTOTPUnattachedSettlementSnapshot) {
		t.Helper()
		if worker != nil {
			result, err := worker.Recover(ctx, scope, original)
			if err != nil {
				t.Fatal("recover through the selected production cleanup worker", err)
			}
			return result, observe(f.pool.Raw())
		}
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tx, err := f.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal("begin the serial borrowed native settlement transaction", err)
		}
		defer func() {
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer stop()
			_ = tx.Rollback(cleanup)
		}()
		result, err := owner.RecoverUnattachedEnrollment(call, tx, scope, original, selection)
		if err != nil {
			t.Fatal("recover only the authenticated original through its native owner", err)
		}
		snapshot := observe(tx)
		if err := tx.Commit(call); err != nil {
			t.Fatal("commit the observed native settlement disposition", err)
		}
		return result, snapshot
	}
	if result, snapshot := recoverOriginal(); !result.Held || result.Receipt != (identity.CommandResult{}) || snapshot != before || observe(f.pool.Raw()) != before ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pending {
		t.Fatal("a current hold must disclose no original receipt and change no enrollment or admission custody")
	}
	if worker != nil {
		held, err := worker.Discover(ctx, scope, "", 16)
		if err != nil || !held.Held || len(held.Originals) != 0 || held.More || held.NextAfter != "" || observe(f.pool.Raw()) != before {
			t.Fatal("held discovery must return no original or cursor and must not affect custody", err)
		}
		if held, err := worker.Erase(ctx, scope, original); err != nil || !held.Held || observe(f.pool.Raw()) != before {
			t.Fatal("held output erasure must leave the genuine original unchanged", err)
		}
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the disposable target's existing hold", err)
	}
	pending.holdVersion++
	if worker != nil {
		page, err := worker.Discover(ctx, scope, "", 16)
		if err != nil || page.Held || page.More || page.NextAfter != "" || len(page.Originals) != 1 || page.Originals[0] != original || observe(f.pool.Raw()) != before {
			t.Fatal("discover only the genuine unattached original, not the finished enrollment", err)
		}
		original = page.Originals[0]
		if page, err := worker.Discover(ctx, scope, "not-a-command", 16); err == nil || page.Held || page.More || len(page.Originals) != 0 || page.NextAfter != "" {
			t.Fatal("a malformed cursor must not return any original or progress")
		}
		if _, err := worker.Erase(ctx, scope, original); err == nil || observe(f.pool.Raw()) != before {
			t.Fatal("erasure reached the still-unsettled original", err)
		}
	}
	lease := c.MFAEnrollment.Native.Coordinator.LeaseDuration
	if lease <= 0 || lease > time.Minute {
		t.Fatal("native settlement fixture requires a finite configured enrollment lease")
	}
	// Observe the stored primary deadline rather than rewriting the lease or
	// guessing expiry from the host clock. Only this bounded wait may delay work.
	waiting, stop := context.WithTimeout(ctx, lease+time.Second)
	defer stop()
	for {
		var pendingOriginal, expired bool
		var remainingMicros int64
		if err := f.pool.Raw().QueryRow(waiting, `SELECT state='pending' AND command_plan IS NULL AND lease_until IS NOT NULL,
 COALESCE(lease_until<=clock_timestamp(),false),
 COALESCE(ceil(greatest(0,extract(epoch FROM lease_until-clock_timestamp()))*1000000)::bigint,0)
 FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.mfa.enable'`, string(scope.TenantID), command).Scan(&pendingOriginal, &expired, &remainingMicros); err != nil || !pendingOriginal {
			t.Fatal("observe the genuine pending original's primary lease without changing it", err)
		}
		if expired {
			break
		}
		pause := 100 * time.Millisecond
		if remainingMicros > 0 && remainingMicros < int64(pause/time.Microsecond) {
			pause = time.Duration(remainingMicros)*time.Microsecond + time.Millisecond
		}
		timer := time.NewTimer(pause)
		select {
		case <-timer.C:
		case <-waiting.Done():
			timer.Stop()
			t.Fatal("the original enrollment lease did not expire within its configured bound")
		}
	}
	if observe(f.pool.Raw()) != before || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("lease observation changed original custody or the pending MFA admission")
	}
	var settled referenceNativeTOTPUnattachedSettlementSnapshot
	var firstReceipt identity.CommandResult
	for retry := range 2 {
		result, snapshot := recoverOriginal()
		if result.Held || result.Receipt.Outcome != identity.CommitOutcomeNotCommitted || result.Receipt.Validate() != nil ||
			result.Receipt.Binding.CommandID != original || result.Receipt.Binding.TenantID != scope.TenantID || result.Receipt.Binding.UserID != scope.UserID ||
			result.Receipt.Binding.ActorID != identity.ActorID(scope.UserID) || result.Receipt.Binding.OperationID != "identity.mfa.enable" ||
			!snapshot.settled || snapshot.pending || snapshot.auditCount != 1 || !snapshot.failedAudit ||
			snapshot.custodyDigest != before.custodyDigest || snapshot.effectsDigest != before.effectsDigest {
			t.Fatal("native settlement must preserve custody and stage only the exact audited noncommit")
		}
		if retry == 0 {
			settled, firstReceipt = snapshot, result.Receipt
		} else if snapshot != settled || !reflect.DeepEqual(result.Receipt, firstReceipt) {
			t.Fatal("identical native settlement retry changed the original receipt, audit or factor effects")
		}
		if observe(f.pool.Raw()) != settled || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("committed native settlement changed admission authority or lost its exact original custody")
		}
		assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	}
	if worker == nil {
		return
	}
	var erased referenceNativeTOTPUnattachedSettlementSnapshot
	for retry := range 2 {
		result, err := worker.Erase(ctx, scope, original)
		if err != nil || result.Held {
			t.Fatal("erase only this settled original's generated output", err)
		}
		snapshot := observeReferenceNativeTOTPUnattachedSettlement(t, ctx, f.pool.Raw(), scope, command, true)
		if !snapshot.settled || snapshot.auditCount != 1 || !snapshot.failedAudit || snapshot.stableDigest != settled.stableDigest ||
			snapshot.effectsDigest != settled.effectsDigest || snapshot.custodyDigest == settled.custodyDigest ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("committed output disposal changed another field, original effect, or pending admission")
		}
		if retry == 0 {
			erased = snapshot
		} else if snapshot != erased {
			t.Fatal("identical erasure retry changed the committed disposition")
		}
	}
	result, err := worker.Recover(ctx, scope, original)
	if err != nil || result.Held || !reflect.DeepEqual(result.Receipt, firstReceipt) ||
		observeReferenceNativeTOTPUnattachedSettlement(t, ctx, f.pool.Raw(), scope, command, true) != erased {
		t.Fatal("credential-free recovery after erasure must still return the exact original terminal receipt", err)
	}
	if page, err := worker.Discover(ctx, scope, "", 16); err != nil || page.Held || page.More || page.NextAfter != "" || len(page.Originals) != 0 {
		t.Fatal("retained original history must not rediscover output already erased", err)
	}
	assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
}

type referenceNativeTOTPUnattachedSettlementSnapshot struct {
	custodyDigest, journalDigest, effectsDigest, stableDigest string
	pending, settled, failedAudit                             bool
	auditCount                                                int64
}

func observeReferenceNativeTOTPUnattachedSettlement(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery, scope kernel.UserAnonymizeCascadeScope, command []byte, expectErased bool) referenceNativeTOTPUnattachedSettlementSnapshot {
	t.Helper()
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var got referenceNativeTOTPUnattachedSettlementSnapshot
	var retained, disposed, noEffects bool
	err := q.QueryRow(call, `SELECT
 COALESCE(c.state='pending' AND num_nonnulls(c.command_plan,c.result_version,c.terminal_class,c.result,c.terminal_at)=0,false),
 COALESCE(c.state='aborted' AND c.terminal_class='dependency-failure' AND c.result_version=1
  AND c.result IS NOT NULL AND octet_length(c.result)>0 AND c.terminal_at IS NOT NULL AND c.command_plan IS NULL,false),
 COALESCE(c.preparation_profile=4 AND c.preparation_started_generation IS NOT NULL
  AND c.preparation_ciphertext_generation=c.preparation_started_generation
  AND octet_length(c.preparation_ciphertext)>0 AND octet_length(c.preparation_declaration)>0
  AND octet_length(m.request_preparation_ciphertext)>0 AND octet_length(m.request_preparation_identity)=32,false),
 COALESCE(num_nonnulls(c.preparation_ciphertext,c.preparation_ciphertext_generation)=0
  AND to_jsonb(c)->>'totp_unattached_enrollment_output_erased_cascade_id'=$5
  AND to_jsonb(c)->>'totp_unattached_enrollment_output_erased_generation'=$6,false),
 NOT EXISTS(SELECT 1 FROM identity_mfa.totp_factors x WHERE (x.tenant_id,x.created_purpose,x.created_command_id)=(c.tenant_id,c.purpose,c.command_id))
  AND NOT EXISTS(SELECT 1 FROM identity_mfa.recovery_sets x WHERE (x.tenant_id,x.created_purpose,x.created_command_id)=(c.tenant_id,c.purpose,c.command_id))
  AND NOT EXISTS(SELECT 1 FROM public.identity_outbox_bindings x WHERE x.tenant_id=c.tenant_id AND x.command_id=c.command_id),
 (SELECT count(*) FROM audit.identity_command_bindings b WHERE b.tenant_id=c.tenant_id AND b.command_id=c.command_id),
 1=(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.tenant_id=c.tenant_id AND b.command_id=c.command_id AND a.action=c.purpose AND a.outcome=$4),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(k),to_jsonb(m),
  c.preparation_profile,c.preparation_started_generation,c.preparation_ciphertext_generation,
  c.preparation_ciphertext,c.preparation_declaration,c.command_plan)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(c),
  (SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(a)) ORDER BY to_jsonb(b)::text)
   FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
   WHERE b.tenant_id=c.tenant_id AND b.command_id=c.command_id))::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(
  (SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM identity_mfa.totp_factors x WHERE x.tenant_id=c.tenant_id AND x.user_id=$3),
  (SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM identity_mfa.factor_authorities x WHERE x.tenant_id=c.tenant_id AND x.user_id=$3),
  (SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM identity_mfa.recovery_sets x WHERE x.tenant_id=c.tenant_id AND x.user_id=$3),
  (SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM identity_mfa.recovery_codes x
   JOIN identity_mfa.recovery_sets s USING(tenant_id,set_id) WHERE s.tenant_id=c.tenant_id AND s.user_id=$3))::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(k),to_jsonb(m),to_jsonb(c)-ARRAY[
  'preparation_ciphertext','preparation_ciphertext_generation','totp_unattached_enrollment_output_erased_cascade_id',
  'totp_unattached_enrollment_output_erased_generation'],
  (SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(a)) ORDER BY to_jsonb(b)::text)
   FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
   WHERE b.tenant_id=c.tenant_id AND b.command_id=c.command_id))::text,'UTF8')),'hex')
 FROM identity.commands c JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 JOIN identity.request_key_mappings m ON m.tenant_id=c.tenant_id AND m.command_id=c.command_id
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.mfa.enable'
  AND m.actor_id=$3 AND m.actor_kind='user' AND m.method='POST' AND m.route_id='identity.mfa.enable'`,
		string(scope.TenantID), command, string(scope.UserID), int64(audit.OutcomeFailed), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(
		&got.pending, &got.settled, &retained, &disposed, &noEffects, &got.auditCount, &got.failedAudit, &got.custodyDigest, &got.journalDigest, &got.effectsDigest, &got.stableDigest)
	if err != nil || retained == expectErased || disposed != expectErased || !noEffects ||
		len(got.custodyDigest) != 64 || len(got.journalDigest) != 64 || len(got.effectsDigest) != 64 || len(got.stableDigest) != 64 {
		t.Fatal("observe only genuine unattached TOTP custody and effect digests", err)
	}
	return got
}
