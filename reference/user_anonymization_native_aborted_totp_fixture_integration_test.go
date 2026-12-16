//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
)

// The request comes from the genuine signup/reauthentication graph. Only this
// fixture account is suspended after native output and final plan attachment;
// neither the original command nor its sealed input is manufactured here.
func produceReferenceNativeAbortedTOTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, request mfa.EnableRequest, user identity.UserID) identity.CommandID {
	t.Helper()
	var priorStatus string
	var factorsBefore, recoveryBefore int64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT status,
 (SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2)
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(request.TenantID), string(user)).Scan(&priorStatus, &factorsBefore, &recoveryBefore); err != nil || priorStatus != "active" {
		t.Fatal("genuine aborted TOTP producer requires its active signed-in account", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `CREATE TABLE public.reference_aborted_totp_fixture(
 tenant_id text NOT NULL,user_id text NOT NULL,command_id bytea,
 output_present boolean,plan_present boolean,input_present boolean,provenance_matches boolean,lease_fresh boolean,
 output_digest bytea,plan_digest bytea,input_digest bytea);
 CREATE FUNCTION public.reference_suspend_after_totp_attachment() RETURNS trigger LANGUAGE plpgsql AS $fn$
 BEGIN
  UPDATE public.reference_aborted_totp_fixture f SET
   command_id=NEW.command_id,
   output_present=NEW.preparation_ciphertext IS NOT NULL AND octet_length(NEW.preparation_ciphertext)>0,
   plan_present=NEW.command_plan IS NOT NULL AND octet_length(NEW.command_plan)>0,
   input_present=EXISTS(SELECT 1 FROM identity.request_key_mappings m WHERE m.tenant_id=NEW.tenant_id AND m.command_id=NEW.command_id AND m.request_preparation_ciphertext IS NOT NULL),
   provenance_matches=NEW.preparation_declaration=NEW.command_plan AND NEW.preparation_started_generation=NEW.preparation_ciphertext_generation,
   lease_fresh=NEW.lease_until>clock_timestamp(),
   output_digest=sha256(NEW.preparation_ciphertext),plan_digest=sha256(NEW.command_plan),
   input_digest=(SELECT sha256(m.request_preparation_ciphertext) FROM identity.request_key_mappings m WHERE m.tenant_id=NEW.tenant_id AND m.command_id=NEW.command_id)
  WHERE f.tenant_id=NEW.tenant_id AND f.command_id IS NULL;
  IF FOUND THEN
   UPDATE identity.users u SET status='suspended' FROM public.reference_aborted_totp_fixture f
   WHERE u.tenant_id=f.tenant_id AND u.user_id=f.user_id AND f.command_id=NEW.command_id AND u.status='active';
  END IF;
  RETURN NEW;
 END $fn$;
 CREATE TRIGGER reference_suspend_after_totp_attachment AFTER UPDATE OF command_plan ON identity.commands
 FOR EACH ROW WHEN(NEW.purpose='identity.mfa.enable' AND OLD.command_plan IS NULL AND NEW.command_plan IS NOT NULL)
 EXECUTE FUNCTION public.reference_suspend_after_totp_attachment()`); err != nil {
		t.Fatal("install the one-shot native attachment witness in the disposable graph", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		if _, err := f.pool.Raw().Exec(cleanup, `DROP TRIGGER IF EXISTS reference_suspend_after_totp_attachment ON identity.commands;
 DROP FUNCTION IF EXISTS public.reference_suspend_after_totp_attachment()`); err != nil {
			t.Error("remove the disposable attachment hook", err)
		}
		if _, err := f.pool.Raw().Exec(cleanup, `UPDATE identity.users SET status=$3 WHERE tenant_id=$1 AND user_id=$2`, string(request.TenantID), string(user), priorStatus); err != nil {
			t.Error("restore the disposable account before ordinary enrollment", err)
		}
		if _, err := f.pool.Raw().Exec(cleanup, `DROP TABLE public.reference_aborted_totp_fixture`); err != nil {
			t.Error("remove disposable native attachment observations", err)
		}
	}()
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO public.reference_aborted_totp_fixture(tenant_id,user_id) VALUES($1,$2)`, string(request.TenantID), string(user)); err != nil {
		t.Fatal("select the genuine fixture account without seeding a command", err)
	}
	service, err := features.MFAEnrollment()
	if err != nil {
		t.Fatal("obtain the genuine graph-owned enrollment workflow", err)
	}
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("reference-native-attached-denied-totp"))
	if err != nil {
		t.Fatal(err)
	}
	result, enrollmentErr := service.Enable(ctx, request)
	defer func() {
		for _, code := range result.RecoveryMaterial.Codes {
			code.Destroy()
		}
	}()
	if !errors.As(enrollmentErr, new(identity.ForbiddenError)) || result.Outcome != identity.CommitOutcomeNotCommitted || result.CommandID == "" || len(result.RecoveryMaterial.Codes) != 0 || ctx.Err() != nil {
		t.Fatalf("genuine attached enrollment did not finish as a definitive credential-free denial: outcome=%d error=%T codes=%d", result.Outcome, enrollmentErr, len(result.RecoveryMaterial.Codes))
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(result.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("genuine denied enrollment lost its original command identity")
	}
	var witnessed, retained, suspended bool
	var factors, recovery int64
	err = f.pool.Raw().QueryRow(ctx, `SELECT
 f.output_present AND f.plan_present AND f.input_present AND f.provenance_matches AND f.lease_fresh,
 sha256(c.preparation_ciphertext)=f.output_digest AND sha256(c.command_plan)=f.plan_digest
 AND EXISTS(SELECT 1 FROM identity.request_key_mappings m WHERE m.tenant_id=c.tenant_id AND m.command_id=c.command_id AND sha256(m.request_preparation_ciphertext)=f.input_digest),
 (SELECT status='suspended' FROM identity.users WHERE tenant_id=f.tenant_id AND user_id=f.user_id),
 (SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id=f.tenant_id AND user_id=f.user_id),
 (SELECT count(*) FROM identity_mfa.recovery_sets WHERE tenant_id=f.tenant_id AND user_id=f.user_id)
 FROM identity.commands c JOIN public.reference_aborted_totp_fixture f ON f.tenant_id=c.tenant_id AND f.command_id=c.command_id
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.mfa.enable'`, string(request.TenantID), command).Scan(&witnessed, &retained, &suspended, &factors, &recovery)
	if err != nil || !witnessed || !retained || !suspended || factors != factorsBefore || recovery != recoveryBefore {
		t.Fatal("native attachment witness lost its exact original custody or changed factor/recovery state", err)
	}
	snapshot := observeReferenceNativeAbortedTOTP(t, ctx, f.pool.Raw(), request.TenantID, result.CommandID)
	if !snapshot.generated || snapshot.empty || snapshot.marked {
		t.Fatal("the genuine denied original must retain generated output without cleanup markers")
	}
	return result.CommandID
}

type referenceNativeAbortedTOTPSnapshot struct {
	retainedDigest, outputDigest, emptyOutputDigest string
	generated, empty, markerColumns, marked         bool
	markerCascade, markerGeneration                 string
}

// The same observation works before optional storage expansion, under a held
// admission, and inside or after a borrowing cleanup transaction. Only hashes,
// presence flags and native marker scalars leave PostgreSQL; no private decoder
// or access to generated material is introduced.
func observeReferenceNativeAbortedTOTP(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery, tenant identity.TenantID, original identity.CommandID) referenceNativeAbortedTOTPSnapshot {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil || len(command) != 16 || tenant == "" {
		t.Fatal("aborted TOTP observation requires the canonical genuine original and exact tenant")
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var result referenceNativeAbortedTOTPSnapshot
	var denied, supported, inputPresent, noFactor, originalAudit bool
	err = q.QueryRow(bounded, `SELECT
 COALESCE(c.state='aborted' AND c.terminal_class='denied' AND c.result_version=1
  AND c.result IS NOT NULL AND octet_length(c.result)>0 AND c.terminal_at IS NOT NULL,false),
 COALESCE(c.preparation_profile=4 AND c.command_plan IS NOT NULL
  AND c.preparation_declaration=c.command_plan AND c.preparation_started_generation IS NOT NULL,false),
 COALESCE(c.preparation_ciphertext IS NOT NULL AND octet_length(c.preparation_ciphertext)>0
  AND c.preparation_ciphertext_generation=c.preparation_started_generation,false),
 c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL,
 to_jsonb(c) ?& ARRAY['totp_aborted_enrollment_output_erased_cascade_id','totp_aborted_enrollment_output_erased_generation'],
 (to_jsonb(c)->>'totp_aborted_enrollment_output_erased_cascade_id') IS NOT NULL
  OR (to_jsonb(c)->>'totp_aborted_enrollment_output_erased_generation') IS NOT NULL,
 COALESCE(to_jsonb(c)->>'totp_aborted_enrollment_output_erased_cascade_id',''),
 COALESCE(to_jsonb(c)->>'totp_aborted_enrollment_output_erased_generation',''),
 EXISTS(SELECT 1 FROM identity.request_key_mappings m WHERE m.tenant_id=c.tenant_id AND m.command_id=c.command_id
  AND m.request_preparation_ciphertext IS NOT NULL AND octet_length(m.request_preparation_ciphertext)>0),
 NOT EXISTS(SELECT 1 FROM identity_mfa.totp_factors t WHERE (t.tenant_id,t.created_purpose,t.created_command_id)=(c.tenant_id,c.purpose,c.command_id))
  AND NOT EXISTS(SELECT 1 FROM identity_mfa.recovery_sets s WHERE (s.tenant_id,s.created_purpose,s.created_command_id)=(c.tenant_id,c.purpose,c.command_id)),
 1=(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.tenant_id=c.tenant_id AND b.command_id=c.command_id AND a.action=c.purpose AND a.outcome=$3),
 encode(sha256(convert_to(jsonb_build_array(c.preparation_ciphertext,c.preparation_ciphertext_generation)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(NULL::bytea,NULL::numeric)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
  'totp_aborted_enrollment_output_erased_cascade_id','totp_aborted_enrollment_output_erased_generation'],
 'claim',to_jsonb(k),
 'input',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM identity.request_key_mappings m
  WHERE m.tenant_id=c.tenant_id AND m.command_id=c.command_id),
 'audit',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(a)) ORDER BY to_jsonb(b)::text)
  FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.tenant_id=c.tenant_id AND b.command_id=c.command_id),
 'events',(SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(m)) ORDER BY to_jsonb(b)::text)
  FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id
  WHERE b.tenant_id=c.tenant_id AND b.command_id=c.command_id)
 )::text,'UTF8')),'hex')
 FROM identity.commands c JOIN identity.identity_command_id_claims k
 ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.mfa.enable'`, string(tenant), command, int64(audit.OutcomeDenied)).Scan(
		&denied, &supported, &result.generated, &result.empty, &result.markerColumns, &result.marked,
		&result.markerCascade, &result.markerGeneration, &inputPresent, &noFactor, &originalAudit,
		&result.outputDigest, &result.emptyOutputDigest, &result.retainedDigest)
	retained := result.generated && !result.empty && !result.marked && result.markerCascade == "" && result.markerGeneration == ""
	cleared := result.empty && !result.generated && result.markerColumns && result.marked && result.markerCascade != "" && result.markerGeneration != ""
	if err != nil || !denied || !supported || !inputPresent || !noFactor || !originalAudit || (!retained && !cleared) ||
		len(result.retainedDigest) != 64 || len(result.outputDigest) != 64 || len(result.emptyOutputDigest) != 64 ||
		(cleared && result.outputDigest != result.emptyOutputDigest) {
		t.Fatal("genuine denied TOTP original lost immutable native lineage, sealed input, exact output state or cleanup markers", err)
	}
	return result
}
