//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
)

// The signed request follows the ordinary native workflow. The fixture refuses
// only its first final attachment, after retainFeaturePreparation has committed
// generated output in a separate transaction; no command or input is seeded.
func produceReferenceNativeUnattachedTOTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, request mfa.EnableRequest, user identity.UserID) identity.CommandID {
	t.Helper()
	if request.FactorPolicy.Method != "totp" || request.OTP != nil || string(request.Caller.Request.Subject.ID) != string(user) {
		t.Fatal("unattached TOTP fixture requires its genuine signed user request")
	}
	service, err := features.MFAEnrollment()
	if err != nil {
		t.Fatal("obtain the genuine graph-owned enrollment workflow", err)
	}
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("reference-native-unattached-totp"))
	if err != nil {
		t.Fatal(err)
	}
	var userBefore string
	var factorsBefore, recoveryBefore int64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 encode(sha256(convert_to(to_jsonb(u)::text,'UTF8')),'hex'),
 (SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id=u.tenant_id AND user_id=u.user_id),
 (SELECT count(*) FROM identity_mfa.recovery_sets WHERE tenant_id=u.tenant_id AND user_id=u.user_id)
 FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$2 AND u.status='active'`, string(request.TenantID), string(user)).Scan(&userBefore, &factorsBefore, &recoveryBefore); err != nil || len(userBefore) != 64 {
		t.Fatal("unattached TOTP fixture requires its active disposable account", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		if _, err := f.pool.Raw().Exec(cleanup, `DROP TRIGGER IF EXISTS reference_refuse_totp_attachment ON identity.commands;
 DROP FUNCTION IF EXISTS public.reference_refuse_totp_attachment();
 DROP TABLE IF EXISTS public.reference_unattached_totp_fixture;
 DROP SEQUENCE IF EXISTS public.reference_unattached_totp_attachment_witness`); err != nil {
			t.Error("remove the disposable unattached enrollment refusal", err)
		}
	}()
	if _, err := f.pool.Raw().Exec(ctx, `CREATE TABLE public.reference_unattached_totp_fixture(
 tenant_id text NOT NULL,user_id text NOT NULL,armed_at timestamptz NOT NULL DEFAULT clock_timestamp());
 CREATE SEQUENCE public.reference_unattached_totp_attachment_witness;
 CREATE FUNCTION public.reference_refuse_totp_attachment() RETURNS trigger LANGUAGE plpgsql AS $fn$
 BEGIN
  IF NOT (SELECT is_called FROM public.reference_unattached_totp_attachment_witness)
   AND EXISTS(SELECT 1 FROM public.reference_unattached_totp_fixture f
    JOIN identity.request_key_mappings m ON m.tenant_id=f.tenant_id AND m.actor_id=f.user_id
    WHERE m.command_id=OLD.command_id AND m.tenant_id=OLD.tenant_id
     AND m.actor_kind='user' AND m.method='POST' AND m.route_id='identity.mfa.enable'
     AND m.created_at>=f.armed_at AND m.request_preparation_ciphertext IS NOT NULL
     AND octet_length(m.request_preparation_ciphertext)>0) THEN
   PERFORM nextval('public.reference_unattached_totp_attachment_witness');
   RAISE EXCEPTION 'disposable TOTP attachment refused'
    USING ERRCODE='23514',CONSTRAINT='reference_unattached_totp_attachment_refused';
  END IF;
  RETURN NEW;
 END $fn$;
 CREATE TRIGGER reference_refuse_totp_attachment BEFORE UPDATE OF command_plan ON identity.commands
 FOR EACH ROW WHEN(OLD.purpose='identity.mfa.enable' AND OLD.state='pending'
  AND OLD.preparation_profile=4 AND OLD.command_plan IS NULL AND NEW.command_plan IS NOT NULL
  AND OLD.preparation_ciphertext IS NOT NULL AND octet_length(OLD.preparation_ciphertext)>0
  AND OLD.preparation_started_generation IS NOT NULL
  AND OLD.preparation_ciphertext_generation=OLD.preparation_started_generation
  AND OLD.preparation_declaration IS NOT NULL)
 EXECUTE FUNCTION public.reference_refuse_totp_attachment()`); err != nil {
		t.Fatal("install the disposable profile-4 attachment refusal", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO public.reference_unattached_totp_fixture(tenant_id,user_id) VALUES($1,$2)`, string(request.TenantID), string(user)); err != nil {
		t.Fatal("select only the disposable account without manufacturing original custody", err)
	}
	result, enrollmentErr := service.Enable(ctx, request)
	defer func() {
		for _, code := range result.RecoveryMaterial.Codes {
			code.Destroy()
		}
	}()
	var unknown identity.UnknownCommitError
	if !errors.As(enrollmentErr, &unknown) || result.Outcome != identity.CommitOutcomeUnknown || result.CommandID == "" || unknown.CommandID != result.CommandID ||
		result.Enrollment != (mfa.Enrollment{}) || len(result.RecoveryMaterial.Codes) != 0 || ctx.Err() != nil {
		t.Fatalf("refused attachment must return only the uncertain original identity: outcome=%d error=%T codes=%d", result.Outcome, enrollmentErr, len(result.RecoveryMaterial.Codes))
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(result.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("unattached enrollment lost its genuine original identity")
	}
	// Sequence progress survives the refused transaction, unlike a table write.
	// It witnesses only this fixture's one attempt, without retaining material.
	var refused, pending, generated, inputPresent, noEffects bool
	var userAfter, outputDigest, inputDigest, declarationDigest string
	var factorsAfter, recoveryAfter int64
	err = f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT is_called AND last_value=1 FROM public.reference_unattached_totp_attachment_witness),
 COALESCE(c.state='pending' AND c.command_plan IS NULL AND c.result_version IS NULL
  AND c.terminal_class IS NULL AND c.result IS NULL AND c.terminal_at IS NULL,false),
 COALESCE(c.preparation_profile=4 AND c.preparation_ciphertext IS NOT NULL AND octet_length(c.preparation_ciphertext)>0
  AND c.preparation_started_generation IS NOT NULL
  AND c.preparation_ciphertext_generation=c.preparation_started_generation
  AND c.preparation_declaration IS NOT NULL AND octet_length(c.preparation_declaration)>0,false),
 m.request_preparation_ciphertext IS NOT NULL AND octet_length(m.request_preparation_ciphertext)>0
  AND m.request_preparation_identity IS NOT NULL AND octet_length(m.request_preparation_identity)=32,
 NOT EXISTS(SELECT 1 FROM identity_mfa.totp_factors x WHERE (x.tenant_id,x.created_purpose,x.created_command_id)=(c.tenant_id,c.purpose,c.command_id))
  AND NOT EXISTS(SELECT 1 FROM identity_mfa.recovery_sets x WHERE (x.tenant_id,x.created_purpose,x.created_command_id)=(c.tenant_id,c.purpose,c.command_id))
  AND NOT EXISTS(SELECT 1 FROM audit.identity_command_bindings x WHERE x.tenant_id=c.tenant_id AND x.command_id=c.command_id)
  AND NOT EXISTS(SELECT 1 FROM public.identity_outbox_bindings x WHERE x.tenant_id=c.tenant_id AND x.command_id=c.command_id),
 encode(sha256(convert_to(to_jsonb(u)::text,'UTF8')),'hex'),
 encode(sha256(c.preparation_ciphertext),'hex'),
 encode(sha256(m.request_preparation_ciphertext),'hex'),
 encode(sha256(c.preparation_declaration),'hex'),
 (SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id=u.tenant_id AND user_id=u.user_id),
 (SELECT count(*) FROM identity_mfa.recovery_sets WHERE tenant_id=u.tenant_id AND user_id=u.user_id)
 FROM identity.commands c JOIN identity.request_key_mappings m ON m.tenant_id=c.tenant_id AND m.command_id=c.command_id
 JOIN identity.users u ON u.tenant_id=m.tenant_id AND u.user_id=m.actor_id
 JOIN public.reference_unattached_totp_fixture f ON f.tenant_id=u.tenant_id AND f.user_id=u.user_id
 WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.mfa.enable'
  AND m.actor_kind='user' AND m.method='POST' AND m.route_id='identity.mfa.enable' AND m.created_at>=f.armed_at`, string(request.TenantID), command).Scan(
		&refused, &pending, &generated, &inputPresent, &noEffects, &userAfter, &outputDigest, &inputDigest, &declarationDigest, &factorsAfter, &recoveryAfter)
	if err != nil || !refused || !pending || !generated || !inputPresent || !noEffects || userAfter != userBefore || factorsAfter != factorsBefore || recoveryAfter != recoveryBefore ||
		len(outputDigest) != 64 || len(inputDigest) != 64 || len(declarationDigest) != 64 {
		t.Fatal("genuine refused attachment must preserve only pending original custody and unchanged account/factor/recovery state", err)
	}
	return result.CommandID
}
