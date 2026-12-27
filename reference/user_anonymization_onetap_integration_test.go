//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// The anonymization target holds One Tap link custody in the composed One Tap
// schema, a real cascade is admitted through the Reference owner, and the
// identity/oauth/onetap worker erases and de-attributes that custody, applies
// its acknowledgement to the owner and leaves the account pending.
func TestReferencePostgresUserAnonymizationOneTap(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePendingStatus: true, oneTapAssertion: true, anonymizeOneTap: true,
	}, true)
}

const referenceOneTapAnonymizationKeyVersion = 10

func configureReferenceOneTapAnonymization(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.OneTap == nil || c.UserAnonymization == nil {
		t.Fatal("One Tap anonymization needs One Tap and user anonymization")
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceOneTapAnonymizationKeyVersion, [32]byte{0x7a})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.OneTap = &reference.UserAnonymizationOneTapConfig{
		CurrentKeyVersion: referenceOneTapAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceOneTapAnonymizationKeyVersion: key},
	}
}

// proveReferenceOneTapAnonymization seeds a sealed link grant of the target in
// the composed One Tap schema, then runs the identity/oauth/onetap worker on
// the real admitted cascade: a hold erases nothing, the owner refuses an
// absent acknowledgement as pending, completion erases and de-attributes the
// grant once, and the owner application becomes visible in pending status.
func proveReferenceOneTapAnonymization(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, owner *reference.UserAnonymizationService, admin reference.AdminUserAnonymizeSession, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	schema := c.OneTap.Start.Schema
	tenant, user := string(scope.TenantID), string(scope.UserID)
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode(md5('reference-onetap-anonymize'),'hex'),$1,'identity.oauth.onetap-start',decode(repeat('01',32),'hex'),1,decode('01','hex'))`, []any{tenant}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(md5('reference-onetap-anonymize'),'hex'),$1,'identity.oauth.onetap-start')`, []any{tenant}},
		{`INSERT INTO ` + schema + `.onetap_callback_grants(tenant_id,flow_id,origin_command_id,origin_operation,issued_at,expires_at,proof_ciphertext,origin_user_id)
 VALUES($1,decode(md5('reference-onetap-anonymize-flow'),'hex'),decode(md5('reference-onetap-anonymize'),'hex'),'identity.oauth.onetap-start',
 clock_timestamp(),clock_timestamp()+interval '5 minutes',convert_to('sealed-proof','UTF8'),$2)`, []any{tenant, user}},
	} {
		if _, err := f.pool.Raw().Exec(ctx, seed.sql, seed.args...); err != nil {
			t.Fatal("seed the target's One Tap link custody", err)
		}
	}
	grant := func() (user *string, erased bool) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT origin_user_id,erased_at IS NOT NULL AND proof_ciphertext IS NULL FROM `+schema+`.onetap_callback_grants
 WHERE tenant_id=$1 AND flow_id=decode(md5('reference-onetap-anonymize-flow'),'hex')`, string(scope.TenantID)).Scan(&user, &erased); err != nil {
			t.Fatal("read the target's One Tap grant", err)
		}
		return user, erased
	}
	worker, err := features.UserAnonymizationOneTap()
	if err != nil {
		t.Fatal("initialized Reference One Tap anonymization worker", err)
	}
	if got, err := worker.Complete(ctx, scope); err != nil || got.State != oauthpg.UserAnonymizationHeld || got.Acknowledgement.Valid() {
		t.Fatal("a held target must not erase or acknowledge", err)
	}
	if user, erased := grant(); user == nil || erased {
		t.Fatal("a hold erased the target's One Tap custody")
	}
	if got, err := worker.ApplyToOwner(ctx, scope); !errors.Is(err, oauthpg.ErrUserAnonymizationAcknowledgementAbsent) || got != (kernel.AppliedUserAnonymizeOneTap{}) {
		t.Fatal("the owner did not report the absent acknowledgement as pending", err)
	}
	if got, err := worker.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeOneTapApplicationAbsent) || got != (kernel.AppliedUserAnonymizeOneTap{}) {
		t.Fatal("an owner application was recorded before the acknowledgement", err)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the disposable target's fixture hold", err)
	}
	completed, err := worker.Complete(ctx, scope)
	record := completed.Acknowledgement.Record()
	if err != nil || completed.State != oauthpg.UserAnonymizationApplied || record.ConsumerID != "identity/oauth/onetap" || record.CascadeID != scope.CascadeID ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 1 || record.MutationVersion != 1 {
		t.Fatal("the worker did not erase and acknowledge the admitted cascade", err)
	}
	if user, erased := grant(); user != nil || !erased {
		t.Fatal("completion did not erase and de-attribute the One Tap grant")
	}
	if again, err := worker.Complete(ctx, scope); err != nil || again.Acknowledgement.Record() != record {
		t.Fatal("a repeated completion did not return the original acknowledgement", err)
	}
	if status, err := worker.AcknowledgementStatus(ctx, scope); err != nil || status.Acknowledgement.Record() != record {
		t.Fatal("acknowledgement status did not return the original", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
		t.Fatal("the owner did not apply the exact One Tap acknowledgement", err)
	}
	if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
		t.Fatal("a repeated owner application was not idempotent", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("application status did not return the original owner application", err)
	}
	assertReferencePendingStatus(t, ctx, owner, admitted, admin, false, "identity/oauth/onetap")
	t.Logf("identity/oauth/onetap erased the link custody of cascade %s, applied it to the owner and left the account pending", scope.CascadeID)
}
