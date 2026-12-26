//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// The anonymization target signs in through a real enterprise OIDC provider,
// which stores its provider token set; a real cascade is admitted through the
// Reference owner, and the sso worker crypto-erases the token set, applies its
// acknowledgement to the owner and leaves the account pending.
func TestReferencePostgresUserAnonymizationSSO(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		organization: true, userAnonymization: true, anonymizePendingStatus: true, anonymizeSSO: true,
	}, true)
}

// A target that never signed in through the enterprise provider has no token
// set; the erasing worker still completes, holds and applies its cascade.
func TestReferencePostgresUserAnonymizationSSOWithoutTokens(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		organization: true, userAnonymization: true, anonymizePendingStatus: true, anonymizeSSO: true, anonymizeSSOWithoutTokens: true,
	}, true)
}

const referenceSSOAnonymizationKeyVersion = 12

func configureReferenceSSOAnonymization(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceSSOAnonymizationKeyVersion, [32]byte{0x55})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.SSO = &reference.UserAnonymizationSSOConfig{
		CurrentKeyVersion: referenceSSOAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceSSOAnonymizationKeyVersion: key},
	}
}

// referenceSSOAnonymizationFixture provisions the enterprise provider for the
// target and signs the target in through it, from the harness that owns the
// server and its handler.
type referenceSSOAnonymizationFixture struct {
	signIn func(*testing.T, identity.UserID)
}

type referenceSSOAnonymizationCustody struct {
	sets, retained, erased int
	reason                 string
	source                 []byte
}

func readReferenceSSOAnonymizationCustody(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) referenceSSOAnonymizationCustody {
	t.Helper()
	var c referenceSSOAnonymizationCustody
	var reason *string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE token_ciphertext IS NOT NULL),
 count(*) FILTER(WHERE local_disposition='erased' AND token_ciphertext IS NULL),
 max(erasure_reason),(array_agg(erasure_source) FILTER(WHERE erasure_source IS NOT NULL))[1]
 FROM sso_providers.provider_login_token_sets v WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&c.sets, &c.retained, &c.erased, &reason, &c.source); err != nil {
		t.Fatal("read the target's enterprise token custody", err)
	}
	if reason != nil {
		c.reason = *reason
	}
	return c
}

// proveReferenceSSOAnonymization runs the sso worker on the real admitted
// cascade of a target holding a real enterprise token set.
func proveReferenceSSOAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, owner *reference.UserAnonymizationService, admin reference.AdminUserAnonymizeSession, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	worker, err := features.UserAnonymizationSSO()
	if err != nil {
		t.Fatal("initialized Reference sso anonymization worker", err)
	}
	sets := 0
	if f.anonymizeSSO.signIn != nil {
		sets = 1
	}
	if c := readReferenceSSOAnonymizationCustody(t, ctx, f, scope.UserID); c.sets != sets || c.retained != sets {
		t.Fatal("the target's retained enterprise token sets do not match its sign-ins", c.sets, c.retained, sets)
	}
	if got, err := worker.Complete(ctx, scope); err != nil || got.State != ssopg.SSOAnonymizationHeld || got.Acknowledgement.Valid() {
		t.Fatal("a held target must not erase or acknowledge", got.State, err)
	}
	if c := readReferenceSSOAnonymizationCustody(t, ctx, f, scope.UserID); c.retained != sets {
		t.Fatal("a hold erased the target's enterprise token set")
	}
	if got, err := worker.ApplyToOwner(ctx, scope); err == nil || got != (kernel.AppliedUserAnonymizeSSO{}) {
		t.Fatal("the owner applied an absent sso acknowledgement", err)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the disposable target's fixture hold", err)
	}
	completed, err := worker.Complete(ctx, scope)
	record := completed.Acknowledgement.Record()
	if err != nil || completed.State != ssopg.SSOAnonymizationApplied || record.ConsumerID != "sso" || record.CascadeID != scope.CascadeID ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 1 || record.MutationVersion != 1 {
		t.Fatal("the worker did not erase and acknowledge the admitted cascade", completed.State, err)
	}
	cascade, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	if c := readReferenceSSOAnonymizationCustody(t, ctx, f, scope.UserID); sets == 0 && (c.sets != 0 || c.reason != "" || c.source != nil) ||
		sets == 1 && (c.sets != 1 || c.retained != 0 || c.erased != 1 || c.reason != "user-anonymized" || !bytes.Equal(c.source, cascade)) {
		t.Fatal("completion did not crypto-erase exactly the target's token sets in place for this cascade", c.sets, c.retained, c.erased, c.reason)
	}
	if again, err := worker.Complete(ctx, scope); err != nil || again.Acknowledgement.Record() != record {
		t.Fatal("a repeated completion did not return the original acknowledgement", err)
	}
	if status, err := worker.AcknowledgementStatus(ctx, scope); err != nil || status.Acknowledgement.Record() != record {
		t.Fatal("acknowledgement status did not return the original", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
		t.Fatal("the owner did not apply the exact sso acknowledgement", err)
	}
	if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
		t.Fatal("a repeated owner application was not idempotent", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("application status did not return the original owner application", err)
	}
	assertReferencePendingStatus(t, ctx, owner, admitted, admin, false, "sso")
	t.Logf("sso erased %d enterprise token set(s) for cascade %s, applied it to the owner and left the account pending", sets, scope.CascadeID)
}

// alignReferenceSessionCookie makes every selected session issuer use the
// graph's session cookie policy.
func alignReferenceSessionCookie(c *reference.StoreConfiguration) {
	cookie := c.Session.Native.Cookie
	if c.Passkey != nil {
		c.Passkey.Issuer.Cookie = cookie
	}
	if p := c.PasswordSignup; p != nil && p.VerificationSignin != nil {
		p.VerificationSignin.Issuance.Cookie = cookie
	}
	if m := c.MagicLink; m != nil && m.Consume != nil {
		m.Consume.Issuer.Cookie = cookie
	}
}
