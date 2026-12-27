//go:build integration

package reference_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	passkeypg "github.com/faustbrian/go-passkey/postgres"
)

const referencePasskeyAnonymizationKeyVersion = 41

// The passkey consumer erases the target's real passkey mapping state after
// its hold is released and applies the acknowledgement to the owner. It runs
// inside the webauthn journey, which the same graph selects.
func TestReferencePostgresUserAnonymizationPasskey(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, anonymizeWebAuthn: true, anonymizePasskey: true,
	}, true)
}

// With passkey signup selected, the consumer's history adds the signup
// subject index (v8) and erases the signup contexts whose admission names
// the target, keeping every other context.
func TestReferencePostgresUserAnonymizationPasskeySignup(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, passkeySignup: true,
		userAnonymization: true, anonymizeWebAuthn: true, anonymizePasskey: true,
	}, true)
}

func configureReferencePasskeyAnonymization(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.UserAnonymization == nil || c.Passkey == nil {
		t.Fatal("the passkey consumer needs account anonymization on a passkey graph")
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referencePasskeyAnonymizationKeyVersion, [32]byte{0x41})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.Passkey = &reference.UserAnonymizationPasskeyConfig{
		CurrentKeyVersion: referencePasskeyAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referencePasskeyAnonymizationKeyVersion: key},
	}
}

// referencePasskeyRows is the target's passkey mapping state the consumer
// erases or keeps as tombstones.
type referencePasskeyRows struct {
	mappings, labelled, used, enrollments, signins int
}

func readReferencePasskeyRows(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) referencePasskeyRows {
	t.Helper()
	var r referencePasskeyRows
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_passkey.credentials WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity_passkey.credentials WHERE tenant_id=$1 AND user_id=$2 AND display_label IS NOT NULL),
 (SELECT count(*) FROM identity_passkey.credentials WHERE tenant_id=$1 AND user_id=$2 AND last_used_at IS NOT NULL),
 (SELECT count(*) FROM identity_passkey.enrollment_contexts WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity_passkey.signin_contexts WHERE tenant_id=$1 AND user_id=$2)`,
		string(otpTenant), string(user)).Scan(&r.mappings, &r.labelled, &r.used, &r.enrollments, &r.signins); err != nil {
		t.Fatal(err)
	}
	return r
}

// proveReferencePasskeyAnonymization erases the anonymized target's real
// passkey mapping state through the Reference worker: a hold erases nothing;
// once released, batches end in the applied acknowledgement, mappings keep
// their IDs without label or last use and every context is deleted; the
// owner application then records it, and every read replays without
// erasing again. The held phase runs first, while the journey still holds the
// target; the released phase runs once the journey has released it.
func proveReferencePasskeyAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult, released bool) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	worker, err := features.UserAnonymizationPasskey()
	if err != nil {
		t.Fatal("initialized Reference passkey anonymization worker", err)
	}
	signup := f.passkeySignupAnonymization
	if signup && f.passkeySignupRPNamespace == "" {
		t.Fatal("the passkey signup proof was selected on a graph without composed passkey signup")
	}
	signupContexts := func(user string) int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_passkey.signup_contexts WHERE tenant_id=$1 AND convert_from(admission,'UTF8')::jsonb->>'User'=$2`, string(scope.TenantID), user).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if signup && !released {
		var indexed bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='identity_passkey' AND c.relname='identity_passkey_signup_contexts_subject_idx' AND i.indisvalid)`).Scan(&indexed); err != nil || !indexed {
			t.Fatal("the passkey signup graph did not install the signup subject index", err)
		}
		// A passkey-first signup context whose admission names the target, and
		// one naming another account.
		for n, user := range []string{string(scope.UserID), "passkey-signup-neighbor"} {
			if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity_passkey.signup_contexts(rp_namespace,ceremony_id,tenant_id,admission) VALUES($1,$2,$3,convert_to(jsonb_build_object('User',$4::text)::text,'UTF8'))`,
				f.passkeySignupRPNamespace, fmt.Sprintf("UGFzc2tleVNpZ251cEN0e%d", n), string(scope.TenantID), user); err != nil {
				t.Fatal("seed passkey signup contexts", err)
			}
		}
	}
	before := readReferencePasskeyRows(t, ctx, f, scope.UserID)
	if before.mappings == 0 {
		t.Fatal("the target has no genuine passkey mapping to erase", before)
	}
	var held bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT legal_hold FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if released {
		if held {
			t.Fatal("the released passkey phase found the target still held")
		}
		if signup && (signupContexts(string(scope.UserID)) != 1 || signupContexts("passkey-signup-neighbor") != 1) {
			t.Fatal("the target's or neighbour's signup context changed before erasure")
		}
		provePasskeyErasure(t, ctx, f, worker, scope, before, signup, signupContexts)
		return
	}
	if !held {
		t.Fatal("the passkey journey target is not held, so the hold refusal went unproved")
	}
	if got, err := worker.Contribute(ctx, scope, 1); err != nil || got.State != passkeypg.UserAnonymizePending || !got.Held || got.Acknowledgement.Valid() {
		t.Fatal("a held target must not erase or acknowledge", err, got.State)
	}
	if signup && signupContexts(string(scope.UserID)) != 1 {
		t.Fatal("a hold erased the target's passkey signup context")
	}
	if after := readReferencePasskeyRows(t, ctx, f, scope.UserID); after != before {
		t.Fatal("a hold erased passkey state", after)
	}
	if got, err := worker.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizePasskeyApplicationAbsent) || got != (kernel.AppliedUserAnonymizePasskey{}) {
		t.Fatal("an owner application was recorded before the acknowledgement", err)
	}
}

// provePasskeyErasure runs the released target's erasure to its applied
// acknowledgement and owner application, then proves every replay.
func provePasskeyErasure(t *testing.T, ctx context.Context, f liveStores, worker *reference.UserAnonymizationPasskeyWorker, scope kernel.UserAnonymizeCascadeScope, before referencePasskeyRows, signup bool, signupContexts func(string) int) {
	t.Helper()
	// One row per batch: every non-final batch stays pending.
	var completed passkeypg.UserAnonymizeResult
	var err error
	for range 64 {
		completed, err = worker.Contribute(ctx, scope, 1)
		if err != nil {
			t.Fatal("passkey erasure batch", err)
		}
		if completed.State != passkeypg.UserAnonymizePending {
			break
		}
	}
	record := completed.Acknowledgement.Record()
	if completed.State != passkeypg.UserAnonymizeApplied || record.ConsumerID != "passkey" || record.CascadeID != scope.CascadeID || record.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the worker did not erase and acknowledge the admitted cascade", completed.State)
	}
	after := readReferencePasskeyRows(t, ctx, f, scope.UserID)
	if after.mappings != before.mappings || after.labelled != 0 || after.used != 0 || after.enrollments != 0 || after.signins != 0 {
		t.Fatal("erasure did not tombstone mappings and delete contexts", after)
	}
	if signup && (signupContexts(string(scope.UserID)) != 0 || signupContexts("passkey-signup-neighbor") != 1) {
		t.Fatal("erasure did not delete exactly the target's signup contexts")
	}
	if again, err := worker.Contribute(ctx, scope, 1); err != nil || again.Acknowledgement.Record() != record {
		t.Fatal("a repeated contribution did not return the original acknowledgement", err)
	}
	if status, err := worker.AcknowledgementStatus(ctx, scope); err != nil || status.Record() != record {
		t.Fatal("acknowledgement status did not return the original", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
		t.Fatal("the owner did not apply the exact passkey acknowledgement", err)
	}
	if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
		t.Fatal("a repeated owner application was not idempotent", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("application status did not return the original owner application", err)
	}
	if final := readReferencePasskeyRows(t, ctx, f, scope.UserID); final != after {
		t.Fatal("replays erased again", final)
	}
	t.Logf("passkey tombstoned %d mappings of cascade %s and applied it to the owner", after.mappings, scope.CascadeID)
}
