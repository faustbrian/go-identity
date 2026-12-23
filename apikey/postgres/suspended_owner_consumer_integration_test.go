//go:build integration

package postgres_test

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

// A suspended owner's keys cannot be used or managed by that owner: they deny
// verification, rotation, update and self-revocation without changing any key.
// Unsuspension restores only still-valid keys; a key revoked before the
// suspension stays revoked.
func TestNativeSuspendedOwnerKeysCannotBeUsedOrManaged(t *testing.T) {
	f := setupNativeConsumer(t)
	service, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	live := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
	kept, keptUse := issueRevisionKeyAs(t, f, service, f.caller, "suspension-kept", live)
	revoked, revokedUse := issueRevisionKeyAs(t, f, service, f.caller, "suspension-revoked", live)
	// The unlimited profile takes no debit amount.
	keptUse.DebitAmount, revokedUse.DebitAmount = 0, 0
	keptUse.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := service.VerifyAndConsume(f.ctx, keptUse); err != nil || out.Result == nil {
		t.Fatal("active owner's key did not verify before suspension", err)
	}
	key := func(label string) identity.IdempotencyKey {
		k, err := identity.NewIdempotencyKey([]byte("suspended-owner-" + label))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if out, err := service.Revoke(f.ctx, apikey.Revocation{Authentication: f.caller, IdempotencyKey: key("pre-revoke"), KeyID: revoked.ID, ExpectedVersion: revoked.Version, Network: "192.0.2.31"}); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("owner revocation before suspension", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2 AND status='active'`, baselineTenant, string(f.user)); err != nil {
		t.Fatal(err)
	}
	keptUse.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := service.VerifyAndConsume(f.ctx, keptUse); !errors.Is(err, apikey.ErrDenied) || out.Result != nil {
		t.Fatal("suspended owner's key verified", err)
	}
	if out, err := service.Rotate(f.ctx, apikey.Rotation{Authentication: f.caller, IdempotencyKey: key("rotate"), KeyID: kept.ID, ExpectedVersion: kept.Version, Network: "192.0.2.31"}); err == nil || func() bool { _, ok := out.Record(); return ok }() {
		t.Fatal("suspended owner rotated a key")
	}
	if out, err := service.Update(f.ctx, apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: key("update"), KeyID: kept.ID, ExpectedVersion: kept.Version, Name: "suspended rename", Permissions: []string{"invoice.read"}, Network: "192.0.2.31"}); err == nil || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("suspended owner updated a key")
	}
	if out, err := service.Revoke(f.ctx, apikey.Revocation{Authentication: f.caller, IdempotencyKey: key("self-revoke"), KeyID: kept.ID, ExpectedVersion: kept.Version, Network: "192.0.2.31"}); err == nil || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("suspended owner managed a key by self-revocation")
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, kept.ID, apikey.KeyActive, kept.Version, kept.AuthorityVersion)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='active',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2 AND status='suspended'`, baselineTenant, string(f.user)); err != nil {
		t.Fatal(err)
	}
	keptUse.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := service.VerifyAndConsume(f.ctx, keptUse); err != nil || out.Result == nil {
		t.Fatal("unsuspension did not restore the still-valid key", err)
	}
	revokedUse.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := service.VerifyAndConsume(f.ctx, revokedUse); err == nil || out.Result != nil {
		t.Fatal("unsuspension resurrected a revoked key")
	}
}
