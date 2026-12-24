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

func narrowingSweeper(t *testing.T, users, organizations *apikeypg.Service) *apikeypg.PermissionNarrowingSweeper {
	t.Helper()
	sweeper, err := apikeypg.NewPermissionNarrowingSweeper(users, organizations, apikeypg.PermissionNarrowingConfig{TenantID: baselineTenant, ActorID: reductionActor, ActorPolicyNamespace: reductionNamespace})
	if err != nil {
		t.Fatal("sweeper composition", err)
	}
	return sweeper
}

func narrowingEvents(t *testing.T, f nativeConsumerFixture) int {
	t.Helper()
	var n int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.outbox_messages WHERE topic IN ('api_key.permissions_changed.v1','api_key.revoked.v1')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// After current policy drops a permission, one sweep narrows an unused key's
// stored grant as its own command. Another owner's key, which the actor may
// not maintain, fails without stopping the page or rolling the first back.
// A second sweep writes nothing.
func TestPermissionNarrowingSweepNarrowsUnusedUserKeys(t *testing.T) {
	x := setupReductionFixture(t, nil, apikey.PermissionReductionNarrow)
	other, _ := x.f.register()
	x.f.deniedGrant.Store(false)
	key, _ := identity.NewIdempotencyKey([]byte("narrowing-foreign-owner"))
	issued, err := x.primary.Create(x.f.ctx, apikey.CreateRequest{Authentication: other, IdempotencyKey: key, Name: "foreign", Permissions: []string{"invoice.read", "invoice.write"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.1"})
	if err != nil {
		t.Fatal("foreign key issuance", err)
	}
	foreign, _ := issued.Record()
	x.f.deniedGrant.Store(true)
	sweeper := narrowingSweeper(t, x.primary, nil)
	page, err := sweeper.NarrowStalePermissions(x.f.ctx, apikeypg.PermissionNarrowingCursor{}, 16)
	if !page.Done || page.Narrowed != 1 || len(page.Failed) != 1 || page.Failed[0].KeyID != foreign.ID || err == nil || !errors.Is(err, page.Failed[0].Err) {
		t.Fatalf("sweep: %+v err=%v", page, err)
	}
	assertStoredKeyState(t, x.f.ctx, x.f.pool, baselineTenant, x.decision.KeyID, apikey.KeyActive, x.decision.ExpectedKeyVersion+1, x.decision.ExpectedAuthorityVersion+1)
	assertStoredKeyState(t, x.f.ctx, x.f.pool, baselineTenant, foreign.ID, apikey.KeyActive, foreign.Version, foreign.AuthorityVersion)
	events := narrowingEvents(t, x.f)
	if again, _ := sweeper.NarrowStalePermissions(x.f.ctx, apikeypg.PermissionNarrowingCursor{}, 16); again.Narrowed != 0 || narrowingEvents(t, x.f) != events {
		t.Fatalf("second sweep wrote again: %+v", again)
	}
	assertStoredKeyState(t, x.f.ctx, x.f.pool, baselineTenant, x.decision.KeyID, apikey.KeyActive, x.decision.ExpectedKeyVersion+1, x.decision.ExpectedAuthorityVersion+1)
	if _, err := sweeper.NarrowStalePermissions(x.f.ctx, apikeypg.PermissionNarrowingCursor{}, 257); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("oversized page accepted", err)
	}
	if _, err := apikeypg.NewPermissionNarrowingSweeper(x.primary, nil, apikeypg.PermissionNarrowingConfig{TenantID: baselineTenant, ActorID: reductionActor, ActorPolicyNamespace: x.c.Profile.PolicyNamespace}); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("sweeper accepted the owner namespace for its actor", err)
	}
	// A retained revision's older keys do not decode under the current
	// profile, so the sweeper refuses that composition.
	retained := x.c
	currentSpec := retained.Configuration.Spec()
	currentSpec.Revision++
	if retained.Configuration, err = apikey.NewConfiguration(currentSpec); err != nil {
		t.Fatal(err)
	}
	olderSpec := currentSpec
	olderSpec.Revision, olderSpec.State = currentSpec.Revision-1, apikey.ConfigurationVerifyOnly
	older, err := apikey.NewConfiguration(olderSpec)
	if err != nil {
		t.Fatal(err)
	}
	retained.RetainedRevision = &apikeypg.RetainedRevisionConfig{Configuration: older, VerifyUntil: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)}
	withRetained, err := apikeypg.NewService(x.f.pool, retained)
	if err != nil {
		t.Fatal("retained composition", err)
	}
	if _, err := apikeypg.NewPermissionNarrowingSweeper(withRetained, nil, apikeypg.PermissionNarrowingConfig{TenantID: baselineTenant, ActorID: reductionActor, ActorPolicyNamespace: reductionNamespace}); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("sweeper accepted a retained revision", err)
	}
}

// With limit 1 each page holds one key and a cursor until the sweep is done,
// and the pages together narrow the stale key once.
func TestPermissionNarrowingSweepPagesPastLimit(t *testing.T) {
	x := setupReductionFixture(t, nil, apikey.PermissionReductionNarrow)
	metadataIssue(t, x.f, x.primary, x.f.caller, "narrowing-page-extra")
	sweeper := narrowingSweeper(t, x.primary, nil)
	var cursor apikeypg.PermissionNarrowingCursor
	var pages int
	var narrowed uint64
	for {
		page, err := sweeper.NarrowStalePermissions(x.f.ctx, cursor, 1)
		if err != nil || len(page.Failed) != 0 {
			t.Fatalf("page %d: %+v err=%v", pages, page, err)
		}
		pages++
		narrowed += page.Narrowed
		if page.Done {
			break
		}
		if page.Next == cursor {
			t.Fatal("cursor did not advance")
		}
		cursor = page.Next
	}
	if pages != 3 || narrowed != 1 {
		t.Fatalf("paged sweep: pages=%d narrowed=%d", pages, narrowed)
	}
	assertStoredKeyState(t, x.f.ctx, x.f.pool, baselineTenant, x.decision.KeyID, apikey.KeyActive, x.decision.ExpectedKeyVersion+1, x.decision.ExpectedAuthorityVersion+1)
}

// A withdrawn actor narrows nothing and reports the key as failed.
func TestPermissionNarrowingSweepWithdrawnActor(t *testing.T) {
	withdrawn := setupReductionFixture(t, nil, apikey.PermissionReductionNarrow)
	withdrawn.denied.Store(true)
	page, err := narrowingSweeper(t, withdrawn.primary, nil).NarrowStalePermissions(withdrawn.f.ctx, apikeypg.PermissionNarrowingCursor{}, 16)
	if err == nil || page.Narrowed != 0 || len(page.Failed) != 1 || page.Failed[0].KeyID != withdrawn.decision.KeyID {
		t.Fatalf("withdrawn actor: %+v err=%v", page, err)
	}
	assertStoredKeyState(t, withdrawn.f.ctx, withdrawn.f.pool, baselineTenant, withdrawn.decision.KeyID, apikey.KeyActive, withdrawn.decision.ExpectedKeyVersion, withdrawn.decision.ExpectedAuthorityVersion)
}

// The Revoke disposition revokes the stale key.
func TestPermissionNarrowingSweepRevokeDisposition(t *testing.T) {
	revoke := setupReductionFixture(t, nil, apikey.PermissionReductionRevoke)
	if page, err := narrowingSweeper(t, revoke.primary, nil).NarrowStalePermissions(revoke.f.ctx, apikeypg.PermissionNarrowingCursor{}, 16); err != nil || page.Narrowed != 1 {
		t.Fatalf("revoke sweep: %+v err=%v", page, err)
	}
	assertStoredKeyState(t, revoke.f.ctx, revoke.f.pool, baselineTenant, revoke.decision.KeyID, apikey.KeyRevoked, revoke.decision.ExpectedKeyVersion+1, revoke.decision.ExpectedAuthorityVersion+1)
}

// An organization-owned key narrows through the organization primary.
func TestPermissionNarrowingSweepNarrowsOrganizationKeys(t *testing.T) {
	x := setupOrganizationCache(t, 5)
	x.native.deniedGrant.Store(true)
	t.Cleanup(func() { x.native.deniedGrant.Store(false) })
	users, err := apikeypg.NewService(x.native.pool, x.configuration)
	if err != nil {
		t.Fatal(err)
	}
	page, err := narrowingSweeper(t, users, x.primary).NarrowStalePermissions(x.native.ctx, apikeypg.PermissionNarrowingCursor{}, 16)
	if err != nil || page.Narrowed != 1 || len(page.Failed) != 0 {
		t.Fatalf("organization sweep: %+v err=%v", page, err)
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, x.record.ID, apikey.KeyActive, x.record.Version+1, x.record.AuthorityVersion+1)
}
