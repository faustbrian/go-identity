//go:build integration

package postgres_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

// While the retained lease is open, the sweeper narrows a stale key at the
// retained revision under its own stored revision: the key keeps verifying at
// that revision with only the narrowed grant, and neither the retained row nor
// its cutoff is rewritten.
func TestRetainedRevisionSweepNarrowsWithinLease(t *testing.T) {
	x := setupReductionFixture(t, nil, apikey.PermissionReductionNarrow)
	cutoff := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	selected, current := adoptRevisionUntil(t, x.f, x.c, apikey.ConfigurationVerifyOnly, cutoff)
	retained := current.RetainedRevision.Configuration.Spec()
	if x.request.ConfigurationRevision != retained.Revision {
		t.Fatal("the stale key is not at the retained revision")
	}
	until, enabled, epoch := retainedChild(t, x.f, retained.ID)
	page, err := narrowingSweeper(t, selected, nil).NarrowStalePermissions(x.f.ctx, apikeypg.PermissionNarrowingCursor{}, 16)
	if err != nil || !page.Done || page.Narrowed != 1 || len(page.Failed) != 0 {
		t.Fatalf("the sweep did not narrow the retained key: narrowed=%d failed=%d err=%v", page.Narrowed, len(page.Failed), err)
	}
	assertStoredKeyState(t, x.f.ctx, x.f.pool, baselineTenant, x.decision.KeyID, apikey.KeyActive, x.decision.ExpectedKeyVersion+1, x.decision.ExpectedAuthorityVersion+1)
	if u, e, ep := retainedChild(t, x.f, retained.ID); !u.Equal(until) || e != enabled || ep != epoch {
		t.Fatal("narrowing a retained key rewrote its retained row")
	}
	read := x.request
	read.AttemptID, read.RequiredPermissions, read.DebitAmount = apikey.VerificationAttemptID(commandID(t)), []string{"invoice.read"}, 0
	out, err := selected.VerifyAndConsume(x.f.ctx, read)
	if err != nil || out.Result == nil || out.Result.Record.ConfigurationRevision != retained.Revision || !slices.Equal(out.Result.Record.Grant, []string{"invoice.read"}) {
		t.Fatal("the narrowed key no longer verifies at its retained revision with the narrowed grant", err)
	}
	write := read
	write.AttemptID, write.RequiredPermissions = apikey.VerificationAttemptID(commandID(t)), []string{"invoice.write"}
	if out, err := selected.VerifyAndConsume(x.f.ctx, write); err == nil && out.Result != nil {
		t.Fatal("the narrowed retained key still authorizes the removed permission")
	}
	if again, err := narrowingSweeper(t, selected, nil).NarrowStalePermissions(x.f.ctx, apikeypg.PermissionNarrowingCursor{}, 16); err != nil || again.Narrowed != 0 || len(again.Failed) != 0 {
		t.Fatalf("a second sweep wrote again: narrowed=%d err=%v", again.Narrowed, err)
	}
}

// After the cutoff the sweeper leaves a stale retained key alone: it neither
// narrows nor fails it, verification already denies it, and nothing renews
// its cutoff.
func TestRetainedRevisionSweepSkipsAfterCutoff(t *testing.T) {
	x := setupReductionFixture(t, nil, apikey.PermissionReductionNarrow)
	cutoff := time.Now().UTC().Add(3 * time.Second).Truncate(time.Microsecond)
	selected, current := adoptRevisionUntil(t, x.f, x.c, apikey.ConfigurationVerifyOnly, cutoff)
	retained := current.RetainedRevision.Configuration.Spec()
	waitPast(t, cutoff)
	page, err := narrowingSweeper(t, selected, nil).NarrowStalePermissions(x.f.ctx, apikeypg.PermissionNarrowingCursor{}, 16)
	if err != nil || !page.Done || page.Narrowed != 0 || len(page.Failed) != 0 {
		t.Fatalf("the sweep acted on a retained key after the cutoff: narrowed=%d failed=%d err=%v", page.Narrowed, len(page.Failed), err)
	}
	assertStoredKeyState(t, x.f.ctx, x.f.pool, baselineTenant, x.decision.KeyID, apikey.KeyActive, x.decision.ExpectedKeyVersion, x.decision.ExpectedAuthorityVersion)
	if until, enabled, _ := retainedChild(t, x.f, retained.ID); !until.Equal(cutoff) || !enabled {
		t.Fatal("the sweep rewrote the retained row")
	}
	read := x.request
	read.AttemptID, read.RequiredPermissions, read.DebitAmount = apikey.VerificationAttemptID(commandID(t)), []string{"invoice.read"}, 0
	if out, err := selected.VerifyAndConsume(x.f.ctx, read); !errors.Is(err, apikey.ErrDenied) && (err == nil || out.Result != nil) {
		t.Fatal("a retained key verified after the cutoff", err)
	}
}

// A disabled retained row before the cutoff is reported, not skipped: the
// sweep lists the stale retained key in Failed with a denial, finishes the
// page and writes nothing. Outside coordinated work a disabled row and a
// mismatched retained deployment are the same denial, and a silent skip would
// hide the misconfiguration.
func TestRetainedRevisionSweepReportsDisabledRow(t *testing.T) {
	x := setupReductionFixture(t, nil, apikey.PermissionReductionNarrow)
	cutoff := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	selected, current := adoptRevisionUntil(t, x.f, x.c, apikey.ConfigurationVerifyOnly, cutoff)
	retained := current.RetainedRevision.Configuration.Spec()
	tag, err := x.f.pool.Raw().Exec(x.f.ctx, `UPDATE identity_api_keys.retained_revision SET enabled=false WHERE tenant_id=$1 AND configuration_id=$2 AND enabled`, baselineTenant, retained.ID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retained row was not disabled", err)
	}
	events := narrowingEvents(t, x.f)
	page, err := narrowingSweeper(t, selected, nil).NarrowStalePermissions(x.f.ctx, apikeypg.PermissionNarrowingCursor{}, 16)
	if !page.Done || page.Narrowed != 0 || len(page.Failed) != 1 || page.Failed[0].KeyID != x.decision.KeyID || !errors.Is(page.Failed[0].Err, apikey.ErrDenied) || !errors.Is(err, page.Failed[0].Err) {
		t.Fatalf("a disabled retained row was not reported: narrowed=%d failed=%d err=%v", page.Narrowed, len(page.Failed), err)
	}
	assertStoredKeyState(t, x.f.ctx, x.f.pool, baselineTenant, x.decision.KeyID, apikey.KeyActive, x.decision.ExpectedKeyVersion, x.decision.ExpectedAuthorityVersion)
	if narrowingEvents(t, x.f) != events {
		t.Fatal("a reported key wrote an event")
	}
}
