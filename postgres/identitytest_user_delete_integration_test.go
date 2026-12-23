//go:build integration

package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// The helper runs the fixture's real AdminUserDeleteService: the deletion is
// admitted natively, stays inside the fixture's own database (a second
// fixture with the same user IDs is untouched), is replayed on the same
// request, and refusals change nothing.
func TestIdentitytestUserDeletePostgres(t *testing.T) {
	f := newAdminDeleteFixture(t)
	other := newAdminDeleteFixture(t)
	original := f.request(t, "operator", "target", "identitytest-delete")

	got, err := identitytest.IdentitytestUserDelete(t, f.ctx, f.service, identitytest.UserDeleteRequest(original))
	if err != nil || got.Validate(original) != nil || got.LegalHold {
		t.Fatal("native deletion through the helper failed", err)
	}
	assertTarget := func() {
		t.Helper()
		cascades, receipts, status, disposition := f.written(t, "target")
		if cascades != 1 || receipts != 1 || status != "suspended" || disposition != "deletion-pending" {
			t.Fatal("native pending admission", cascades, receipts, status, disposition)
		}
	}
	assertTarget()
	if len(f.lifecycle.records) != 1 || f.lifecycle.records[0].CascadeID != got.CascadeID {
		t.Fatal("native deletion emitted another lifecycle event", len(f.lifecycle.records))
	}

	// An exact repeat replays the original receipt without a second write.
	replay, err := identitytest.IdentitytestUserDelete(t, f.ctx, f.service, identitytest.UserDeleteRequest(original))
	if err != nil || replay != got {
		t.Fatal("exact repeat changed the native receipt", err)
	}
	assertTarget()

	// A fresh command against stale versions conflicts and writes nothing.
	stale := f.request(t, "operator", "reader", "identitytest-stale")
	stale.ExpectedUserVersion++
	if _, err := identitytest.IdentitytestUserDelete(t, f.ctx, f.service, identitytest.UserDeleteRequest(stale)); adminDeleteKind(err) != identity.AdminUserDeleteConflict {
		t.Fatal("stale expected version was not refused natively", err)
	}
	// A non-administrator actor is refused before writing.
	denied := f.request(t, "reader", "suspended", "identitytest-denied")
	if _, err := identitytest.IdentitytestUserDelete(t, f.ctx, f.service, identitytest.UserDeleteRequest(denied)); adminDeleteKind(err) != identity.AdminUserDeleteForbidden {
		t.Fatal("non-administrator was not refused natively", err)
	}
	for user, want := range map[string]string{"reader": "active", "suspended": "suspended"} {
		if cascades, receipts, status, disposition := f.written(t, user); cascades != 0 || receipts != 0 || status != want || disposition == "deletion-pending" {
			t.Fatal("refused deletion wrote state", user, cascades, receipts, status, disposition)
		}
	}
	if len(f.lifecycle.records) != 1 {
		t.Fatal("refused deletions emitted lifecycle events", len(f.lifecycle.records))
	}
	// The same IDs in an independent fixture database were not deleted.
	if cascades, receipts, status, _ := other.written(t, "target"); cascades != 0 || receipts != 0 || status != "active" || len(other.lifecycle.records) != 0 {
		t.Fatal("deletion leaked into another fixture", cascades, receipts, status)
	}

	// Misuse: the helper cannot tell which fixture a deleter belongs to, so the
	// deleter alone selects the namespace. Submitting this fixture's request
	// through the other fixture's owner deletes there instead, and leaves this
	// fixture's admission and receipt unchanged. Both fixtures share a key
	// authority, so the derived command ID may match; the stores stay apart.
	crossed, err := identitytest.IdentitytestUserDelete(t, other.ctx, other.service, identitytest.UserDeleteRequest(original))
	if err != nil || crossed.Validate(original) != nil {
		t.Fatal("cross-fixture submission was not admitted by the other owner", err)
	}
	if cascades, receipts, status, _ := other.written(t, "target"); cascades != 1 || receipts != 1 || status != "suspended" {
		t.Fatal("other fixture did not admit its own deletion", cascades, receipts, status)
	}
	assertTarget()
	if replay, err := identitytest.IdentitytestUserDelete(t, f.ctx, f.service, identitytest.UserDeleteRequest(original)); err != nil || replay != got {
		t.Fatal("cross-fixture submission changed this fixture's receipt", err)
	}
}
