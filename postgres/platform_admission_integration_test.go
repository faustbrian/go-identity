//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

// platformTestAdmission reads through the Work, as a session store recheck
// does, and answers with err.
func platformTestAdmission(calls *int, err error) PlatformAdmission {
	return func(ctx context.Context, w Work) error {
		*calls++
		rows, qerr := w.Query(ctx, `SELECT 1`)
		if qerr != nil {
			return qerr
		}
		rows.Close()
		return err
	}
}

func TestPlatformAdmissionRunsInsideEveryCommand(t *testing.T) {
	f := newPlatformStatementFixture(t)
	var calls int
	admit := platformTestAdmission(&calls, nil)
	created, err := f.service.CreatePermissionStatement(f.ctx, PlatformStatementCreateRequest{IdempotencyKey: platformKey(t, "admitted"), Actor: platformActor("root"), Statement: platformBody("invoice.read"), Admission: admit})
	if err != nil || calls != 1 {
		t.Fatal("admitted create", created, err, calls)
	}
	if _, err := f.service.CreateRole(f.ctx, PlatformRoleCreateRequest{IdempotencyKey: platformKey(t, "role"), Actor: platformActor("root"), RoleID: "billing.reader", Name: "Billing reader", StatementIDs: []authorization.StatementID{created.Statement.StatementID}, Admission: admit}); err != nil || calls != 2 {
		t.Fatal("admitted role create", err, calls)
	}
	f.holdRole(t, "tenant-a", "u1", `["billing.reader"]`)
	delete := PlatformRoleDeleteRequest{Actor: platformActor("root"), RoleID: "billing.reader", ExpectedVersion: 1, Admission: admit}
	for step, want := range []PlatformDeletionPhase{PlatformDeletionRetiring, PlatformDeletionDraining, PlatformDeletionDeleted} {
		out, err := f.service.DeleteRole(f.ctx, delete)
		if err != nil || out.Phase != want {
			t.Fatal("admitted delete step", step, out, err)
		}
	}
	// Retire, the one holder's drain command and remove each ran it.
	if calls != 5 {
		t.Fatal("admission not run inside every command", calls)
	}
}

func TestPlatformAdmissionRefusalIsJournaled(t *testing.T) {
	f := newPlatformStatementFixture(t)
	var calls int
	request := PlatformStatementCreateRequest{IdempotencyKey: platformKey(t, "refused"), Actor: platformActor("root"), Statement: platformBody("invoice.read"), Admission: platformTestAdmission(&calls, identity.ForbiddenError{})}
	for attempt := range 2 {
		if _, err := f.service.CreatePermissionStatement(f.ctx, request); !errors.Is(err, ErrPlatformSessionRefused) || !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("session refusal", attempt, err)
		}
	}
	// The retry replayed the journaled refusal without running again.
	if calls != 1 || f.versions(t) != 1 {
		t.Fatal("refused create", calls, f.versions(t))
	}
	outage := request
	outage.IdempotencyKey = platformKey(t, "outage")
	outage.Admission = platformTestAdmission(&calls, identity.UnavailableError{})
	if _, err := f.service.CreatePermissionStatement(f.ctx, outage); !errors.As(err, new(identity.UnavailableError)) || errors.Is(err, ErrPlatformSessionRefused) {
		t.Fatal("admission outage", err)
	}
}

func TestPlatformAdmissionRefusalStopsTheDrain(t *testing.T) {
	f := newPlatformStatementFixture(t)
	if _, err := f.createRole(t, "reader", "billing.reader", "Billing reader"); err != nil {
		t.Fatal(err)
	}
	f.holdRole(t, "tenant-a", "u1", `["billing.reader"]`)
	f.holdRole(t, "tenant-b", "u2", `["billing.reader"]`)
	if _, err := f.deleteRole(t, "root", "billing.reader", 1, ""); err != nil {
		t.Fatal(err)
	}
	var calls int
	out, err := f.service.DeleteRole(f.ctx, PlatformRoleDeleteRequest{Actor: platformActor("root"), RoleID: "billing.reader", ExpectedVersion: 1, Admission: platformTestAdmission(&calls, identity.ForbiddenError{})})
	if !errors.Is(err, ErrPlatformSessionRefused) || out.Rewritten != 0 || out.BlockedTenants != 0 || out.Holders != 2 || calls != 1 {
		t.Fatal("drain with a refused session", out, err, calls)
	}
}

func TestPlatformDrainRetriesAfterASessionRefusal(t *testing.T) {
	f := newPlatformStatementFixture(t)
	if _, err := f.createRole(t, "reader", "billing.reader", "Billing reader"); err != nil {
		t.Fatal(err)
	}
	f.holdRole(t, "tenant-a", "u1", `["billing.reader"]`)
	if _, err := f.deleteRole(t, "root", "billing.reader", 1, ""); err != nil {
		t.Fatal(err)
	}
	var calls int
	refused := PlatformRoleDeleteRequest{Actor: platformActor("root"), RoleID: "billing.reader", ExpectedVersion: 1, Admission: platformTestAdmission(&calls, identity.ForbiddenError{})}
	if _, err := f.service.DeleteRole(f.ctx, refused); !errors.Is(err, ErrPlatformSessionRefused) {
		t.Fatal("refused drain", err)
	}
	// The refused attempt does not block the holder for a valid session.
	out, err := f.deleteRole(t, "root", "billing.reader", 1, "")
	if err != nil || out.Rewritten != 1 || out.Holders != 0 {
		t.Fatal("drain after a refused attempt", out, err)
	}
}

// TestPlatformDrainFencesAStaleHolderRead drains a holder, then replays a
// rewrite read at the holder's old authority version: the Work refuses it
// and only the first rewrite is recorded.
func TestPlatformDrainFencesAStaleHolderRead(t *testing.T) {
	f := newPlatformStatementFixture(t)
	if _, err := f.createRole(t, "reader", "billing.reader", "Billing reader"); err != nil {
		t.Fatal(err)
	}
	f.holdRole(t, "tenant-a", "u1", `["billing.reader"]`)
	if _, err := f.deleteRole(t, "root", "billing.reader", 1, ""); err != nil {
		t.Fatal(err)
	}
	if out, err := f.deleteRole(t, "root", "billing.reader", 1, ""); err != nil || out.Rewritten != 1 {
		t.Fatal("drain", out, err)
	}
	var start string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT command_id FROM identity.platform_deletion_starts WHERE item_id='billing.reader'`).Scan(&start); err != nil {
		t.Fatal(err)
	}
	p := &platformPhase{service: f.service, action: platformRoleDeleteAction, actorSubject: platformActor("root"), record: "billing.reader"}
	if err := f.service.authorize(f.ctx, p, ""); err != nil {
		t.Fatal(err)
	}
	d := platformDeletion{kind: "role", action: platformRoleDeleteAction, id: "billing.reader", from: 1}
	stale := adminAssignment{roles: []authorization.RoleID{"billing.reader"}, statements: []authorization.StatementID{}}
	if err := f.service.rewriteHolder(f.ctx, p, d, identity.CommandID(start), "tenant-a", "u1", 1, stale); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("stale rewrite admitted", err)
	}
	var updates int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.user_role_assignment_updates WHERE tenant_id='tenant-a' AND user_id='u1'`).Scan(&updates); err != nil || updates != 1 {
		t.Fatal("rewrite applied twice", updates, err)
	}
}
