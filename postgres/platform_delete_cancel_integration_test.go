//go:build integration

package postgres

import (
	"errors"
	"reflect"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

func (f *platformStatementFixture) cancelRoleDelete(t *testing.T, actor string, id authorization.RoleID, from uint64) (PlatformDeletionResult, error) {
	t.Helper()
	return f.service.CancelRoleDelete(f.ctx, PlatformRoleDeleteCancelRequest{Actor: platformActor(actor), RoleID: id, ExpectedVersion: from})
}

func (f *platformStatementFixture) roleState(t *testing.T, id string) (int64, bool) {
	t.Helper()
	var version int64
	var retiring bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version,retiring FROM identity.platform_roles WHERE role_id=$1`, id).Scan(&version, &retiring); err != nil {
		t.Fatal(err)
	}
	return version, retiring
}

// A cancel abandons a draining role delete: the role stops retiring at a new
// version, the holder the drain already rewrote keeps the replacement, the
// replacement is no longer pinned and the abandoned delete cannot continue.
func TestPlatformRoleDeleteCancelAbandonsTheDelete(t *testing.T) {
	f := newPlatformStatementFixture(t)
	for _, id := range []authorization.RoleID{"billing.reader", "billing.other"} {
		if _, err := f.createRole(t, "create-"+string(id), id, "Role"); err != nil {
			t.Fatal(err)
		}
	}
	f.holdRole(t, "tenant-a", "u1", `["billing.reader"]`)
	if out, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.other"); err != nil || out.Phase != PlatformDeletionRetiring {
		t.Fatal("retire", out, err)
	}
	if out, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.other"); err != nil || out.Phase != PlatformDeletionDraining || out.Rewritten != 1 {
		t.Fatal("drain", out, err)
	}
	if _, err := f.cancelRoleDelete(t, "reader", "billing.reader", 1); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("unauthorized cancel", err)
	}
	before := f.checkDigest(t)
	cancelled, err := f.cancelRoleDelete(t, "root", "billing.reader", 1)
	if err != nil || cancelled.Phase != PlatformDeletionCancelled || cancelled.PolicyVersion != before+1 || f.checkDigest(t) != before+1 {
		t.Fatal("cancel", cancelled, err)
	}
	if version, retiring := f.roleState(t, "billing.reader"); version != 3 || retiring {
		t.Fatal("cancelled role still retires or kept its version", version, retiring)
	}
	var roles string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT role_ids::text FROM identity.user_role_assignments WHERE tenant_id='tenant-a' AND user_id='u1'`).Scan(&roles); err != nil || roles != `["billing.other"]` {
		t.Fatal("the drained holder did not keep the replacement", roles, err)
	}
	if again, err := f.cancelRoleDelete(t, "root", "billing.reader", 1); err != nil || !reflect.DeepEqual(again, cancelled) {
		t.Fatal("repeat cancel", again, err)
	}
	if _, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.other"); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("abandoned delete continued", err)
	}
	// The abandoned delete no longer pins its replacement.
	if out, err := f.deleteRole(t, "root", "billing.other", 1, ""); err != nil || out.Phase != PlatformDeletionRetiring {
		t.Fatal("replacement still pinned", out, err)
	}
	// A new delete starts from the role's new version, and the abandoned one
	// stays superseded even though the role retires again.
	if out, err := f.deleteRole(t, "root", "billing.reader", 3, ""); err != nil || out.Phase != PlatformDeletionRetiring {
		t.Fatal("new delete after cancel", out, err)
	}
	if _, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.other"); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("superseded delete continued", err)
	}
	if again, err := f.cancelRoleDelete(t, "root", "billing.reader", 1); err != nil || !reflect.DeepEqual(again, cancelled) {
		t.Fatal("repeat cancel after a new delete", again, err)
	}
	if out, err := f.deleteRole(t, "root", "billing.reader", 3, ""); err != nil || out.Phase != PlatformDeletionDeleted {
		t.Fatal("new delete finished", out, err)
	}
	if _, err := f.cancelRoleDelete(t, "root", "billing.reader", 3); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("finished delete cancelled", err)
	}
	var cancels int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.platform_deletion_cancels WHERE item_id='billing.reader' AND from_version=1`).Scan(&cancels); err != nil || cancels != 1 {
		t.Fatal("cancel history", cancels, err)
	}
}

func TestPlatformDeleteCancelRefusals(t *testing.T) {
	f := newPlatformStatementFixture(t)
	if _, err := f.createRole(t, "create", "billing.reader", "Role"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.cancelRoleDelete(t, "root", "billing.reader", 1); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("cancel of a delete that never started", err)
	}
	if _, err := f.cancelRoleDelete(t, "root", PlatformAdministratorRoleID, 1); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("cancel of a built-in role", err)
	}
	if _, err := f.service.CancelRoleDelete(f.ctx, PlatformRoleDeleteCancelRequest{Actor: platformActor("root"), RoleID: "billing.reader"}); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("zero version", err)
	}
	// A definite refusal reserves no command.
	var commands int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.platform_deletion_cancels`).Scan(&commands); err != nil || commands != 0 {
		t.Fatal("refused cancel wrote history", commands, err)
	}
}

func TestPlatformStatementDeleteCancel(t *testing.T) {
	f := newPlatformStatementFixture(t)
	a, _ := f.twoStatements(t)
	if out, err := f.deleteStatement(t, a, 1, false); err != nil || out.Phase != PlatformDeletionRetiring {
		t.Fatal("retire statement", out, err)
	}
	cancelled, err := f.service.CancelPermissionStatementDelete(f.ctx, PlatformStatementDeleteCancelRequest{Actor: platformActor("root"), StatementID: a, ExpectedVersion: 1})
	if err != nil || cancelled.Phase != PlatformDeletionCancelled || f.checkDigest(t) != cancelled.PolicyVersion {
		t.Fatal("cancel statement delete", cancelled, err)
	}
	var version int64
	var retiring bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version,retiring FROM identity.platform_statements WHERE statement_id=$1`, string(a)).Scan(&version, &retiring); err != nil || version != 3 || retiring {
		t.Fatal("cancelled statement still retires", version, retiring, err)
	}
	if _, err := f.deleteStatement(t, a, 1, false); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("abandoned statement delete continued", err)
	}
}

// Deletes never read the cancel history, so they work before its migration is
// installed; a cancel without it fails closed.
func TestPlatformDeleteCancelWithoutItsMigration(t *testing.T) {
	f := newPlatformStatementFixture(t)
	if _, err := f.createRole(t, "create", "billing.reader", "Role"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TABLE identity.platform_deletion_cancels`); err != nil {
		t.Fatal(err)
	}
	if out, err := f.deleteRole(t, "root", "billing.reader", 1, ""); err != nil || out.Phase != PlatformDeletionRetiring {
		t.Fatal("delete needed the cancel history", out, err)
	}
	if _, err := f.cancelRoleDelete(t, "root", "billing.reader", 1); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("cancel without its migration did not fail closed", err)
	}
	if out, err := f.deleteRole(t, "root", "billing.reader", 1, ""); err != nil || out.Phase != PlatformDeletionDeleted {
		t.Fatal("delete after a failed cancel", out, err)
	}
}
