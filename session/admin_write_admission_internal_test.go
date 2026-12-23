package session

import (
	"reflect"
	"testing"
	"time"
)

// AdminRoleSetAdmission(deletion) and AdminUserDeleteAdmission(roles) do not
// compile: each admission's field has its own state type. This test pins
// that property so a refactor back to one shared field type fails here.
func TestAdminWriteAdmissionsAreNotConvertible(t *testing.T) {
	roles, deletion := reflect.TypeFor[AdminRoleSetAdmission](), reflect.TypeFor[AdminUserDeleteAdmission]()
	if roles.ConvertibleTo(deletion) || deletion.ConvertibleTo(roles) {
		t.Fatal("one administrator write admission converts to another")
	}
}

// State prepared for one operation is refused by every accessor of another
// operation's admission, even when it reaches that admission's wrapper.
func TestAdminWriteAdmissionRefusesAnotherOperationsState(t *testing.T) {
	foreign := adminWriteAdmissionState{operation: adminUserDeleteOperation, tenant: "tenant-a", actor: "operator", intent: [32]byte{1}}
	roles := AdminRoleSetAdmission{state: &adminRoleSetAdmissionState{foreign}}
	if _, _, ok := roles.Actor(); ok || roles.Intent() != ([32]byte{}) || roles.Caller() != (Session{}) || roles.CSRFToken() != (CSRFToken{}) || !roles.ValidUntil().IsZero() || roles.Validate(nil, time.Now()) == nil {
		t.Fatal("role set admission used deletion state")
	}
	foreign.operation = adminRoleSetOperation
	deletion := AdminUserDeleteAdmission{state: &adminUserDeleteAdmissionState{foreign}}
	if _, _, ok := deletion.Actor(); ok || deletion.Intent() != ([32]byte{}) || deletion.Caller() != (Session{}) || deletion.CSRFToken() != (CSRFToken{}) || !deletion.ValidUntil().IsZero() || deletion.Validate(nil, time.Now()) == nil {
		t.Fatal("deletion admission used role set state")
	}
	// The matching operation is accepted by the same accessors.
	foreign.operation = adminUserDeleteOperation
	deletion = AdminUserDeleteAdmission{state: &adminUserDeleteAdmissionState{foreign}}
	if _, _, ok := deletion.Actor(); !ok || deletion.Intent() != ([32]byte{1}) {
		t.Fatal("deletion admission refused its own state")
	}
}
