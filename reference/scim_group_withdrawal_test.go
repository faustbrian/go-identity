package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestManagedSCIMGroupWithdrawalRejectsCompetingApplySelection(t *testing.T) {
	c := HTTPManagedSCIMConnectionReconcileConfiguration{
		MembershipWithdrawal: true,
		GroupWithdrawal:      &ManagedSCIMGroupWithdrawalConfiguration{},
	}
	owner, err := selectManagedSCIMConnectionReconciler(nil, nil, &c)
	var invalid identity.InvalidInputError
	if owner != nil || !errors.As(err, &invalid) || invalid.Field != managedSCIMConnectionReconcileField {
		t.Fatal("competing User/Group Apply profiles acquired an owner", err)
	}
}
