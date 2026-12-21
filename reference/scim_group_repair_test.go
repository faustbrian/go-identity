package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestManagedSCIMGroupRepairRejectsCompetingApplySelection(t *testing.T) {
	for _, c := range []HTTPManagedSCIMConnectionReconcileConfiguration{
		{MembershipWithdrawal: true, GroupRepair: &ManagedSCIMGroupRepairConfiguration{}},
		{GroupWithdrawal: &ManagedSCIMGroupWithdrawalConfiguration{}, GroupRepair: &ManagedSCIMGroupRepairConfiguration{}},
		{MembershipWithdrawal: true, GroupWithdrawal: &ManagedSCIMGroupWithdrawalConfiguration{}, GroupRepair: &ManagedSCIMGroupRepairConfiguration{}},
	} {
		owner, err := selectManagedSCIMConnectionReconciler(nil, nil, &c)
		var invalid identity.InvalidInputError
		if owner != nil || !errors.As(err, &invalid) || invalid.Field != managedSCIMConnectionReconcileField {
			t.Fatal("competing source repair/withdrawal profiles acquired a reconciliation owner", err)
		}
	}
}
