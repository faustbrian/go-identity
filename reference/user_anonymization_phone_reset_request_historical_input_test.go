package reference

import (
	"database/sql"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
)

func TestPhoneResetHistoricalInputRetirementRequiresModernWriter(t *testing.T) {
	n := &UserAnonymizationConfiguration{}
	c := StoreConfiguration{UserAnonymization: n}
	if err := validatePhoneResetHistoricalInputSelection(c); err != nil {
		t.Fatalf("default selection: %v", err)
	}
	if n.phoneResetHistoricalInputHistorySelected() {
		t.Fatal("default selection enabled historical retirement history")
	}
	n.EnablePhonePasswordResetRequestHistoricalInputRetirement = true
	if err := validatePhoneResetHistoricalInputSelection(c); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatalf("accepted without a native phone reset owner: %v", err)
	}
	c.PhonePasswordReset = &PhonePasswordResetConfiguration{}
	if err := validatePhoneResetHistoricalInputSelection(c); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatalf("accepted a legacy writer after cutover: %v", err)
	}
	c.PhonePasswordReset.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance = true
	if err := validatePhoneResetHistoricalInputSelection(c); err != nil || !n.phoneResetHistoricalInputHistorySelected() {
		t.Fatalf("modern selected history unavailable: %v", err)
	}
	n.EnablePhonePasswordResetRequestHistoricalInputRetirement = false
	n.RetainPhonePasswordResetRequestHistoricalInputRetirementHistory = true
	if err := validatePhoneResetHistoricalInputSelection(c); err != nil || !n.phoneResetHistoricalInputHistorySelected() {
		t.Fatalf("retain-only modern history unavailable: %v", err)
	}
	c.PhonePasswordReset.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance = false
	if err := validatePhoneResetHistoricalInputSelection(c); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatalf("retain-only selection allowed a legacy writer after cutover: %v", err)
	}
}

func TestPhoneResetHistoricalInputLedgerNamesAcceptedByNativeRunner(t *testing.T) {
	backend, err := migrationdb.New(new(sql.DB))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		phoneResetPreparationHistory,
		UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationNamespace,
		UserAnonymizationPhoneResetRequestHistoricalInputDiscoveryMigrationNamespace,
		UserAnonymizationPhoneResetRequestModernInputRetirementMigrationNamespace,
	} {
		if _, err := backend.ForNamespace(name); err != nil {
			t.Errorf("native runner rejected migration namespace %q: %v", name, err)
		}
	}
}

func TestPhoneResetHistoricalDiscoveryRequiresExactRetirement(t *testing.T) {
	n := &UserAnonymizationConfiguration{EnablePhonePasswordResetRequestHistoricalInputDiscovery: true}
	c := StoreConfiguration{UserAnonymization: n, PhonePasswordReset: &PhonePasswordResetConfiguration{}}
	c.PhonePasswordReset.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance = true
	if err := validatePhoneResetHistoricalInputSelection(c); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatalf("discovery selected without exact retirement: %v", err)
	}
	n.EnablePhonePasswordResetRequestHistoricalInputRetirement = true
	if err := validatePhoneResetHistoricalInputSelection(c); err != nil || !n.phoneResetHistoricalDiscoveryHistorySelected() {
		t.Fatalf("discovery with its required retirement profile: %v", err)
	}
	n.EnablePhonePasswordResetRequestHistoricalInputRetirement = false
	n.EnablePhonePasswordResetRequestHistoricalInputDiscovery = false
	n.RetainPhonePasswordResetRequestHistoricalInputDiscoveryHistory = true
	if err := validatePhoneResetHistoricalInputSelection(c); err != nil || !n.phoneResetHistoricalDiscoveryHistorySelected() ||
		!n.phoneResetHistoricalInputHistorySelected() || !n.phoneResetRequestInputHistorySelected() {
		t.Fatalf("retained discovery lost an installed predecessor: %v", err)
	}
}

func TestPhoneResetModernInputSelectionRetainsPredecessorsWithoutLegacyDispatch(t *testing.T) {
	n := &UserAnonymizationConfiguration{EnablePhonePasswordResetRequestModernInputRetirement: true}
	c := StoreConfiguration{UserAnonymization: n, PhonePasswordReset: &PhonePasswordResetConfiguration{}}
	if err := validatePhoneResetHistoricalInputSelection(c); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatalf("modern dispatch accepted a legacy writer: %v", err)
	}
	c.PhonePasswordReset.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance = true
	for _, enable := range []bool{true, false} {
		n.EnablePhonePasswordResetRequestModernInputRetirement = enable
		n.RetainPhonePasswordResetRequestModernInputRetirementHistory = !enable
		if err := validatePhoneResetHistoricalInputSelection(c); err != nil || !n.phoneResetModernInputHistorySelected() ||
			!n.phoneResetHistoricalInputHistorySelected() || !n.phoneResetRequestInputHistorySelected() ||
			n.EnablePhonePasswordResetRequestHistoricalInputRetirement || n.EnablePhonePasswordResetRequestInputSweep {
			t.Fatalf("modern profile silently selected legacy work or dropped required history: %v", err)
		}
	}
}
