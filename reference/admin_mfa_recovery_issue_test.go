package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

func TestAdminMFARecoveryIssueSelectionRequiresNativePasswordTOTPOwners(t *testing.T) {
	if err := validateAdminMFARecoveryIssueSelection(StoreConfiguration{}, nil); err != nil {
		t.Fatal("unselected native recovery changed graph construction", err)
	}
	var invalid identity.InvalidInputError
	err := validateAdminMFARecoveryIssueSelection(StoreConfiguration{}, &AdminMFARecoveryIssueConfiguration{})
	if !errors.As(err, &invalid) || invalid.Field != "reference_admin_mfa_recovery_issue" {
		t.Fatal("selected recovery accepted absent password/TOTP owners", err)
	}
}

func TestAdminMFARecoveryIssueUnavailableGraphsFailClosed(t *testing.T) {
	for _, test := range []struct {
		name  string
		state *storeState
	}{
		{"zero", nil},
		{"unselected", &storeState{lifetime: context.Background(), features: &featureState{composed: true, ready: true, timeout: time.Second}}},
		{"closed", &storeState{closed: true, features: &featureState{composed: true}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var unavailable identity.UnavailableError
			handle, err := (FeatureSet{state: test.state}).AdminMFARecoveryIssue()
			if handle != nil || !errors.As(err, &unavailable) {
				t.Fatal("unavailable graph returned an issuance handle", err)
			}
		})
	}
	var service *AdminMFARecoveryIssueService
	var unavailable identity.UnavailableError
	approval, err := service.Capture(t.Context(), session.GetRequest{}, session.CSRFToken{}, identity.IdempotencyKey{}, mfa.AdminMFARecoveryIssueIntent{})
	if approval != (mfa.AdminMFARecoveryIssueApprovalReference{}) || !errors.As(err, &unavailable) {
		t.Fatal("zero service captured approval", err)
	}
	result, err := service.Issue(t.Context(), session.GetRequest{}, session.CSRFToken{}, identity.IdempotencyKey{}, mfa.AdminMFARecoveryIssueIntent{}, mfa.AdminMFARecoveryIssueApprovalReference{}, "192.0.2.13")
	if result != (identity.CommandResult{}) || !errors.As(err, &unavailable) {
		t.Fatal("zero service returned an issuance receipt", err)
	}
}

func TestAdminMFARecoveryIssueDoesNotUseUnavailableNativeOwners(t *testing.T) {
	state := &storeState{lifetime: context.Background(), features: &featureState{
		composed: true, ready: true, timeout: time.Second,
		adminMFARecoveryIssue: &adminMFARecoveryIssueState{},
	}}
	service, err := (FeatureSet{state: state}).AdminMFARecoveryIssue()
	if err != nil {
		t.Fatal("construct selected handle", err)
	}
	var unavailable identity.UnavailableError
	approval, err := service.Capture(t.Context(), session.GetRequest{}, session.CSRFToken{}, identity.IdempotencyKey{}, mfa.AdminMFARecoveryIssueIntent{})
	if approval != (mfa.AdminMFARecoveryIssueApprovalReference{}) || !errors.As(err, &unavailable) {
		t.Fatal("missing capture owner returned a locator", err)
	}
	result, err := service.Issue(t.Context(), session.GetRequest{}, session.CSRFToken{}, identity.IdempotencyKey{}, mfa.AdminMFARecoveryIssueIntent{}, mfa.AdminMFARecoveryIssueApprovalReference{}, "192.0.2.13")
	if result != (identity.CommandResult{}) || !errors.As(err, &unavailable) || state.active != 0 {
		t.Fatal("missing issue owner returned a receipt or retained a call", err)
	}
	state.closed = true
	if _, err := service.Capture(t.Context(), session.GetRequest{}, session.CSRFToken{}, identity.IdempotencyKey{}, mfa.AdminMFARecoveryIssueIntent{}); !errors.As(err, &unavailable) {
		t.Fatal("retained handle accepted a closed graph", err)
	}
}

func TestAdminMFARecoveryIssueConfigurationDoesNotExportCustody(t *testing.T) {
	config := AdminMFARecoveryIssueConfiguration{PreparationKey: "sensitive-key-selector"}
	if fmt.Sprintf("%+v", config) != "reference.AdminMFARecoveryIssueConfiguration(redacted)" {
		t.Fatal("configuration formatting disclosed custody")
	}
	if wire, err := json.Marshal(config); err == nil || len(wire) != 0 {
		t.Fatal("configuration JSON exported custody")
	}
	if wire, err := config.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("configuration text exported custody")
	}
}
