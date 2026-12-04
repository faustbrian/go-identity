package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestAuditRetentionPolicyAdministrationIsOptIn(t *testing.T) {
	state := &storeState{lifetime: context.Background(), features: &featureState{composed: true, ready: true, timeout: time.Second}}
	var unavailable identity.UnavailableError
	if out, err := (FeatureSet{state: state}).AuditRetentionPolicyUpdate(t.Context(), AuditRetentionPolicyUpdateRequest{}); out != (AuditRetentionPolicyUpdateResult{}) || !errors.As(err, &unavailable) {
		t.Fatal("unselected Reference graph exposed the audit policy update operation", err)
	}
	var invalid identity.InvalidInputError
	config := StoreConfiguration{AuditRetentionPolicyAdministration: &AuditRetentionPolicyAdministrationConfiguration{}}
	if err := validateAuditRetentionPolicyAdministrationSelection(config); !errors.As(err, &invalid) || invalid.Field != "reference_audit_retention_policy_administration" {
		t.Fatal("audit policy update selected without the native password/TOTP graph", err)
	}
}
