package reference

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The audit store is always composed, so a user anonymization graph without
// the audit consumer's keys is refused rather than left pending forever.
func TestUserAnonymizationAuditIsMandatory(t *testing.T) {
	_, _, err := composeUserAnonymizationAudit(ReferenceDependencies{}, &UserAnonymizationConfiguration{}, time.Second)
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_audit" {
		t.Fatal("a graph without audit keys composed", err)
	}
}
