package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestOrganizationMFAReadSelectionRejectsMissingAuthority(t *testing.T) {
	_, err := ComposeStoresWithOrganizationMFAReads(StoreConfiguration{}, ReferenceDependencies{}, OrganizationMFAReadConfiguration{Get: true})
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "reference_http_organization_mfa_reads" {
		t.Fatalf("selecting MFA organization reads without the native authority must fail: %v", err)
	}
}
