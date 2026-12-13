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

func TestOrganizationMFASelfListReadsRequireExistingMFAAuthority(t *testing.T) {
	_, err := ComposeStoresWithOrganizationMFASelfListReads(StoreConfiguration{}, ReferenceDependencies{}, OrganizationMFAReadConfiguration{})
	invalid, ok := errors.AsType[identity.InvalidInputError](err)
	if !ok || invalid.Field != "reference_http_organization_mfa_reads" {
		t.Fatalf("selecting a self-list without the native MFA owner must fail: %v", err)
	}
}
