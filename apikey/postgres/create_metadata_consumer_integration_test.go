//go:build integration

package postgres_test

import "testing"

func TestGenuineOrganizationCreationMetadataBoundToOriginalWork(t *testing.T) {
	proveGenuineOrganizationKeySurvivesCreatorRemoval(t, false, true)
}
