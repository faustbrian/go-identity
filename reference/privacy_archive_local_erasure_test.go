package reference

import (
	"errors"
	"runtime"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyArchiveErasureIsNotDiscoveredWithoutExplicitSelection(t *testing.T) {
	stores := &storeState{features: &featureState{composed: true}}
	var unavailable identity.UnavailableError
	if owner, err := (FeatureSet{state: stores}).PrivacyArchiveErasure(); owner != nil || !errors.As(err, &unavailable) {
		t.Fatal("an unselected worker service was discovered", err)
	}
	stores.closed = true
	if owner, err := (FeatureSet{state: stores}).PrivacyArchiveErasure(); owner != nil || !errors.As(err, &unavailable) {
		t.Fatal("a closed worker service was discovered", err)
	}
}

func TestPrivacyArchiveErasureHistoryRequiresNativeArchivePrerequisites(t *testing.T) {
	var invalid identity.InvalidInputError
	if err := validatePrivacyArchiveHoldAdministrationSelection(StoreConfiguration{RetainPrivacyArchiveErasureHistory: true}); !errors.As(err, &invalid) {
		t.Fatal("erasure history accepted without native archive prerequisites", err)
	}
}

func TestPrivacyArchiveErasureRejectsUnsupportedSelection(t *testing.T) {
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		t.Skip("filesystem erasure is supported on this platform")
	}
	var invalid identity.InvalidInputError
	c := StoreConfiguration{PrivacyArchiveHoldAdministration: &PrivacyArchiveHoldAdministrationConfiguration{EnableErasure: true}}
	if err := validatePrivacyArchiveHoldAdministrationSelection(c); !errors.As(err, &invalid) || invalid.Field != "reference_archive_erasure_platform" {
		t.Fatal("erasure selection did not fail before graph composition on an unsupported platform", err)
	}
}
