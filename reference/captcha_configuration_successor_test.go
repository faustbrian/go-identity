package reference_test

import (
	"testing"

	reference "github.com/faustbrian/go-identity/reference"
)

func TestManagedCaptchaConfigurationRequiresExplicitComposition(t *testing.T) {
	if control, err := reference.NewManagedCaptchaConfiguration(reference.ManagedCaptchaConfiguration{}, reference.ReferenceDependencies{}); err == nil || control != (reference.ManagedCaptchaConfigurationControls{}) {
		t.Fatal("an absent managed site and caller obtained configuration controls")
	}
	source := reference.ManagedCaptchaConfigurationMigrationSource{}
	if history, err := source.Load(t.Context()); err == nil || len(history) != 0 {
		t.Fatal("unselected configuration produced a deployment history")
	}
}
