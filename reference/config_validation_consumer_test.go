package reference_test

import (
	"slices"
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

func TestReferenceConfigValidationPublicConsumer(t *testing.T) {
	report := reference.ValidateConfig(reference.ReferenceConfig{}, reference.ReferenceDependencies{}, reference.FeatureSet{})
	if report.Valid || report.ConstructionChecked || !slices.Contains(report.Failures, reference.ConfigValidationGraph) {
		t.Fatalf("empty deployment unexpectedly passed: %v", report)
	}
}
