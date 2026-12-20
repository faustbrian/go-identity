package reference

import (
	"testing"

	"github.com/faustbrian/go-identity/risk/hibp"
)

func TestHIBPConfigurationScreeningRequiresActualNativeComposition(t *testing.T) {
	if owner, err := NewHIBPConfigurationScreening(nil, nil, nil); err == nil || owner != nil {
		t.Fatal("missing current native/Client owners admitted")
	}
	if owner, err := NewHIBPConfigurationScreening(&HIBPCacheScreening{}, &HIBPCacheScreening{}, nil); err == nil || owner != nil {
		t.Fatal("zero cache owner admitted")
	}
	var zero *HIBPConfigurationScreening
	if _, err := zero.Assess(t.Context(), hibp.CheckRequest{}); err == nil {
		t.Fatal("zero managed configuration screened a candidate")
	}
	var cache *HIBPCacheScreening
	if cache.ConfigurationBinding().Valid() {
		t.Fatal("zero Reference owner manufactured actual Client custody")
	}
}
