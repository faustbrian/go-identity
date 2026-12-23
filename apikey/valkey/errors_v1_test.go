package apikeyvalkey

import (
	"errors"
	"fmt"
	"testing"
)

// The exported errors carry the v1 contract identities and keep sentinel
// matching through wrapping; a topology refusal also matches ErrUnavailable.
func TestErrorsCarryV1Identities(t *testing.T) {
	for want, err := range map[string]error{
		"identity.apikey.valkey.unavailable":          ErrUnavailable,
		"identity.apikey.valkey.unsupported_topology": ErrUnsupportedTopology,
	} {
		if err.Error() != want {
			t.Fatal("error identity is not the v1 identity", err.Error(), want)
		}
		if !errors.Is(fmt.Errorf("wrapped: %w", err), err) {
			t.Fatal("wrapped error lost sentinel matching", want)
		}
	}
	if errors.Is(ErrUnsupportedTopology, ErrUnavailable) || errors.Is(ErrUnavailable, ErrUnsupportedTopology) {
		t.Fatal("distinct v1 sentinels matched each other")
	}
	refused := error(unsupportedTopologyError{})
	if !errors.Is(refused, ErrUnsupportedTopology) || !errors.Is(refused, ErrUnavailable) || errors.Is(refused, ErrInvalidInput) || refused.Error() != ErrUnsupportedTopology.Error() {
		t.Fatal("topology refusal lost its classification", refused)
	}
}
