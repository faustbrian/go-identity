package magiclinkhttp

import (
	"testing"

	"github.com/faustbrian/go-identity/session"
)

// OverrideDeliveryMetadata hands consume delivery zero magic-link metadata
// until t ends. Tests using it must not call t.Parallel().
func OverrideDeliveryMetadata(t testing.TB) {
	t.Helper()
	original := deliveryMetadataStep
	deliveryMetadataStep = func(session.MagicLinkAuthentication) session.MagicLinkAuthentication {
		return session.MagicLinkAuthentication{}
	}
	t.Cleanup(func() { deliveryMetadataStep = original })
}

// OverrideRevealedCSRF replaces a revealed synchronizer wire with wire until
// t ends. Tests using it must not call t.Parallel().
func OverrideRevealedCSRF(t testing.TB, wire string) {
	t.Helper()
	original := revealedCSRFStep
	revealedCSRFStep = func(string) string { return wire }
	t.Cleanup(func() { revealedCSRFStep = original })
}

// OverrideRevealedWire replaces a revealed session wire with wire until t
// ends. Tests using it must not call t.Parallel().
func OverrideRevealedWire(t testing.TB, wire string) {
	t.Helper()
	original := revealedWireStep
	revealedWireStep = func(string) string { return wire }
	t.Cleanup(func() { revealedWireStep = original })
}
