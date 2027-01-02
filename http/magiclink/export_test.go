package magiclinkhttp

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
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

// OverrideNativeRequestActor hands the composed native request actor as its
// caller until t ends. Tests using it must not call t.Parallel().
func OverrideNativeRequestActor(t testing.TB, actor identity.ActorID) {
	t.Helper()
	original := nativeRequestStep
	nativeRequestStep = func(r magiclink.RequestRequest) magiclink.RequestRequest {
		r.Caller.Request.Subject.ID = authorization.SubjectID(actor)
		return r
	}
	t.Cleanup(func() { nativeRequestStep = original })
}

// OverrideNativeConsumeActor hands the composed native consume actor as its
// caller until t ends. Tests using it must not call t.Parallel().
func OverrideNativeConsumeActor(t testing.TB, actor identity.ActorID) {
	t.Helper()
	original := nativeConsumeStep
	nativeConsumeStep = func(r magiclink.ConsumeRequest) magiclink.ConsumeRequest {
		r.Caller.Request.Subject.ID = authorization.SubjectID(actor)
		return r
	}
	t.Cleanup(func() { nativeConsumeStep = original })
}
