package reference

import (
	"context"
	"fmt"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-oauth-server/device"
)

// OAuthDeviceConsentBoundSessions is the explicitly selected Go-only companion
// for pending device issuance bound to existing native consent. It borrows the
// genuine password session, never a caller-selected subject or consent ID. Copies
// share the StoreSet lifetime, own no resources and permit concurrent calls. The
// zero value denies; retained handles deny after StoreSet.Close.
type OAuthDeviceConsentBoundSessions struct{ state *storeState }

// OAuthDeviceConsentBoundSessions returns the companion only when
// OAuthDeviceConfiguration.ConsentBoundSessions is selected. Construction does
// no IO and selects no HTTP route. The handle can be retained before Initialize,
// but work denies until initialization succeeds and after the graph closes.
func (f FeatureSet) OAuthDeviceConsentBoundSessions() (OAuthDeviceConsentBoundSessions, error) {
	s := f.state
	if s == nil {
		return OAuthDeviceConsentBoundSessions{}, identity.InvalidInputError{Field: "reference_oauth_device_consent_bound_sessions"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.oauthDevice == nil {
		return OAuthDeviceConsentBoundSessions{}, identity.UnavailableError{}
	}
	selected := s.features.oauthDevice
	if selected.native == nil || !selected.consentBoundSessions {
		return OAuthDeviceConsentBoundSessions{}, identity.UnavailableError{}
	}
	return OAuthDeviceConsentBoundSessions{state: s}, nil
}

// Authorize issues a pending device request through the selected native owner.
// The session supplies the original subject; native state supplies the existing
// exact client/scope consent. Missing, stale or withdrawn consent fails closed,
// without falling back to unbound issuance or creating replacement consent.
// Explicit same-subject approval through the normal selected device HTTP surface
// is still required. Supply trusted network attribution and do not mutate borrowed
// inputs during the call. Reveal-once output belongs only to the caller, not logs.
// Earlier deadlines and StoreSet.Close cancel work; an error does not prove rollback.
func (o OAuthDeviceConsentBoundSessions) Authorize(ctx context.Context, request device.DeviceRequest, originalSession auth.BearerCredential) (device.Authorization, error) {
	work, done, err := o.state.enterFeature(ctx, true)
	if err != nil {
		return device.Authorization{}, err
	}
	defer done()
	return o.state.features.oauthDevice.native.AuthorizeForConsent(work, request, originalSession)
}

// Format redacts graph internals and deployment custody.
func (OAuthDeviceConsentBoundSessions) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.OAuthDeviceConsentBoundSessions(redacted)"))
}

// MarshalJSON rejects implicit runtime-custody export.
func (OAuthDeviceConsentBoundSessions) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText rejects implicit runtime-custody export.
func (OAuthDeviceConsentBoundSessions) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
