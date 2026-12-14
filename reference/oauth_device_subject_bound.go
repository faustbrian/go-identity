package reference

import (
	"context"
	"fmt"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-oauth-server/device"
)

// OAuthDeviceSubjectBoundSessions is the explicitly selected trusted Go-only
// companion for subject-bound pending device issuance. It borrows the original
// password-session credential; it never approves a request or creates consent.
// Copies share the StoreSet lifetime, own no resources and permit concurrent
// calls. The zero value denies. Retained handles deny after StoreSet.Close.
type OAuthDeviceSubjectBoundSessions struct{ state *storeState }

// OAuthDeviceSubjectBoundSessions returns the companion only when
// OAuthDeviceConfiguration.SubjectBoundSessions is explicitly enabled. It
// performs no IO, selects no HTTP route and can be retained before Initialize;
// operations deny until initialization succeeds. Unselected or closed graphs
// deny without exporting the native service or a separate session authority.
func (f FeatureSet) OAuthDeviceSubjectBoundSessions() (OAuthDeviceSubjectBoundSessions, error) {
	s := f.state
	if s == nil {
		return OAuthDeviceSubjectBoundSessions{}, identity.InvalidInputError{Field: "reference_oauth_device_subject_bound_sessions"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.oauthDevice == nil {
		return OAuthDeviceSubjectBoundSessions{}, identity.UnavailableError{}
	}
	selected := s.features.oauthDevice
	if selected.native == nil || !selected.subjectBoundSessions {
		return OAuthDeviceSubjectBoundSessions{}, identity.UnavailableError{}
	}
	return OAuthDeviceSubjectBoundSessions{state: s}, nil
}

// Authorize issues a pending request through the selected native device owner.
// The original current password session supplies the subject; the request has
// no subject, tenant or consent selectors. Client authentication and later
// same-subject explicit consent remain native requirements. The caller must
// supply trusted network attribution and must not mutate borrowed inputs during
// the call. Successful reveal-once code custody belongs to the caller, not logs.
// Earlier deadlines win and Close cancels work; native committed, not-committed
// and unknown outcomes are preserved, so an error is not proof of rollback.
func (o OAuthDeviceSubjectBoundSessions) Authorize(ctx context.Context, request device.DeviceRequest, originalSession auth.BearerCredential) (device.Authorization, error) {
	work, done, err := o.state.enterFeature(ctx, true)
	if err != nil {
		return device.Authorization{}, err
	}
	defer done()
	return o.state.features.oauthDevice.native.AuthorizeForSession(work, request, originalSession)
}

// Format redacts graph internals and deployment custody.
func (OAuthDeviceSubjectBoundSessions) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.OAuthDeviceSubjectBoundSessions(redacted)"))
}

// MarshalJSON rejects implicit runtime-custody export.
func (OAuthDeviceSubjectBoundSessions) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText rejects implicit runtime-custody export.
func (OAuthDeviceSubjectBoundSessions) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
