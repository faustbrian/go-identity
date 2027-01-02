package sessionhttp

import (
	"context"
	"net/http"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// SetPreAuthAccountSetCookieStep replaces the step that runs before the
// account-set cookie is revealed and returns a function restoring it. Tests
// that use it must not run in parallel.
func SetPreAuthAccountSetCookieStep(step func()) (restore func()) {
	previous := preAuthAccountSetCookieStep
	preAuthAccountSetCookieStep = step
	return func() { preAuthAccountSetCookieStep = previous }
}

// SetLastMethodReadStep replaces the step that runs after an advisory
// last-login-method read decodes its hint and returns a function restoring
// it. Tests that use it must not run in parallel.
func SetLastMethodReadStep(step func()) (restore func()) {
	previous := lastMethodReadStep
	lastMethodReadStep = step
	return func() { lastMethodReadStep = previous }
}

// LastMethodCSRF reads r's synchronizer header as the last-method clear
// does, reporting only whether it was refused and why.
func LastMethodCSRF(r *http.Request) error {
	_, err := lastMethodCSRF(r)
	return err
}

// SetPrivacyExportCancelResponseStep replaces the step that runs after a
// privacy export cancellation encodes its response and returns a function
// restoring it. Tests that use it must not run in parallel.
func SetPrivacyExportCancelResponseStep(step func()) (restore func()) {
	previous := privacyExportCancelResponseStep
	privacyExportCancelResponseStep = step
	return func() { privacyExportCancelResponseStep = previous }
}

// SetLocalePreferenceDecodedStep replaces the step that runs after a locale
// preference write decodes and returns a function restoring it. Tests that
// use it must not run in parallel.
func SetLocalePreferenceDecodedStep(step func()) (restore func()) {
	previous := localePreferenceDecodedStep
	localePreferenceDecodedStep = step
	return func() { localePreferenceDecodedStep = previous }
}

// SetDurableMethodBodyStep replaces the step that runs after a durable
// last-login-method change decodes its body and returns a function restoring
// it. Tests that use it must not run in parallel.
func SetDurableMethodBodyStep(step func()) (restore func()) {
	previous := durableMethodBodyStep
	durableMethodBodyStep = step
	return func() { durableMethodBodyStep = previous }
}

// SetDurableMethodQueryStep replaces the step that runs after a durable
// last-login-method request reads its retry key and returns a function
// restoring it. Tests that use it must not run in parallel.
func SetDurableMethodQueryStep(step func()) (restore func()) {
	previous := durableMethodQueryStep
	durableMethodQueryStep = step
	return func() { durableMethodQueryStep = previous }
}

// SetAdminSessionListSteps replaces the steps that run before the session
// list decodes its query and after it projects a page, and returns a function
// restoring both. A nil step keeps the current one. Tests that use it must not
// run in parallel.
func SetAdminSessionListSteps(query, projected func()) (restore func()) {
	previousQuery, previousProjected := adminSessionListQueryStep, adminSessionListProjectedStep
	if query != nil {
		adminSessionListQueryStep = query
	}
	if projected != nil {
		adminSessionListProjectedStep = projected
	}
	return func() { adminSessionListQueryStep, adminSessionListProjectedStep = previousQuery, previousProjected }
}

// AuthenticateGuest resolves r's tenant through network and runs the guest
// admission for credential against guests, reporting whether the guest was
// recognized.
func AuthenticateGuest(r *http.Request, network identityhttp.NetworkConfig, credential session.Credential, guests interface {
	Get(context.Context, session.GetRequest) (session.AnonymousGetResult, error)
}, now func() time.Time) (bool, error) {
	resolver, err := identityhttp.NewNetworkResolver(network)
	if err != nil {
		return false, err
	}
	facts, err := resolver.Resolve(r)
	if err != nil {
		return false, err
	}
	state, err := authenticateGuest(r, GetState{facts: facts, credential: credential, present: true, anonymousSelected: true}, guests, now)
	return state.anonymous.Recognized, err
}

// TransferredDecode runs the transferred read's decode for target over a
// decoder that only resolves r through network.
func TransferredDecode(r *http.Request, network identityhttp.NetworkConfig, target identityhttp.Origin) error {
	resolver, err := identityhttp.NewNetworkResolver(network)
	if err != nil {
		return err
	}
	_, err = transferredDecode(func(r *http.Request) (GetState, error) {
		facts, err := resolver.Resolve(r)
		return GetState{facts: facts}, err
	}, target)(r)
	return err
}

// AdminSessionListID reports whether value is an admin session list marker
// the cursor may carry, so tests check cursors against the handler's own
// rule instead of a copy of it.
func AdminSessionListID(value string) bool { return adminSessionListID(value) }

// UnprotectedPipeline returns the operation pipeline inside a protected
// handler, without the response owner that installs its delivery state.
func UnprotectedPipeline(h http.Handler) http.Handler {
	return h.(*protectedPipeline).pipeline
}

// SetSelfSessionListQueryStep replaces the step between the self session
// list's idempotency-key check and its query parse and returns a function
// restoring it. Tests that use it must not run in parallel.
func SetSelfSessionListQueryStep(step func()) (restore func()) {
	previous := selfSessionListQueryStep
	selfSessionListQueryStep = step
	return func() { selfSessionListQueryStep = previous }
}
