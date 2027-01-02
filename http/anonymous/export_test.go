package anonymoushttp

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

// OverrideUpgradeHandleWithoutCustody hands upgrade Handle a request without
// its response custody until t ends. Tests using it must not call
// t.Parallel().
func OverrideUpgradeHandleWithoutCustody(t testing.TB) {
	t.Helper()
	original := upgradeHandleStep
	upgradeHandleStep = func(r *http.Request) *http.Request { return r.WithContext(context.Background()) }
	t.Cleanup(func() { upgradeHandleStep = original })
}

// OverrideRevealedWire replaces a revealed session wire with wire until t
// ends. Tests using it must not call t.Parallel().
func OverrideRevealedWire(t testing.TB, wire string) {
	t.Helper()
	original := revealedWireStep
	revealedWireStep = func(string) string { return wire }
	t.Cleanup(func() { revealedWireStep = original })
}

// OverrideIssuedSession bends the bindings of a freshly issued upgrade
// session with bend until t ends. Tests using it must not call t.Parallel().
func OverrideIssuedSession(t testing.TB, bend func(*session.SessionSpec)) {
	t.Helper()
	original := issuedSessionStep
	issuedSessionStep = func(spec session.SessionSpec) session.SessionSpec { bend(&spec); return spec }
	t.Cleanup(func() { issuedSessionStep = original })
}

// ObserveSigninDecodedBody hands observe the decoded signin body until t
// ends. Tests using it must not call t.Parallel().
func ObserveSigninDecodedBody(t testing.TB, observe func(map[string]json.RawMessage)) {
	t.Helper()
	original := signinDecodedBodyStep
	signinDecodedBodyStep = observe
	t.Cleanup(func() { signinDecodedBodyStep = original })
}
