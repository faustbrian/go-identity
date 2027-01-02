package anonymoushttp

import (
	"context"
	"net/http"
	"testing"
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
