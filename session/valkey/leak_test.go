package sessionvalkey

import (
	"testing"

	"go.uber.org/goleak"
)

// TestMain fails the package's tests when any goroutine outlives them. The
// regexp2 match-timeout clock is a library-owned goroutine that sleeps until
// its last deadline passes, not one the package leaked.
//
// Integration runs first return the shared Valkey fixture to its baseline,
// in case an earlier process was killed while a test had changed it.
func TestMain(m *testing.M) {
	restoreFixtureBaseline()
	goleak.VerifyTestMain(m, goleak.IgnoreAnyFunction("github.com/dlclark/regexp2/v2.runClock"))
}
