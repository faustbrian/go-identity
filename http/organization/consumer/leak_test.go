package organizationconsumer_test

import (
	"testing"

	"go.uber.org/goleak"
)

// TestMain fails the package's tests when any goroutine outlives them. The
// regexp2 match-timeout clock is a library-owned goroutine that sleeps until
// its last deadline passes, not one the package leaked.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m, goleak.IgnoreAnyFunction("github.com/dlclark/regexp2/v2.runClock"))
}
