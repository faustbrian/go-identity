package sessionvalkey

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// The exported errors carry the v1 contract identities and keep sentinel
// matching through wrapping; an issued mutation with a lost reply matches
// both its own identity and ErrUnavailable.
func TestErrorsCarryV1Identities(t *testing.T) {
	for want, err := range map[string]error{
		"identity/session/valkey:outcome-unknown": ErrOutcomeUnknown,
		"identity/session/valkey:unavailable":     ErrUnavailable,
	} {
		if err.Error() != want {
			t.Fatal("error identity is not the v1 identity", err.Error(), want)
		}
		if !errors.Is(fmt.Errorf("wrapped: %w", err), err) {
			t.Fatal("wrapped error lost sentinel matching", want)
		}
	}
	if errors.Is(ErrOutcomeUnknown, ErrUnavailable) || errors.Is(ErrUnavailable, ErrOutcomeUnknown) {
		t.Fatal("distinct v1 sentinels matched each other")
	}
	lost := outcomeUnknown("command", nil)
	if !errors.Is(lost, ErrOutcomeUnknown) || !errors.Is(lost, ErrUnavailable) || errors.Is(lost, ErrInvalidInput) || lost.Error() != "identity/session/valkey command/shape: identity/session/valkey:outcome-unknown" {
		t.Fatal("issued mutation lost its classification", lost)
	}
	if clean := cleanError(lost); !errors.Is(clean, ErrOutcomeUnknown) || !errors.Is(clean, ErrUnavailable) || clean.Error() != ErrOutcomeUnknown.Error() {
		t.Fatal("redaction dropped the unknown outcome", clean)
	}
	if clean := cleanError(unavailable("command", nil)); clean != ErrUnavailable {
		t.Fatal("redaction changed an ordinary outage", clean)
	}
}

// Only an issued mutation with a lost reply is an unknown outcome; the same
// loss on a read stays a plain outage.
func TestIssuedFailureClassifiesOnlyMutations(t *testing.T) {
	for _, mode := range []string{"fill", "invalidate"} {
		err := issuedFailure(mode, "command", context.DeadlineExceeded)
		if !errors.Is(err, ErrOutcomeUnknown) || !errors.Is(err, ErrUnavailable) {
			t.Fatal("lost mutation reply was not an unknown outcome", mode, err)
		}
	}
	for _, mode := range []string{"read", "probe"} {
		err := issuedFailure(mode, "command", context.DeadlineExceeded)
		if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrOutcomeUnknown) {
			t.Fatal("lost read reply became an unknown outcome", mode, err)
		}
	}
}

// Only the script's own pre-write refusals are definite for a mutation.
func TestPreWriteRefusalsOnly(t *testing.T) {
	for _, message := range []string{"unsupported topology", "invalid operation", "ERR unsupported topology"} {
		if !preWriteRefusal(message) {
			t.Fatal("pre-write refusal not recognised", message)
		}
	}
	for _, message := range []string{"NOPERM this user has no permissions to run the 'pexpire' command", "WRONGTYPE Operation against a key holding the wrong kind of value", "OOM command not allowed when used memory > 'maxmemory'."} {
		if preWriteRefusal(message) {
			t.Fatal("mid-script error treated as definite", message)
		}
	}
}
