package phonehttp

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// A keyed owner's proof denial is 403, a reused-key conflict stays 409 and an
// outage stays 503.
func TestChangeFailureMapsProofDenialConflictAndOutage(t *testing.T) {
	for err, want := range map[error]failure{
		identity.ProofDeniedError{}: {403, "denied", 0},
		identity.ConflictError{}:    {409, "conflict", 0},
		identity.UnavailableError{}: {503, "unavailable", 0},
	} {
		if got := changeFailure(err); got != want {
			t.Fatal("phone change failure misclassified", err, got)
		}
	}
}

// The enrollment owner's proof denial is 403, a reused-key conflict stays 409
// and an outage stays 503.
func TestVerificationFailureMapsProofDenialConflictAndOutage(t *testing.T) {
	for err, want := range map[error]failure{
		identity.ProofDeniedError{}: {403, "denied", 0},
		identity.ConflictError{}:    {409, "conflict", 0},
		identity.UnavailableError{}: {503, "unavailable", 0},
	} {
		if got := verificationFailure(err); got != want {
			t.Fatal("phone verification failure misclassified", err, got)
		}
	}
}
