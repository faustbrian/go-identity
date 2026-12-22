package phonehttp

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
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

// The removal owner's proof denial is 403, a reused-key conflict stays 409
// and an outage stays 503.
func TestRemovalOwnerErrorMapsProofDenialConflictAndOutage(t *testing.T) {
	if got := removalOwnerError(identity.ProofDeniedError{}); got != (failure{403, "denied", 0}) {
		t.Fatal("removal proof denial was not a 403 denial", got)
	}
	if got := removalOwnerError(identity.ConflictError{}); got != (failure{409, "conflict", 0}) {
		t.Fatal("removal conflict was not a 409", got)
	}
	if got := removalOwnerError(identity.UnavailableError{}); !errors.Is(got, identityhttp.ErrUnavailable) {
		t.Fatal("removal outage was not unavailable", got)
	}
}
