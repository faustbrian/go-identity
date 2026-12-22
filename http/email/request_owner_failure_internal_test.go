package emailhttp

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// The keyed owner's preparation proof denial is a 403 denial; an outage stays
// unavailable.
func TestRequestOwnerFailureMapsProofDenialAndOutage(t *testing.T) {
	if got := requestOwnerFailure(identity.ProofDeniedError{}); got != (failure{403, "denied", 0}) {
		t.Fatal("proof denial was not a 403 denial", got)
	}
	if got := requestOwnerFailure(identity.UnavailableError{}); !errors.Is(got, identityhttp.ErrUnavailable) {
		t.Fatal("outage was not unavailable", got)
	}
}
