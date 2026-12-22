package identity_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestProofDeniedErrorIsDistinctFromForbidden(t *testing.T) {
	var err error = identity.ProofDeniedError{}
	if errors.As(err, new(identity.ForbiddenError)) || errors.As(err, new(identity.UnavailableError)) || err.Error() != "identity: proof denied" {
		t.Fatal("proof denial aliased another redacted class")
	}
	if errors.As(error(identity.ForbiddenError{}), new(identity.ProofDeniedError)) {
		t.Fatal("generic forbidden error became a proof denial")
	}
}
