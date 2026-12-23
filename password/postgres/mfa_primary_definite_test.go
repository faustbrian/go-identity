package passwordpostgres

import (
	"context"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

// proofValidationFailure reports a rejected proof as ProofDeniedError in both
// modes; Prepare maps it back to ForbiddenError. The native enrollment test
// pins both public classes against a real proof.
func TestMFAEnableProofRejectionClassByMode(t *testing.T) {
	if got := proofValidationFailure(context.Background(), auth.ErrInvalidProof, true); got != (identity.ProofDeniedError{}) {
		t.Fatal("keyed rejected proof was not definite", got)
	}
	if got := proofValidationFailure(context.Background(), auth.ErrInvalidProof, false); got != (identity.ProofDeniedError{}) {
		t.Fatal("helper class changed; Prepare relies on mapping it back", got)
	}
}
