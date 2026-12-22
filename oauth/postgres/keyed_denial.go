package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// keyedDecisionFailure classifies a keyed preparation's admission decision:
// an explicit Deny at the bound revision is the definite ProofDeniedError, an
// outage is unavailable and a stale revision or inapplicable decision stays a
// retryable ForbiddenError.
func keyedDecisionFailure(ctx context.Context, decision authorization.Decision, err error, revision uint64) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	switch {
	case err != nil:
		return identity.UnavailableError{}
	case uint64(decision.Revision) != revision:
		return identity.ForbiddenError{}
	case decision.Outcome == authorization.Deny:
		return identity.ProofDeniedError{}
	case decision.Outcome != authorization.Allow:
		return identity.ForbiddenError{}
	}
	return nil
}

// sameCredentialIdentity compares which credential two references name, not
// its version: a different credential is a definite mismatch, while version
// drift on the same credential is retryable.
func sameCredentialIdentity(a, b identity.CredentialRef) bool {
	return a.ID == b.ID && a.TenantID == b.TenantID && a.UserID == b.UserID && a.Kind == b.Kind && a.Owner == b.Owner
}
