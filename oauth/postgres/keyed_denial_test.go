package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Only an explicit Deny at the bound revision is a definite keyed denial;
// outages are unavailable and stale or inapplicable decisions stay retryable.
func TestKeyedDecisionFailureSeparatesDenyFromOutage(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name     string
		decision authorization.Decision
		err      error
		want     error
	}{
		{"allow", authorization.Decision{Outcome: authorization.Allow, Revision: 7}, nil, nil},
		{"deny", authorization.Decision{Outcome: authorization.Deny, Revision: 7}, nil, identity.ProofDeniedError{}},
		{"outage", authorization.Decision{}, errors.New("private diagnostic"), identity.UnavailableError{}},
		{"stale deny", authorization.Decision{Outcome: authorization.Deny, Revision: 6}, nil, identity.ForbiddenError{}},
		{"not applicable", authorization.Decision{Outcome: authorization.NotApplicable, Revision: 7}, nil, identity.ForbiddenError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := keyedDecisionFailure(ctx, tc.decision, tc.err, 7); got != tc.want {
				t.Fatal("unexpected decision class", got)
			}
		})
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got := keyedDecisionFailure(cancelled, authorization.Decision{Outcome: authorization.Deny, Revision: 7}, nil, 7); !errors.Is(got, context.Canceled) {
		t.Fatal("cancellation became a denial", got)
	}
}

// Only a different credential is a definite mismatch; version drift on the
// same credential is not.
func TestSameCredentialIdentityIgnoresVersionDrift(t *testing.T) {
	ref := identity.CredentialRef{ID: "credential", TenantID: "tenant", UserID: "user", Kind: 1, Owner: "identity/oauth", Version: 3}
	drifted := ref
	drifted.Version++
	if !sameCredentialIdentity(ref, drifted) {
		t.Fatal("version drift became a credential mismatch")
	}
	for _, change := range []func(*identity.CredentialRef){
		func(c *identity.CredentialRef) { c.ID = "other" },
		func(c *identity.CredentialRef) { c.TenantID = "other" },
		func(c *identity.CredentialRef) { c.UserID = "other" },
		func(c *identity.CredentialRef) { c.Kind++ },
		func(c *identity.CredentialRef) { c.Owner = "identity/other" },
	} {
		other := ref
		change(&other)
		if sameCredentialIdentity(ref, other) {
			t.Fatal("different credential matched", other)
		}
	}
}

// The reauthentication start call site: same admission passes, drift on the
// same credential is retryable and a different credential is definite.
func TestReauthCredentialFailureClassifiesAdmission(t *testing.T) {
	session := kernel.CredentialAdmission{Credential: identity.CredentialRef{ID: "credential", TenantID: "tenant", UserID: "user", Kind: 3, Owner: "identity/oauth", Version: 1}, UserAuthorityVersion: 2, IdentifierAuthorityVersion: 3, CredentialAuthorityVersion: 4}
	if err := reauthCredentialFailure(session, session); err != nil {
		t.Fatal("same admission refused", err)
	}
	for _, drift := range []func(*kernel.CredentialAdmission){
		func(a *kernel.CredentialAdmission) { a.Credential.Version++ },
		func(a *kernel.CredentialAdmission) { a.UserAuthorityVersion++ },
		func(a *kernel.CredentialAdmission) { a.IdentifierAuthorityVersion++ },
		func(a *kernel.CredentialAdmission) { a.CredentialAuthorityVersion++ },
	} {
		account := session
		drift(&account)
		if err := reauthCredentialFailure(account, session); err != (identity.ForbiddenError{}) {
			t.Fatal("drift was not retryable", err)
		}
	}
	other := session
	other.Credential.ID = "other-credential"
	if err := reauthCredentialFailure(other, session); err != (identity.ProofDeniedError{}) {
		t.Fatal("different credential was not definite", err)
	}
}
