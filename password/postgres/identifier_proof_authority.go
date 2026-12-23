package passwordpostgres

import (
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// currentIdentifierProof compares an action proof's identifier authority with
// the user's current one. A proof minted against an older authority is a
// definite stale proof, identity.ProofDeniedError (403): the caller takes a
// fresh proof. A proof ahead of the current authority means an inconsistent
// or restored primary read, identity.UnavailableError, never a denial.
func currentIdentifierProof(current uint64, proof session.AuthoritySnapshotSpec) error {
	switch {
	case proof.Identifier.Version < current:
		return identity.ProofDeniedError{}
	case proof.Identifier.Version > current:
		return identity.UnavailableError{}
	default:
		return nil
	}
}
