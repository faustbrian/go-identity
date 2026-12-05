package postgres

import identity "github.com/faustbrian/go-identity"

// prepareUserAnonymizeClaim is the scoped journal input for the selected
// native executor. Custody identifies the exact authenticated password record,
// not the caller, a bearer, expiry evidence or proof-consumption authority.
// Its keyed representation is deliberately absent from the safe recovery
// scope, so a separate authorized historical read needs no fresh old proof.
func prepareUserAnonymizeClaim(command identity.Command, custody [32]byte, key [32]byte) (claimRequest, error) {
	spec, ok := command.UserAnonymize()
	if !ok || identity.UserID(spec.Binding.ActorID) == spec.Binding.UserID || custody == ([32]byte{}) {
		return claimRequest{}, codecError()
	}
	q, err := prepareClaim(command, key)
	if err != nil {
		return claimRequest{}, err
	}
	return bindUserAnonymizeClaim(q, custody, key)
}

// The existing claim lock uses this same framing under the stored key after
// rotation. Neither the raw proof nor its unkeyed correlation is persisted.
func bindUserAnonymizeClaim(q claimRequest, custody [32]byte, key [32]byte) (claimRequest, error) {
	if q.source == nil || !isUserAnonymize(*q.source) || q.purpose != identity.UserAnonymizeOperation ||
		q.authentication != nil || q.userAnonymizeCustody != ([32]byte{}) || custody == ([32]byte{}) {
		return claimRequest{}, codecError()
	}
	digest, err := commandSecret(key, "identity.user.anonymize.original-password.v1", custody[:], len(custody))
	if err != nil {
		return claimRequest{}, err
	}
	q.canonical = cborMap(map[string][]byte{
		"profile": cborText("identity-user-anonymize-prepared-v1"),
		"command": cborBytes(q.canonical), "password_custody": cborBytes(digest),
	})
	q.userAnonymizeCustody = custody
	return q, nil
}
