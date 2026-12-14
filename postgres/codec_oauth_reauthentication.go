package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// The common claim binds the bearer separately. Bind the remaining pair and
// the original grant without transferring or recording any credential bytes.
func encodeOAuthReauthenticationCustody(c identity.Command, key [32]byte, payload map[string][]byte) error {
	callback, hasCallback := c.OAuthReauthenticationInput()
	proof, hasProof := c.OAuthReauthenticationCapabilityProof()
	if !hasCallback || !hasProof {
		return codecError()
	}
	err := callback.Use(context.Background(), func(_ context.Context, code, state []byte) error {
		codeDigest, err := commandSecret(key, "oauth.reauthentication.original-code", code, 1<<20)
		if err != nil {
			return err
		}
		stateDigest, err := commandSecret(key, "oauth.reauthentication.original-state", state, 86)
		if err != nil {
			return err
		}
		payload["authorization_code"] = cborBytes(codeDigest)
		payload["rp_state"] = cborBytes(stateDigest)
		return nil
	})
	if err != nil {
		return codecError()
	}
	digest, err := proof.CommandDigest(key, "oauth.reauthentication.original-grant", 4096)
	if err != nil {
		return codecError()
	}
	payload["state_grant"] = cborBytes(digest[:])
	return nil
}
