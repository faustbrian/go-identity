package sessionhttp

import "github.com/faustbrian/go-identity/session"

// cookieCredential admits a session cookie credential only for a token that
// parsed and builds a cookie credential. Each decoder maps a refusal to its
// own invalid-request error.
func cookieCredential(token session.Token, err error) (session.Credential, bool) {
	if err != nil {
		return session.Credential{}, false
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	return credential, err == nil
}

// revealedSessionWire reveals an issued session token for delivery and
// refuses one whose wire form does not parse back, so a token an owner
// minted in a non-canonical form is never delivered. Callers discard the
// wire whenever the error is set.
func revealedSessionWire(token session.Token) (string, error) {
	wire, err := token.Reveal()
	if err != nil {
		return "", err
	}
	_, err = session.ParseToken(wire)
	return wire, err
}
