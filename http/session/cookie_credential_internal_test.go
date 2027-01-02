package sessionhttp

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

// cookieCredential refuses a token that did not parse and a token that cannot
// build a cookie credential, and admits a parsed token as a cookie credential.
func TestCookieCredentialAdmitsOnlyAParsedToken(t *testing.T) {
	issued, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if credential, ok := cookieCredential(session.ParseToken(wire)); !ok || credential.Kind() != session.CredentialCookie {
		t.Fatal("a parsed cookie token was refused")
	}
	if credential, ok := cookieCredential(session.ParseToken("short")); ok || credential != (session.Credential{}) {
		t.Fatal("a token that did not parse was admitted")
	}
	if credential, ok := cookieCredential(session.Token{}, nil); ok || credential != (session.Credential{}) {
		t.Fatal("a zero token built a cookie credential")
	}
	if _, ok := cookieCredential(issued, errors.New("parse failed")); ok {
		t.Fatal("a parse error was ignored")
	}
}

// revealedSessionWire reveals an issued token and refuses a zero token.
func TestRevealedSessionWireRefusesAnUnrevealableToken(t *testing.T) {
	issued, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	if wire, err := revealedSessionWire(issued); err != nil || wire == "" {
		t.Fatal("an issued token was not revealed", err)
	}
	if wire, err := revealedSessionWire(session.Token{}); err == nil || wire != "" {
		t.Fatal("a zero token was revealed")
	}
}
