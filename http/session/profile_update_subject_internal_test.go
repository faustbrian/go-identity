package sessionhttp

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

// An anonymous session, or one whose bindings cannot be read, never updates a
// profile; a verified session may.
func TestProfileUpdateSubjectRefusesAnonymousSessions(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind session.AuthenticationKind
		err  error
		want bool
	}{
		{"verified", session.AuthenticationVerified, nil, true},
		{"anonymous", session.AuthenticationAnonymous, nil, false},
		{"unreadable bindings", session.AuthenticationVerified, errors.New("unreadable"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := session.SessionSpec{Authentication: session.AuthenticationMetadata{Kind: tc.kind}}
			if got := profileUpdateSubject(spec, tc.err); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
