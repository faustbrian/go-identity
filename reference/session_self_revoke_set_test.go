package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestReferenceSelfRevokeSetSelectionNeedsOwnedCookieHistory(t *testing.T) {
	c := StoreConfiguration{
		Session: &SessionConfiguration{},
		HTTPSession: &HTTPSessionConfiguration{
			Transport: session.CredentialCookie,
		},
	}
	if state, err := composeSessionSelfRevokeSet(c, ReferenceDependencies{}, nil, sessionSetEnterprise{}); state != nil || err != nil {
		t.Fatalf("unselected browser revoke-set acquired an owner: %v", err)
	}
	c.HTTPSession.SelfRevokeSet = &HTTPSessionRevokeSetConfiguration{RevokeOther: true, MaximumSessions: 4}
	if state, err := composeSessionSelfRevokeSet(c, ReferenceDependencies{}, nil, sessionSetEnterprise{}); state != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatalf("browser revoke-set accepted without primary history and reader: %v", err)
	}
	c.Session.RevokeSetHistory = true
	c.HTTPSession.Transport = session.CredentialBearer
	if state, err := composeSessionSelfRevokeSet(c, ReferenceDependencies{}, nil, sessionSetEnterprise{}); state != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatalf("browser revoke-set accepted bearer transport: %v", err)
	}
}
