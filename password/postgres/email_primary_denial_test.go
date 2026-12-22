package passwordpostgres

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// A missing cookie synchronizer is a genuine CSRF mismatch: keyed preparation
// reports the definite ProofDeniedError, while every existing caller keeps the
// ForbiddenError it maps today.
func TestEmailPrimaryKeyedPreparationDeniesDefinitely(t *testing.T) {
	source := &ReauthenticationService{}
	source.c.Repository.MaximumDuration = time.Second
	s := &EmailPrimarySource{source: source, validator: &auth.AuthorityAuthenticator{}, config: EmailPrimaryConfig{Transport: session.CredentialCookie}}
	request := EmailPrimaryRequest{TenantID: "tenant", CommandID: "AwMDAwMDAwMDAwMDAwMDAw", AddressID: "BAQEBAQEBAQEBAQEBAQEBA",
		Caller: authorization.DecisionContext{Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user"}}}}
	if _, err := s.prepareKeyed(t.Context(), request); err != (identity.ProofDeniedError{}) {
		t.Fatal("keyed CSRF mismatch was not a definite denial", err)
	}
	if _, err := s.Prepare(t.Context(), request); err != (identity.ForbiddenError{}) {
		t.Fatal("existing callers lost their ForbiddenError", err)
	}
}
