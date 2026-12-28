package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

func TestReadMFAOAuthPrimaryRefusesWithoutAnOAuthOrigin(t *testing.T) {
	_, phase := signinMFAFixture(t)
	service := phase.service
	var caller authorization.DecisionContext
	if _, err := (*SigninCompletionService)(nil).ReadMFAOAuthPrimary(t.Context(), capability.Proof{}, phase.continuation, session.PreAuthTransaction{}, caller); err == nil {
		t.Fatal("a nil service read an OAuth primary")
	}
	plain := *service
	plain.mfa = nil
	if _, err := plain.ReadMFAOAuthPrimary(t.Context(), capability.Proof{}, phase.continuation, session.PreAuthTransaction{}, caller); err == nil {
		t.Fatal("a service without MFA read an OAuth primary")
	}
	var none context.Context
	if _, err := service.ReadMFAOAuthPrimary(none, capability.Proof{}, phase.continuation, session.PreAuthTransaction{}, caller); err == nil {
		t.Fatal("a nil context read an OAuth primary")
	}
	if _, err := service.ReadMFAOAuthPrimary(context.Background(), capability.Proof{}, mfa.PartialAuthContinuation{}, session.PreAuthTransaction{}, caller); err == nil {
		t.Fatal("an invalid caller or zero continuation read an OAuth primary")
	}
	if got := fmt.Sprint(MFAOAuthPrimary{UserID: "user"}); got != "oauthpostgres.MFAOAuthPrimary(redacted)" {
		t.Fatal("OAuth primary is not redacted", got)
	}
	if _, err := (MFAOAuthPrimary{}).MarshalJSON(); err == nil {
		t.Fatal("OAuth primary exported as JSON")
	}
}

// A continuation without the OAuth credential binding, or without an OAuth
// origin, is denied by the reader's first gate, before any read.
func TestReadMFAOAuthPrimaryDeniesAnUnboundContinuationBeforeIO(t *testing.T) {
	_, phase := signinMFAFixture(t)
	spec, err := phase.continuation.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: authorization.TenantID(spec.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "oauth-login"}, Action: "identity.mfa.totp-verify", Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(spec.SourcePreAuthID)}}}
	if caller.Validate() != nil {
		t.Fatal("fixture caller invalid")
	}
	// The service has no pool: reaching any read would fail differently.
	service := *phase.service
	service.start = &SigninService{config: phase.service.start.config}
	unbound := spec
	unbound.OAuthCredential = mfa.OAuthCredentialBinding{}
	plain := spec
	plain.OAuthCommandID, plain.OAuthCredential, plain.PrimaryProofID = "", mfa.OAuthCredentialBinding{}, "AgICAgICAgICAgICAgICAg"
	for name, s := range map[string]mfa.ContinuationSpec{"unbound": unbound, "no origin": plain} {
		c, err := mfa.NewPartialAuthContinuation(s)
		if err != nil {
			t.Fatal(name, err)
		}
		if _, err := service.ReadMFAOAuthPrimary(t.Context(), capability.Proof{}, c, session.PreAuthTransaction{}, caller); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal(name, "continuation was not denied at the first gate", err)
		}
	}
}
