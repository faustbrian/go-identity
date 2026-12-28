package postgres

import (
	"context"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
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
