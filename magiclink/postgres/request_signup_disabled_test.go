package magiclinkpostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
)

func TestSignupDisabledRequestDoesNotEnterPersistence(t *testing.T) {
	id, _ := identity.NewCommandID()
	flow, _ := identity.NewPreAuthTransactionID()
	key, _ := identity.NewIdempotencyKey([]byte("disabled-signup-request"))
	r := magiclink.RequestRequest{TenantID: "tenant", CommandID: id, PreAuthID: flow, IdempotencyKey: key, Email: "unused@example.invalid", Intent: magiclink.SignupIfAllowed, Callback: "https://app.test/complete", Origin: "https://app.test", Network: "192.0.2.1", Cookie: auth.NewBearerCredential("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"), Caller: authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: "tenant", Action: "identity.magic-link.request", Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "ingress"}}}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	// No pool, recipient, risk, sender or token owner is present. Deployment
	// policy must reject without discovering whether the mailbox exists.
	s := &RequestService{config: func() RequestConfig { return RequestConfig{MaximumDuration: time.Second} }}
	out, err := s.Request(context.Background(), r)
	var disabled magiclink.SignupDisabledError
	if !errors.As(err, &disabled) || out != (magiclink.RequestResult{}) {
		t.Fatal("disabled signup was not classified before persistence", err)
	}
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "magiclink_signup_disabled" || err.Error() != "magiclink: signup disabled" {
		t.Fatal("disabled signup lost redaction or existing native compatibility")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if out, err := s.Request(ctx, r); !errors.Is(err, context.Canceled) || out != (magiclink.RequestResult{}) {
		t.Fatal("deployment refusal hid caller cancellation")
	}
	r.Intent = magiclink.SignInOnly
	_, err = s.Request(context.Background(), r)
	if errors.As(err, &disabled) {
		t.Fatal("signin-only incorrectly requires signup configuration")
	}
}
