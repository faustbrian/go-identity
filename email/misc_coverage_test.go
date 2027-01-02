package email_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
)

func TestRegistrationPolicyRefusesUnusableRetainedKeys(t *testing.T) {
	t.Parallel()
	c, _ := registrationVerificationFixture(t)
	for name, keys := range map[string]map[uint32][32]byte{
		"version zero": {1: {42}, 0: {7}},
		"zero key":     {1: {42}, 2: {}},
	} {
		changed := c
		changed.RetainedBindingKeys = keys
		if _, err := email.NewManagedVerificationPolicy(changed); !errors.Is(err, email.ErrInvalidVerification) {
			t.Errorf("%s: retained keys accepted: %v", name, err)
		}
	}
}

func TestChangeConfirmResultBindsItsAddress(t *testing.T) {
	t.Parallel()
	q := verificationRecoveryQuery(t)
	q.OperationID = "identity.email.change-confirm"
	recovery, err := email.NewChangeRecovery(q)
	if err != nil {
		t.Fatal(err)
	}
	projection := verifiedProjection(t, q)
	valid := email.ChangeConfirmResult{Outcome: identity.CommitOutcomeCommitted, Recovery: recovery, Address: projection}
	if err := valid.Validate(); err != nil {
		t.Fatal("the confirmed primary was refused", err)
	}
	foreign := q
	foreign.UserID = "another-user"
	for name, change := range map[string]func(*email.ChangeConfirmResult){
		"replayed":        func(r *email.ChangeConfirmResult) { r.Replayed = true },
		"not committed":   func(r *email.ChangeConfirmResult) { r.Outcome = identity.CommitOutcomeUnknown },
		"another address": func(r *email.ChangeConfirmResult) { r.Address = verifiedProjection(t, foreign) },
	} {
		bad := valid
		change(&bad)
		if err := bad.Validate(); !errors.Is(err, email.ErrInvalidVerification) {
			t.Errorf("%s: admitted: %v", name, err)
		}
	}
}

func TestVerificationHooksRefuseInvalidRunnerConfiguration(t *testing.T) {
	t.Parallel()
	if hooks, err := email.NewVerificationHooks(nil, email.VerificationHooksConfig{}); err == nil || hooks != nil {
		t.Fatal("a hook runner without a budget was composed", err)
	}
}

func TestAddressGetRefusesMalformedAddressID(t *testing.T) {
	t.Parallel()
	s, repo, _, _ := addressQueryFixture(t)
	caller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: "tenant", Action: "identity.email.address-get", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "owner"}, Resource: authorization.Resource{Type: "identity.user", ID: "owner"}}}
	var invalid identity.InvalidInputError
	if out, err := s.AddressGet(t.Context(), email.AddressGetRequest{TenantID: "tenant", AddressID: "bad id", Caller: caller}); !errors.As(err, &invalid) || repo.reads != 0 || out != (email.AddressGetResult{}) {
		t.Fatal("a malformed address ID reached the repository", err)
	}
}
