package email

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// The read already refuses an administrative target without required audit,
// so finishAddressRead's own refusal is defence in depth: held directly, a
// successful administrative read on a service without audit is still
// withheld, while a failed one keeps its own error.
func TestFinishAddressReadWithholdsUnauditedAdministrativeSuccess(t *testing.T) {
	t.Parallel()
	s := &AddressQueryService{}
	caller := authorization.DecisionContext{Request: authorization.Request{Tenant: "tenant", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "administrator"}}}
	var unavailable identity.UnavailableError
	if err := s.finishAddressRead(context.Background(), "tenant", "owner", caller, "identity.email.address-get", nil); !errors.As(err, &unavailable) {
		t.Fatal("an unaudited administrative success was not withheld", err)
	}
	if err := s.finishAddressRead(context.Background(), "tenant", "owner", caller, "identity.email.address-get", identity.ForbiddenError{}); err != nil {
		t.Fatal("a failed unaudited administrative read gained a second error", err)
	}
	self := caller
	self.Request.Subject.ID = "owner"
	if err := s.finishAddressRead(context.Background(), "tenant", "owner", self, "identity.email.address-get", nil); err != nil {
		t.Fatal("a self read needed audit", err)
	}
}
