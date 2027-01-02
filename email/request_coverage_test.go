package email_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/email"
)

func TestEmailSendRequestRefusesMalformedInput(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*email.VerificationSendRequest){
		"malformed address ID": func(r *email.VerificationSendRequest) { r.AddressID = "not an id" },
		"oversized address":    func(r *email.VerificationSendRequest) { r.Address = email.AddressInput(strings.Repeat("a", 4097)) },
		"invalid UTF-8":        func(r *email.VerificationSendRequest) { r.Address = "a\xffb@example.test" },
		"control character":    func(r *email.VerificationSendRequest) { r.Address = "a\x00b@example.test" },
		"oversized network":    func(r *email.VerificationSendRequest) { r.Network = strings.Repeat("1", 129) },
	} {
		r := managedSendRequest(t)
		r.Caller = r.Caller.Clone()
		change(&r)
		if err := r.Validate(); !errors.Is(err, email.ErrInvalidVerification) {
			t.Errorf("%s: admitted: %v", name, err)
		}
	}
}

func TestEmailSendResultShape(t *testing.T) {
	t.Parallel()
	committed := email.VerificationSendResult{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", Outcome: identity.CommitOutcomeCommitted, DeliveryState: delivery.StateQueued, AddressID: "AAAAAAAAAAAAAAAAAAAAAg", IdentifierVersion: 1, VerificationVersion: 1}
	for name, valid := range map[string]email.VerificationSendResult{
		"committed":   committed,
		"not yet":     {Outcome: identity.CommitOutcomeNotCommitted},
		"unknown":     {Outcome: identity.CommitOutcomeUnknown},
		"conflict":    {Outcome: identity.CommitOutcomeConflict},
		"in progress": {Outcome: identity.CommitOutcomeInProgress, RetryAfter: time.Minute},
		"bare commit": {Outcome: identity.CommitOutcomeCommitted, CommandID: "AAAAAAAAAAAAAAAAAAAAAQ"},
	} {
		if err := valid.Validate(); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
		if err := email.ChangeRequestResult(valid).Validate(); err != nil {
			t.Errorf("%s: change result refused: %v", name, err)
		}
	}
	for name, change := range map[string]func(*email.VerificationSendResult){
		"zero outcome":           func(r *email.VerificationSendResult) { r.Outcome = 0 },
		"malformed command":      func(r *email.VerificationSendResult) { r.CommandID = "bad id" },
		"commit without command": func(r *email.VerificationSendResult) { r.CommandID = "" },
		"negative retry":         func(r *email.VerificationSendResult) { r.Outcome, r.RetryAfter = identity.CommitOutcomeInProgress, -1 },
		"retry over a minute": func(r *email.VerificationSendResult) {
			r.Outcome, r.RetryAfter = identity.CommitOutcomeInProgress, time.Minute+1
		},
		"retry when committed": func(r *email.VerificationSendResult) { r.RetryAfter = time.Second },
		"delivery not queued":  func(r *email.VerificationSendResult) { r.DeliveryState = delivery.StateDelivered },
		"metadata uncommitted": func(r *email.VerificationSendResult) { r.Outcome = identity.CommitOutcomeUnknown },
		"zero identifier":      func(r *email.VerificationSendResult) { r.IdentifierVersion = 0 },
		"zero verification":    func(r *email.VerificationSendResult) { r.VerificationVersion = 0 },
		"malformed address":    func(r *email.VerificationSendResult) { r.AddressID = "bad id" },
	} {
		r := committed
		change(&r)
		if err := r.Validate(); !errors.Is(err, email.ErrInvalidVerification) {
			t.Errorf("%s: admitted: %v", name, err)
		}
		if err := email.ChangeRequestResult(r).Validate(); !errors.Is(err, email.ErrInvalidVerification) {
			t.Errorf("%s: change result admitted: %v", name, err)
		}
	}
}
