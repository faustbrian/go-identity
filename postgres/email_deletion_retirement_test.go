package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestEmailDeletionRetirementRejectsUnboundedContextBeforeIO(t *testing.T) {
	domain, err := NewEmailDeletionRetirementDomain(EmailDeletionRetirementConfig{ConsumerContract: StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 1, CurrentKeyVersion: 1, RetainedKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() != nil {
			t.Fatal("unbounded deletion retirement reached transaction IO")
		}
	}()
	intent := EmailDeletionRetirementIntent{Scope: DeletionCascadeScope{TenantID: "tenant", UserID: "subject", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1}, CommandID: identity.CommandID("AgICAgICAgICAgICAgICAg"), ExpectedUserVersion: 2, PrivacyEpoch: 2}
	if r, err := domain.Retire(context.Background(), &unboundedEmailRetirementTx{}, intent); err == nil || r.Count != 0 {
		t.Fatal("unbounded deletion effect admitted")
	}
}
