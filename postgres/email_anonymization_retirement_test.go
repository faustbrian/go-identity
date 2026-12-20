package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestEmailAnonymizationRetirementRequiresNativeAdmission(t *testing.T) {
	domain, err := NewEmailAnonymizationRetirementDomain(EmailAnonymizationRetirementConfig{ConsumerContract: StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 1, CurrentKeyVersion: 1, RetainedKeys: map[uint32][32]byte{1: {1}}, ReuseCooldown: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := domain.Retire(context.Background(), nil, EmailAnonymizationRetirementIntent{}); err == nil || result.Count != 0 || result.ContentDigest != ([32]byte{}) {
		t.Fatal("unadmitted transaction retired email identifiers")
	}
}

type unboundedEmailRetirementTx struct{ pgx.Tx }

func TestEmailAnonymizationRetirementRejectsUnboundedContextBeforeIO(t *testing.T) {
	domain, err := NewEmailAnonymizationRetirementDomain(EmailAnonymizationRetirementConfig{ConsumerContract: StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 1, CurrentKeyVersion: 1, RetainedKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() != nil {
			t.Fatal("unbounded native retirement reached transaction IO")
		}
	}()
	intent := EmailAnonymizationRetirementIntent{Scope: UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "subject", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1}, CommandID: "AgICAgICAgICAgICAgICAg", ExpectedUserVersion: 2, PrivacyEpoch: 2}
	if _, err := domain.Retire(context.Background(), &unboundedEmailRetirementTx{}, intent); err == nil {
		t.Fatal("unbounded native effect admitted")
	}
}

func TestEmailAnonymizationRetirementPolicyRedactsKeys(t *testing.T) {
	policy := EmailAnonymizationRetirementConfig{CurrentKeyVersion: 1, RetainedKeys: map[uint32][32]byte{1: {1}}}
	if fmt.Sprintf("%+v", policy) != "postgres.EmailAnonymizationRetirementConfig(redacted)" {
		t.Fatal("retirement policy exposed key map")
	}
	if _, err := json.Marshal(policy); err == nil {
		t.Fatal("retirement key policy serialized")
	}
}
