package postgres

import (
	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
	"testing"
)

func TestEmailDeletionCheckpointIsDistinctOriginalOperation(t *testing.T) {
	c := email.LifecycleCheckpointCommand{Operation: email.LifecycleCheckpointDelete, TenantID: "tenant", SubjectID: "subject", SnapshotID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, CommandID: "AgICAgICAgICAgICAgICAg", ExpectedVersion: 2, PrivacyEpoch: 2, PolicyVersion: 1, ContributorVersion: 1}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	var owner *DeletionCheckpointContributor
	r, err := owner.ContributeLifecycle(t.Context(), c)
	if err == nil || r.Acknowledgement.Valid() {
		t.Fatal("nil deletion owner accepted original command")
	}
}

func TestAnonymizationCheckpointRejectsDeletionBeforeIO(t *testing.T) {
	c := email.LifecycleCheckpointCommand{Operation: email.LifecycleCheckpointDelete, TenantID: "tenant", SubjectID: "subject", SnapshotID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, CommandID: "AgICAgICAgICAgICAgICAg", ExpectedVersion: 2, PrivacyEpoch: 2, PolicyVersion: 1, ContributorVersion: 1}
	owner := &LifecycleCheckpointContributor{config: LifecycleCheckpointConfig{Retirement: kernel.EmailAnonymizationRetirementConfig{RetentionPolicyVersion: 1, ConsumerContract: kernel.StatusConsumerContract{Version: 1}}}}
	defer func() {
		if recover() != nil {
			t.Fatal("deletion command escaped closed anonymization dispatch")
		}
	}()
	if result, err := owner.ContributeLifecycle(t.Context(), c); err == nil || result.Acknowledgement.Valid() {
		t.Fatal("anonymization owner accepted deletion")
	}
}

func TestDeletionCheckpointRejectsAnonymizationBeforeIO(t *testing.T) {
	c := email.LifecycleCheckpointCommand{Operation: email.LifecycleCheckpointAnonymize, TenantID: "tenant", SubjectID: "subject", SnapshotID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, CommandID: "AgICAgICAgICAgICAgICAg", ExpectedVersion: 2, PrivacyEpoch: 2, PolicyVersion: 1, ContributorVersion: 1}
	owner := &DeletionCheckpointContributor{config: DeletionCheckpointConfig{Retirement: kernel.EmailDeletionRetirementConfig{RetentionPolicyVersion: 1, ConsumerContract: kernel.StatusConsumerContract{Version: 1}}}}
	defer func() {
		if recover() != nil {
			t.Fatal("anonymization command escaped closed deletion dispatch")
		}
	}()
	if result, err := owner.ContributeLifecycle(t.Context(), c); err == nil || result.Acknowledgement.Valid() {
		t.Fatal("deletion owner accepted anonymization")
	}
}
