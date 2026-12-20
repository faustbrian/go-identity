package postgres

import (
	"context"
	"github.com/faustbrian/go-identity/email"
	"testing"
)

func TestEmailLifecycleCheckpointRejectsUnboundOwner(t *testing.T) {
	c := email.LifecycleCheckpointCommand{Operation: email.LifecycleCheckpointAnonymize, TenantID: "tenant", SubjectID: "subject", SnapshotID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, CommandID: "AgICAgICAgICAgICAgICAg", ExpectedVersion: 2, PrivacyEpoch: 2, PolicyVersion: 1, ContributorVersion: 1}
	var owner *LifecycleCheckpointContributor
	var port email.LifecycleCheckpointContributor = owner
	result, err := port.ContributeLifecycle(context.Background(), c)
	if err == nil || result.Acknowledgement.Valid() || result.ContentDigest != ([32]byte{}) {
		t.Fatal("unconfigured owner returned usable email completion")
	}
}
