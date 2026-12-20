package email

import "testing"

func TestLifecycleCheckpointCommandRequiresExactOriginalAnonymization(t *testing.T) {
	c := LifecycleCheckpointCommand{Operation: LifecycleCheckpointAnonymize, TenantID: "tenant", SubjectID: "subject", SnapshotID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, CommandID: "AgICAgICAgICAgICAgICAg", ExpectedVersion: 2, PrivacyEpoch: 2, PolicyVersion: 1, ContributorVersion: 1}
	if c.Validate() != nil {
		t.Fatal("complete original scope rejected")
	}
	for _, edit := range []func(*LifecycleCheckpointCommand){func(c *LifecycleCheckpointCommand) { c.CommandID = "" }, func(c *LifecycleCheckpointCommand) { c.Generation = 0 }, func(c *LifecycleCheckpointCommand) { c.PrivacyEpoch = 0 }, func(c *LifecycleCheckpointCommand) { c.ExpectedVersion = 0 }, func(c *LifecycleCheckpointCommand) { c.PolicyVersion = 0 }, func(c *LifecycleCheckpointCommand) { c.ContributorVersion = 0 }, func(c *LifecycleCheckpointCommand) { c.Operation = "delete" }} {
		changed := c
		edit(&changed)
		if changed.Validate() == nil {
			t.Fatal("unbound or unsupported command accepted")
		}
	}
}
