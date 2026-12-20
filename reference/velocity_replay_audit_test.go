package reference

import "testing"

func TestVelocityReplayAuditRequiresExplicitImmutableSelection(t *testing.T) {
	config := canonicalVelocityPublicationSelection()
	legacy, err := newVelocityPublicationLifecycle(config)
	if err != nil || legacy == nil || legacy.replayAudit {
		t.Fatal("ordinary canonical publication enabled replay auditing", err)
	}
	config.Velocity.PublicationLifecycle.ReplayAudit = true
	selected, err := newVelocityPublicationLifecycle(config)
	if err != nil || selected == nil || !selected.replayAudit {
		t.Fatal("explicit existing-worker replay audit rejected", err)
	}
	config.Velocity.PublicationLifecycle.ReplayAudit = false
	if !selected.replayAudit || legacy.replayAudit {
		t.Fatal("configuration mutation changed retained audit selection")
	}
	if selected.workerActor != legacy.workerActor || selected.policy != legacy.policy {
		t.Fatal("replay audit replaced trusted publication attribution")
	}
}
