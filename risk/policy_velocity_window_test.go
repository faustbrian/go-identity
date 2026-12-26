package risk

import (
	"testing"
	"time"
)

func TestPolicyMaximumVelocityWindowReportsTheBound(t *testing.T) {
	if (Policy{}).MaximumVelocityWindow() != 0 {
		t.Fatal("a zero policy reported a window")
	}
	p := Policy{state: &policyState{limits: VelocityLimits{MaxWindow: 30 * time.Minute}}}
	if p.MaximumVelocityWindow() != 30*time.Minute {
		t.Fatal("the bound was not reported")
	}
}
