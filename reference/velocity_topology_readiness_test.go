package reference

import (
	"context"
	"errors"
	"testing"
)

type fakeTopology struct {
	err   error
	calls int
}

func (f *fakeTopology) CheckTopology(context.Context) error {
	f.calls++
	return f.err
}

// Readiness denies a non-durable graph whose velocity probe fails and never
// probes durable admission.
func TestVelocityTopologyReadiness(t *testing.T) {
	refused := &fakeTopology{err: errors.New("endpoint does not match")}
	if velocityTopologyReady(t.Context(), refused, false) || refused.calls != 1 {
		t.Fatal("failed probe left a non-durable graph ready")
	}
	matched := &fakeTopology{}
	if !velocityTopologyReady(t.Context(), matched, false) || matched.calls != 1 {
		t.Fatal("matching probe denied readiness")
	}
	durable := &fakeTopology{err: errors.New("unused")}
	if !velocityTopologyReady(t.Context(), durable, true) || durable.calls != 0 {
		t.Fatal("durable admission was probed")
	}
}
