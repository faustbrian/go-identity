package risk

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The protected provider requirement refuses a nil or finished context, a
// panicking or rewound clock, and returns cancellation that arrives during
// its reassessment.
func TestRequireProtectedProviderAdmissionRefusals(t *testing.T) {
	now := testContext().Now
	clock := func() time.Time { return now }
	_, _, scope, e := protectedCustodyFixture(t, &clock)
	r, err := e.EvaluateProtectedProviders(t.Context(), EvaluateRequest{Context: scope, Phase: NonIssuing})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RequireProtectedProviderAdmission(t.Context(), r, scope); err != nil {
		t.Fatal("fixture: the fresh protected result was refused", err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if err := e.RequireProtectedProviderAdmission(nil, r, scope); !errors.Is(err, ErrInvalidContext) {
		t.Fatal("nil context required", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := e.RequireProtectedProviderAdmission(cancelled, r, scope); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context required", err)
	}
	// The opening check passes; the reassessment and its follow-up see the
	// cancellation.
	if err := e.RequireProtectedProviderAdmission(&flippingContext{Context: t.Context(), checks: 1}, r, scope); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation during reassessment was not returned", err)
	}
	clock = func() time.Time { return now.Add(-time.Second) }
	if err := e.RequireProtectedProviderAdmission(t.Context(), r, scope); !errors.Is(err, ErrInvalidProtectedProviderAdmission) {
		t.Fatal("a rewound clock required", err)
	}
	clock = func() time.Time { panic("clock unavailable") }
	if err := e.RequireProtectedProviderAdmission(t.Context(), r, scope); !errors.Is(err, ErrInvalidProtectedProviderAdmission) {
		t.Fatal("a panicking clock required", err)
	}
}
