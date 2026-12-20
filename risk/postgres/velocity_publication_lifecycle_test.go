package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/risk"
)

func TestPublicationLifecycleRejectsZeroAndCancelledCustody(t *testing.T) {
	var r VelocityRecovery
	if _, err := r.PreparePublicationLifecycle(context.Background(), VelocityPublicationAudit{}, nil); err == nil {
		t.Fatal("zero audit/custody acquired a lifecycle intent")
	}
	if err := r.ConfirmPublicationLifecycle(context.Background(), VelocityPublicationLifecycle{}); err == nil {
		t.Fatal("zero lifecycle intent confirmed publication")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.PreparePublicationLifecycle(ctx, VelocityPublicationAudit{}, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("lifecycle preparation lost cancellation", err)
	}
	var p VelocityPublicationLifecycle
	if p.EventID() != "" {
		t.Fatal("zero intent exposed canonical event identity")
	}
	if _, err := json.Marshal(p); !errors.Is(err, risk.ErrSensitiveSerialization) || !strings.Contains(fmt.Sprintf("%#v", p), "redacted") {
		t.Fatal("lifecycle intent leaked native custody", err)
	}
}
