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

func TestVelocityExhaustionAuditRejectsZeroAndCancelledCustody(t *testing.T) {
	var owner VelocityJournal
	if _, err := owner.PrepareExhaustionAudit(context.Background(), VelocityAttempt{}, risk.CounterResult{}, VelocityExhaustionAuditInput{}); err == nil {
		t.Fatal("zero native owner prepared a exhaustion audit")
	}
	if err := owner.RecordExhaustionAudited(context.Background(), VelocityExhaustionAudit{}); err == nil {
		t.Fatal("zero intent confirmed exhaustion")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := owner.PrepareExhaustionAudit(ctx, VelocityAttempt{}, risk.CounterResult{}, VelocityExhaustionAuditInput{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled preparation lost original context", err)
	}
	var original VelocityExhaustionAudit
	if original.EventID() != "" {
		t.Fatal("zero intent exposed an event identity")
	}
	if _, err := json.Marshal(original); !errors.Is(err, risk.ErrSensitiveSerialization) {
		t.Fatal("audit intent serialized native custody", err)
	}
	if !strings.Contains(fmt.Sprintf("%#v", original), "redacted") {
		t.Fatal("audit intent formatting exposed native custody")
	}
}
