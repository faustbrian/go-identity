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

func TestVelocityReplayAuditRejectsZeroAndCancelledCustody(t *testing.T) {
	var owner VelocityRecovery
	if _, err := owner.PrepareReplayAudit(context.Background(), VelocityRecoveryLease{}, risk.VelocityLease{}, risk.VelocityAcknowledgement{}, VelocityReplayAuditInput{}); err == nil {
		t.Fatal("zero native owner prepared a replay audit")
	}
	if err := owner.RecordAppliedAudited(context.Background(), VelocityReplayAudit{}); err == nil {
		t.Fatal("zero intent confirmed replay")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := owner.PrepareReplayAudit(ctx, VelocityRecoveryLease{}, risk.VelocityLease{}, risk.VelocityAcknowledgement{}, VelocityReplayAuditInput{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled preparation lost original context", err)
	}
	var original VelocityReplayAudit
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
