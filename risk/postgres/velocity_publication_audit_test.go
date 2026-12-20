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

func TestVelocityPublicationAuditRejectsZeroAndCancelledCustody(t *testing.T) {
	var owner VelocityRecovery
	if _, err := owner.PreparePublicationAudit(context.Background(), VelocityRecoveryLease{}, risk.VelocityLease{}, VelocityRecoveryClosure{}, risk.VelocityClosure{}, risk.VelocityPublication{}, VelocityPublicationAuditInput{}); err == nil {
		t.Fatal("zero native owner prepared a publication audit")
	}
	if err := owner.ConfirmPublicationAudited(context.Background(), VelocityPublicationAudit{}); err == nil {
		t.Fatal("zero intent confirmed publication")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := owner.PreparePublicationAudit(ctx, VelocityRecoveryLease{}, risk.VelocityLease{}, VelocityRecoveryClosure{}, risk.VelocityClosure{}, risk.VelocityPublication{}, VelocityPublicationAuditInput{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled preparation lost original context", err)
	}
	var original VelocityPublicationAudit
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
