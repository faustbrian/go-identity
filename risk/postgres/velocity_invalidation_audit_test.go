package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

func TestVelocityUnavailableAuditRejectsZeroAndCancelledCustody(t *testing.T) {
	var owner VelocityRecovery
	if _, err := owner.PrepareUnavailableAudit(context.Background(), VelocityHealthy{}, VelocityUnavailableAuditInput{}); err == nil {
		t.Fatal("zero native owner prepared a canonical mutation audit")
	}
	if err := owner.InvalidateHealthyAudited(context.Background(), VelocityUnavailableAudit{}); err == nil {
		t.Fatal("zero audit intent mutated health")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := owner.PrepareUnavailableAudit(ctx, VelocityHealthy{}, VelocityUnavailableAuditInput{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled preparation lost original context", err)
	}
	var original VelocityUnavailableAudit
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

func TestVelocityUnavailableCommitErrorPreservesOriginalAmbiguity(t *testing.T) {
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = velocityUnavailableCommitError(ctx, command)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID != command || !errors.Is(err, context.Canceled) {
		t.Fatal("commit ambiguity lost original command or caller cancellation", err)
	}
}
