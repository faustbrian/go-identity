package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

func TestHIBPCurrentPolicyScreeningRequiresActualNativePair(t *testing.T) {
	for _, configuration := range []*riskpg.HIBPConfigurationChangeExecutor{nil, {}} {
		for _, policy := range []*riskpg.RiskPolicyChangeExecutor{nil, {}} {
			if owner, err := NewHIBPCurrentPolicyScreening(nil, nil, configuration, policy); err == nil || owner != nil {
				t.Fatal("missing actual configuration/policy owners admitted")
			}
			if owner, err := NewHIBPCurrentPolicyScreening(&HIBPCacheScreening{}, &HIBPCacheScreening{}, configuration, policy); err == nil || owner != nil {
				t.Fatal("zero cache pair acquired native policy custody")
			}
		}
	}
	var zero *HIBPCurrentPolicyScreening
	if signal, err := zero.Assess(t.Context(), hibp.CheckRequest{}); err == nil || signal.State != 0 {
		t.Fatal("zero selected consumer returned evidence")
	}
	if assessment, err := zero.AssessCurrent(t.Context(), risk.Context{}, nil); err == nil || assessment.PolicyVersion != 0 {
		t.Fatal("zero selected consumer returned assessment")
	}
}

func TestHIBPCurrentPolicyScreeningRejectsEmptyCancelledOwnerAndRedacts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	owner := &HIBPCurrentPolicyScreening{}
	if _, err := owner.Assess(ctx, hibp.CheckRequest{}); err == nil {
		t.Fatal("empty consumer screened a candidate")
	}
	if _, err := owner.AssessCurrent(ctx, risk.Context{}, nil); err == nil {
		t.Fatal("empty consumer assessed facts")
	}
	if !strings.Contains(strings.ToLower(fmt.Sprintf("%#v", owner)), "redacted") {
		t.Fatal("selected consumer exposed native owners")
	}
	if _, err := json.Marshal(owner); !errors.Is(err, risk.ErrSensitiveSerialization) {
		t.Fatal("selected consumer serialized", err)
	}
}
