package valkey

import (
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// Every EVAL the owner sends fits encodeNativeRequests' bounds of 64 fields,
// 8192 bytes a field and 32768 bytes a request, so eval's encode refusal is
// unreachable. The largest plan carries four targets with four retained
// aliases each. Markers are a fixed set of hex and decimal fields: a recovery
// marker is at most 128 bytes and a covered publication marker adds a 64-hex
// closure ID and six decimal fields, so 1024-byte stand-ins bound them all.
// Cluster shard slot text is validated to at most 4096 bytes.
func TestEveryEvalRequestFitsTheWireBound(t *testing.T) {
	plan := scriptPlan(t, "wire-bound", 9, 8, 7, 6)
	if len(plan.targets) != 4 || len(plan.targets[0].Keys) != 4 || len(plan.keys) != 2+capacityProbeCount+16 {
		t.Fatal("the fixture is not the largest plan", len(plan.targets), len(plan.keys))
	}
	mutation, err := mutationArguments(plan)
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	snapshots := make([]risk.Counter, len(plan.targets))
	for i, target := range plan.targets {
		snapshots[i] = risk.Counter{Kind: string(target.Dimension), Value: maximumExactInteger, ObservedAt: observed, WindowStartedAt: observed, WindowExpiresAt: observed.Add(plan.window)}
	}
	replay, err := recoveryArguments(plan, recoveryMarker(plan, "18446744073709551615", strings.Repeat("a", 32), int64(maximumExactInteger)), snapshots)
	if err != nil {
		t.Fatal(err)
	}
	marker := strings.Repeat("m", 1024)
	for name, request := range map[string]struct {
		script     string
		keys, args []string
	}{
		"mutation":           {mutationScript, plan.keys, mutation},
		"recovery replay":    {recoveryReplayScript, plan.keys, replay},
		"recovery noncommit": {recoveryNoncommitScript, plan.keys[:10], []string{marker, plan.fingerprint}},
		"pending recovery":   {pendingRecoveryScript, plan.keys[:2], []string{marker, plan.fingerprint, "4"}},
		"recovery fence":     {recoveryFenceScript, plan.keys[:1], []string{marker, marker}},
		"publication":        {publicationScript, plan.keys[:1], []string{marker, marker}},
		"confirmation":       {confirmationScript, plan.keys[:1], []string{marker, marker}},
		"current check":      {currentCheckScript, plan.keys[:1], []string{marker}},
		"native profile":     {nativeProfileScript, nil, []string{TopologyClusterReplicated, strings.Repeat("9", 4096), "16384"}},
		"cluster map":        {clusterMapScript, nil, []string{"16384", "16384"}},
	} {
		fields := append([]string{"EVAL", request.script, "26"}, request.keys...)
		if _, err := encodeNativeRequests([][]string{append(fields, request.args...)}); err != nil {
			t.Fatal("an EVAL request exceeds the native wire bound", name, len(request.script), len(fields)+len(request.args))
		}
	}
}
