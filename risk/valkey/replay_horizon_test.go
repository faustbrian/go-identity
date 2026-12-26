package valkey

import (
	"strconv"
	"strings"
	"testing"
)

// ReplayHorizon is the horizon the mutation and recovery replay scripts use
// for probe and replay keys; a script change must move the constant too.
func TestReplayHorizonMatchesTheScripts(t *testing.T) {
	want := strconv.FormatInt(ReplayHorizon.Microseconds(), 10)
	for name, script := range map[string]string{"mutation": mutationScriptBody, "recovery replay": recoveryReplayScript} {
		header, _, _ := strings.Cut(script, "\n")
		if !strings.Contains(script, "local exact, horizon, probes = 9007199254740991, "+want+", 8") {
			t.Fatal(name, "script horizon differs from ReplayHorizon", header)
		}
	}
}
