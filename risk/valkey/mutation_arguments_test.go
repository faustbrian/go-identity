package valkey

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// clonePlan copies a plan deeply enough that a row can change one field.
func clonePlan(p commandPlan) commandPlan {
	p.keys = slices.Clone(p.keys)
	p.targets = slices.Clone(p.targets)
	for i := range p.targets {
		p.targets[i].Keys = slices.Clone(p.targets[i].Keys)
	}
	return p
}

// The argument builders accept each bound at its limit and refuse one step
// past it, and refuse every malformed field on its own, so no single check
// can loosen or tighten unnoticed.
func TestCommandArgumentsBounds(t *testing.T) {
	base := scriptPlan(t, "argument-bounds", 9, 8, 7, 6)
	if len(base.targets) != 4 || len(base.targets[0].Keys) != 4 {
		t.Fatal("the fixture is not the largest plan")
	}
	prefix := "irv2:{" + base.slot + "}:"
	oneTarget := func(p *commandPlan) {
		aliases := len(p.targets[0].Keys)
		p.targets = p.targets[:1]
		p.keys = p.keys[:2+capacityProbeCount+aliases]
	}
	for name, tc := range map[string]struct {
		change func(*commandPlan)
		ok     bool
	}{
		"the largest plan":       {func(*commandPlan) {}, true},
		"a zero window":          {func(p *commandPlan) { p.window = 0 }, false},
		"a one-hour window":      {func(p *commandPlan) { p.window = time.Hour }, true},
		"a window past one hour": {func(p *commandPlan) { p.window = time.Hour + time.Microsecond }, false},
		"one target":             {oneTarget, true},
		"no targets":             {func(p *commandPlan) { p.targets, p.keys = nil, p.keys[:2+capacityProbeCount] }, false},
		"five aliases": {func(p *commandPlan) {
			p.targets = p.targets[:1]
			p.targets[0].Keys = append(p.targets[0].Keys, p.targets[0].Keys[0])
			p.keys = append(p.keys[:2+capacityProbeCount+4], prefix+"counter:fifth")
		}, false},
		"a key of 256 bytes":           {func(p *commandPlan) { p.keys[2] = prefix + strings.Repeat("k", 256-len(prefix)) }, true},
		"a key past 256 bytes":         {func(p *commandPlan) { p.keys[2] = prefix + strings.Repeat("k", 257-len(prefix)) }, false},
		"a dimension of 64 bytes":      {func(p *commandPlan) { p.targets[0].Dimension = risk.Dimension(strings.Repeat("d", 64)) }, true},
		"a dimension past 64 bytes":    {func(p *commandPlan) { p.targets[0].Dimension = risk.Dimension(strings.Repeat("d", 65)) }, false},
		"a dimension with a separator": {func(p *commandPlan) { p.targets[0].Dimension = "a|b" }, false},
		"a dimension with a space":     {func(p *commandPlan) { p.targets[0].Dimension = "a b" }, false},
		"a target with fewer aliases":  {func(p *commandPlan) { p.targets[1].Keys = p.targets[1].Keys[:3] }, false},
	} {
		p := clonePlan(base)
		tc.change(&p)
		_, err := commandArguments(p)
		if tc.ok != (err == nil) || !tc.ok && !errors.Is(err, risk.ErrInvalidCounterCommand) {
			t.Fatal("a command argument bound moved", name, err)
		}
	}
	marker := "confirmed|" + base.epoch + "|"
	for name, tc := range map[string]struct {
		expected string
		ok       bool
	}{
		"a marker of 384 bytes":     {marker + strings.Repeat("m", 384-len(marker)), true},
		"a marker past 384 bytes":   {marker + strings.Repeat("m", 385-len(marker)), false},
		"a marker of another epoch": {"confirmed|" + strings.Repeat("0", 32) + "|x", false},
	} {
		p := clonePlan(base)
		p.expected = tc.expected
		if _, err := mutationArguments(p); tc.ok != (err == nil) {
			t.Fatal("a mutation marker bound moved", name, err)
		}
	}
}
