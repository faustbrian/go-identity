package postgres

import (
	"context"
	"testing"
)

type privacyCompanionProbe struct{ *privacyCutProbe }

func (p *privacyCompanionProbe) CapturePrivacyExportCut(ctx context.Context, h PrivacyExportCutWork) (uint64, error) {
	if p.inspect != nil {
		return p.inspect(ctx, h)
	}
	_, _, _, err := h.Scope(p)
	return p.position, err
}

func (*privacyCompanionProbe) CapturePrivacyExportFragment(context.Context, PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error) {
	return PrivacyExportFragmentCapture{}, nil
}

func TestPrivacyExportStagedCompanionRequiresExactSelectedInstance(t *testing.T) {
	for _, phase := range []string{"cut", "fragment"} {
		for _, tc := range []struct {
			name   string
			owner  int
			target int
		}{{"selected instance", 1, 3}, {"same descriptor substitute", 1, 3}, {"journal projection", 1, 2}, {"journal caller", 2, 1}, {"self", 1, 1}, {"typed nil", 1, 3}, {"foreign caller", 1, 3}} {
			t.Run(phase+"/"+tc.name, func(t *testing.T) {
				w, command, existing := privacyCutFixture(t)
				p := &privacyCompanionProbe{existing[tc.owner]}
				peer := &privacyCompanionProbe{existing[tc.target]}
				if tc.owner == tc.target {
					peer = p
				}
				members := make([]Contributor, 0, len(w.state.registry.entries))
				for _, current := range w.state.registry.entries {
					switch current.descriptor.Owner {
					case p.owner:
						members = append(members, p)
					case peer.owner:
						members = append(members, peer)
					default:
						members = append(members, current.contributor)
					}
				}
				registry, err := NewContributorRegistry(members)
				if err != nil {
					t.Fatal(err)
				}
				w.state.registry = registry.state
				var companion PrivacyExportStagedContributor = peer
				var caller PrivacyExportStagedContributor = p
				switch tc.name {
				case "same descriptor substitute":
					companion = &privacyCompanionProbe{peer.privacyCutProbe}
				case "typed nil":
					companion = (*privacyCompanionProbe)(nil)
				case "foreign caller":
					caller = peer
				}
				var observed, called bool
				var require func() error
				p.inspect = func(_ context.Context, h PrivacyExportCutWork) (uint64, error) {
					called = true
					require = func() error { return h.RequireStagedCompanion(caller, companion) }
					if phase == "fragment" {
						fragment := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{access: h, participant: p}}
						require = func() error { return fragment.RequireStagedCompanion(caller, companion) }
					}
					observed = require() == nil
					// An ignored denial cannot permit the original Work to finish.
					return p.position, nil
				}
				cuts, err := capturePrivacyExportCuts(w.state.ctx, w, command)
				if !called {
					t.Fatal("original subject Work did not invoke the selected owner")
				}
				if tc.name == "selected instance" {
					if !observed || err != nil || len(cuts) != len(command.Projections) || w.usable() != nil || w.state.sqlStarted {
						t.Fatal("exact staged companion did not preserve the original capture", err)
					}
					if require() == nil || w.usable() == nil {
						t.Fatal("retained companion check remained valid outside the invocation")
					}
					return
				}
				if observed || err == nil || cuts != nil || w.usable() == nil {
					t.Fatal("inexact staged companion did not deny the complete capture")
				}
			})
		}
	}
}
