package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

type privacyCutProbe struct {
	owner    string
	position uint64
	retained PrivacyExportCutWork
	inspect  func(context.Context, PrivacyExportCutWork) (uint64, error)
}

func (p *privacyCutProbe) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: p.owner, ContractID: p.owner + "/privacy-cut-v1", Version: 1}
}

func (p *privacyCutProbe) CapturePrivacyExportCut(ctx context.Context, h PrivacyExportCutWork) (uint64, error) {
	p.retained = h
	if p.inspect != nil {
		return p.inspect(ctx, h)
	}
	_, _, _, err := h.Scope(p)
	return p.position, err
}

// Invocation tests supply allocation metadata only after the actual initial
// admission invocation. SQL allocation/lock custody has separate real-PG tests;
// this fixture neither seals a snapshot nor manufactures lifecycle authority.
func privacyCutFixture(t *testing.T) (Work, identity.PrivacyExportRequestCommand, []*privacyCutProbe) {
	t.Helper()
	admission := &privacyAdmissionProbe{}
	w, c := privacyAdmissionFixture(t, admission)
	contributors := []Contributor{admission}
	var probes []*privacyCutProbe
	for i, owner := range identity.PrivacyExportContributorsV1() {
		p := &privacyCutProbe{owner: owner, position: uint64(100 + i)}
		probes = append(probes, p)
		contributors = append(contributors, p)
		if i%2 == 0 {
			c.Projections[i].ProjectionID = identity.PrivacyExportSubjectJournalV1
		}
	}
	// Registration order must not replace the manifest's capture order.
	slices.Reverse(contributors)
	registry, err := NewContributorRegistry(contributors)
	if err != nil {
		t.Fatal(err)
	}
	w.state.registry = registry.state
	if err := runPrivacyExportAdmission(w.state.ctx, w, c, false); err != nil {
		t.Fatal(err)
	}
	digest, err := identity.PrivacyExportIntentDigest(c)
	if err != nil {
		t.Fatal(err)
	}
	w.state.privacyAllocation = &privacyAllocation{exportID: "AgICAgICAgICAgICAgICAg", identityVersion: c.ExpectedIdentityVersion, authorityVersion: c.ExpectedAuthorityVersion, privacyEpoch: c.ExpectedPrivacyEpoch + 1, requestedAtMicroseconds: 1, intentDigest: digest}
	return w, c, probes
}

func TestPrivacyCutCapturesExactOrderedPositionsAndScope(t *testing.T) {
	w, c, probes := privacyCutFixture(t)
	var called []string
	for i, p := range probes {
		p.inspect = func(_ context.Context, h PrivacyExportCutWork) (uint64, error) {
			tenant, subject, projection, err := h.Scope(p)
			if err != nil || tenant != c.Binding.TenantID || subject != c.Binding.UserID || projection != c.Projections[i] {
				t.Fatal("cut scope changed", err)
			}
			called = append(called, projection.ContributorID)
			if strings.Contains(fmt.Sprintf("%+v", h), string(subject)) {
				t.Fatal("handle exposed subject")
			}
			if _, err := json.Marshal(h); err == nil {
				t.Fatal("handle serialized")
			}
			if _, err := h.MarshalText(); err == nil {
				t.Fatal("handle serialized as text")
			}
			return p.position, nil
		}
	}
	cuts, err := capturePrivacyExportCuts(w.state.ctx, w, c)
	if err != nil || len(cuts) != 23 || !slices.Equal(called, identity.PrivacyExportContributorsV1()) {
		t.Fatal("incomplete or unordered capture", cuts, err)
	}
	for i, cut := range cuts {
		if cut.ContributorID != c.Projections[i].ContributorID || cut.ProjectionID != c.Projections[i].ProjectionID || cut.CheckpointPosition != probes[i].position {
			t.Fatal("captured cut differs from exact owner", cut)
		}
	}
	if w.usable() != nil || w.state.privacyReceipt != nil || w.state.sqlStarted {
		t.Fatal("capture fabricated durable admission or performed unowned SQL")
	}
	if got, err := capturePrivacyExportCuts(w.state.ctx, w, c); err == nil || got != nil || w.usable() == nil {
		t.Fatal("capture repeated or failure did not poison original Work")
	}
}

func TestPrivacyCutUsesFrozenAdmissionProjections(t *testing.T) {
	w, c, probes := privacyCutFixture(t)
	expected := slices.Clone(c.Projections)
	probes[0].inspect = func(context.Context, PrivacyExportCutWork) (uint64, error) {
		// A trusted adapter may share caller-owned configuration. It must not be
		// able to redirect this phase by changing that original command slice.
		c.Projections[1].ProjectionID = identity.PrivacyExportSubjectJournalV1
		return probes[0].position, nil
	}
	cuts, err := capturePrivacyExportCuts(w.state.ctx, w, c)
	if err != nil {
		t.Fatal(err)
	}
	for i, cut := range cuts {
		if cut.ContributorID != expected[i].ContributorID || cut.ProjectionID != expected[i].ProjectionID {
			t.Fatal("caller-owned projection slice redirected frozen cut")
		}
	}
}

func TestPrivacyCutRejectsMissingOrMismatchedOwnerBeforeAnyCapture(t *testing.T) {
	for _, name := range []string{"missing", "wrong owner", "wrong contract", "wrong version", "wrong role"} {
		t.Run(name, func(t *testing.T) {
			w, c, probes := privacyCutFixture(t)
			var contributors []Contributor
			for i, p := range probes {
				p.inspect = func(context.Context, PrivacyExportCutWork) (uint64, error) {
					t.Fatal("capture started before complete owner selection")
					return 0, nil
				}
				if i != len(probes)-1 {
					contributors = append(contributors, p)
					continue
				}
				d := p.Descriptor()
				switch name {
				case "missing":
					continue
				case "wrong owner":
					d.Owner = "wrong"
				case "wrong contract":
					d.ContractID += "-other"
				case "wrong version":
					d.Version++
				}
				contributors = append(contributors, privacyCutDescriptorOnly{descriptor: d})
			}
			registry, err := NewContributorRegistry(contributors)
			if err != nil {
				t.Fatal(err)
			}
			w.state.registry = registry.state
			if got, err := capturePrivacyExportCuts(w.state.ctx, w, c); err == nil || got != nil || w.usable() == nil {
				t.Fatal("inexact owner admitted", err)
			}
		})
	}
}

type privacyCutDescriptorOnly struct{ descriptor ContributorDescriptor }

func (p privacyCutDescriptorOnly) Descriptor() ContributorDescriptor { return p.descriptor }

func TestPrivacyCutRejectsInvalidPhaseAndAllocation(t *testing.T) {
	for _, name := range []string{"nil context", "unreserved", "missing admission", "incomplete admission", "active admission", "final admission", "missing allocation", "changed digest", "changed identity", "changed authority", "changed epoch", "invalid export", "invalid time", "queued", "changed command", "missing registry"} {
		t.Run(name, func(t *testing.T) {
			w, c, _ := privacyCutFixture(t)
			ctx := w.state.ctx
			switch name {
			case "nil context":
				ctx = nil
			case "unreserved":
				w.state.generation = 0
			case "missing admission":
				w.state.privacyAdmission = nil
			case "incomplete admission":
				w.state.privacyAdmission.initialDone = false
			case "active admission":
				w.state.privacyAdmission.active = true
			case "final admission":
				w.state.privacyAdmission.finalDone = true
			case "missing allocation":
				w.state.privacyAllocation = nil
			case "changed digest":
				w.state.privacyAllocation.intentDigest[0]++
			case "changed identity":
				w.state.privacyAllocation.identityVersion++
			case "changed authority":
				w.state.privacyAllocation.authorityVersion++
			case "changed epoch":
				w.state.privacyAllocation.privacyEpoch++
			case "invalid export":
				w.state.privacyAllocation.exportID = ""
			case "invalid time":
				w.state.privacyAllocation.requestedAtMicroseconds = math.MaxInt64
			case "queued":
				w.state.privacyReceipt = &identity.PrivacyExportRequestReceipt{}
			case "changed command":
				c.MaximumBytes++
			case "missing registry":
				w.state.registry = nil
			}
			if got, err := capturePrivacyExportCuts(ctx, w, c); err == nil || got != nil || w.usable() == nil {
				t.Fatal("invalid phase admitted", err)
			}
		})
	}
	if got, err := capturePrivacyExportCuts(context.Background(), Work{}, identity.PrivacyExportRequestCommand{}); err == nil || got != nil {
		t.Fatal("zero Work captured cuts")
	}
}

func TestPrivacyCutFailuresPoisonOriginalWorkWithoutPartialResult(t *testing.T) {
	for _, name := range []string{"zero position", "unavailable", "panic", "cancel", "reentrant", "foreign scope", "nil scope", "nil query", "foreign query", "cancelled query", "oversized query", "active cursor", "stale generation", "changed phase"} {
		t.Run(name, func(t *testing.T) {
			w, c, probes := privacyCutFixture(t)
			p := probes[10]
			p.inspect = func(ctx context.Context, h PrivacyExportCutWork) (uint64, error) {
				switch name {
				case "zero position":
					return 0, nil
				case "unavailable":
					return 0, fmt.Errorf("private adapter diagnostic")
				case "panic":
					panic("private adapter diagnostic")
				case "cancel":
					w.state.cancel()
				case "reentrant":
					_, _ = capturePrivacyExportCuts(ctx, w, c)
				case "foreign scope":
					_, _, _, _ = h.Scope(&privacyCutProbe{owner: p.owner})
				case "nil scope":
					_, _, _, _ = h.Scope(nil)
				case "nil query":
					_, _ = h.Query(nil, p, "SELECT 1")
				case "foreign query":
					_, _ = h.Query(ctx, &privacyCutProbe{owner: p.owner}, "SELECT 1")
				case "cancelled query":
					cancelled, cancel := context.WithCancel(ctx)
					cancel()
					_, _ = h.Query(cancelled, p, "SELECT 1")
				case "oversized query":
					_, _ = h.Query(ctx, p, strings.Repeat("x", 65537))
				case "active cursor":
					w.state.rows = &WorkRows{}
					_, _ = h.Query(ctx, p, "SELECT 1")
					w.state.rows = nil
				case "stale generation":
					w.state.generation++
					_, _, _, _ = h.Scope(p)
				case "changed phase":
					w.state.privacyAdmission.finalDone = true
				}
				return p.position, nil
			}
			if got, err := capturePrivacyExportCuts(w.state.ctx, w, c); err == nil || got != nil || w.usable() == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("failed cut escaped as successful/partial or exposed diagnostics", err)
			}
			if _, _, _, err := p.retained.Scope(p); err == nil {
				t.Fatal("failed handle retained authority")
			}
		})
	}
}

func TestPrivacyCutRetainedHandlesDenyAndPoisonLiveOriginalWork(t *testing.T) {
	for _, query := range []bool{false, true} {
		w, c, probes := privacyCutFixture(t)
		if _, err := capturePrivacyExportCuts(w.state.ctx, w, c); err != nil {
			t.Fatal(err)
		}
		p := probes[0]
		if query {
			if _, err := p.retained.Query(w.state.ctx, p, "SELECT 1"); err == nil {
				t.Fatal("retained query authority")
			}
		} else if tenant, subject, projection, err := p.retained.Scope(p); err == nil || tenant != "" || subject != "" || projection != (identity.PrivacyExportProjectionSpecV1{}) {
			t.Fatal("retained scope authority")
		}
		if w.usable() == nil {
			t.Fatal("stale handle failure ignored by original Work")
		}
	}
	var zero PrivacyExportCutWork
	if _, _, _, err := zero.Scope(nil); err == nil {
		t.Fatal("zero handle authority")
	}
}
