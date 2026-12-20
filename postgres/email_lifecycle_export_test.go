package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

type unavailableEmailLifecycleExportDispatcher struct{}

func (unavailableEmailLifecycleExportDispatcher) ContributeEmailLifecycleExport(context.Context, EmailExportLifecycleWork) (PrivacyExportFragmentCapture, error) {
	return PrivacyExportFragmentCapture{}, identity.UnavailableError{}
}

func TestEmailLifecycleExportRequiresOriginalInvocation(t *testing.T) {
	p, err := NewEmailHistoryLifecycleExportContributor(unavailableEmailLifecycleExportDispatcher{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.CapturePrivacyExportCut(t.Context(), PrivacyExportCutWork{}); err == nil {
		t.Fatal("zero cut granted email projection authority")
	}
	if _, err := p.CapturePrivacyExportFragment(t.Context(), PrivacyExportFragmentWork{}); err == nil {
		t.Fatal("zero fragment granted original staging authority")
	}
	var zero EmailExportLifecycleWork
	if _, err := zero.Scope(); err == nil {
		t.Fatal("zero typed invocation fabricated a snapshot")
	}
	if _, err := zero.Capture(t.Context()); err == nil {
		t.Fatal("zero typed invocation staged email")
	}
	if _, err := NewEmailHistoryLifecycleExportContributor(nil); err == nil {
		t.Fatal("missing typed dispatcher admitted")
	}
}

type uncapturedEmailLifecycleExportDispatcher struct{}

func (uncapturedEmailLifecycleExportDispatcher) ContributeEmailLifecycleExport(context.Context, EmailExportLifecycleWork) (PrivacyExportFragmentCapture, error) {
	return PrivacyExportFragmentCapture{Position: 7, Classification: identity.PrivacyExportFragmentData}, nil
}

// Reuse the established invocation boundary fixture; this tests original
// capability/snapshot binding, not genuine SQL admission or content production.
// The dedicated Reference journey supplies that separate real owner evidence.
func emailLifecycleInvocationFixture(t *testing.T) (Work, EmailExportLifecycleWork) {
	t.Helper()
	w, c, _ := privacyCutFixture(t)
	p, err := NewEmailHistoryLifecycleExportContributor(uncapturedEmailLifecycleExportDispatcher{})
	if err != nil {
		t.Fatal(err)
	}
	spec := identity.PrivacyExportSnapshotSpecV1{ExportID: identity.PrivacyExportJobID(w.state.privacyAllocation.exportID), TenantID: c.Binding.TenantID, SubjectID: c.Binding.UserID, CommandID: c.Binding.CommandID, IdentityVersion: c.ExpectedIdentityVersion, PrivacyEpoch: c.ExpectedPrivacyEpoch + 1, LifecycleSequence: 1, RequestedAtMicroseconds: 1}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		spec.Cuts = append(spec.Cuts, identity.PrivacyExportContributorCutV1{ContributorID: owner, ProjectionID: identity.PrivacyExportStagedSubjectV1, CheckpointPosition: 7})
	}
	key, _ := identity.NewPrivacyExportEvidenceKey(1, [32]byte{1})
	snapshot, err := key.SealSnapshotV1(spec)
	if err != nil {
		t.Fatal(err)
	}
	capture := &privacyCutCaptureState{generation: w.state.generation, registry: w.state.registry, admission: w.state.privacyAdmission, active: true}
	w.state.privacyAllocation.cutCapture = capture
	access := &privacyCutInvocation{work: w, allocation: w.state.privacyAllocation, capture: capture, participant: p, projection: identity.PrivacyExportProjectionSpecV1{ContributorID: "identity/email", ProjectionID: identity.PrivacyExportStagedSubjectV1}, active: true}
	binding, _ := snapshot.Contributor("identity/email")
	fragment := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{access: PrivacyExportCutWork{state: access}, participant: p, binding: binding, snapshot: snapshot, job: privacyFragmentJob{tenant: spec.TenantID, subject: spec.SubjectID, export: spec.ExportID, digest: snapshot.Record().Digest}}}
	return w, EmailExportLifecycleWork{state: &emailExportLifecycleInvocation{owner: p, work: fragment, active: true}}
}

func TestEmailLifecycleExportScopeRejectsChangedCutJobAndRetainedWork(t *testing.T) {
	for _, mode := range []string{"original", "cut", "job", "retained", "participant", "missing-snapshot"} {
		t.Run(mode, func(t *testing.T) {
			_, h := emailLifecycleInvocationFixture(t)
			switch mode {
			case "cut":
				h.state.work.state.binding.Checkpoint.Position++
			case "job":
				h.state.work.state.job.digest[0] ^= 1
			case "retained":
				h.state.active = false
			case "participant":
				h.state.owner, _ = NewEmailHistoryLifecycleExportContributor(unavailableEmailLifecycleExportDispatcher{})
			case "missing-snapshot":
				h.state.work.state.snapshot = identity.PrivacyExportSnapshotV1{}
			}
			scope, err := h.Scope()
			if mode == "original" {
				if err != nil || !scope.Snapshot.Valid() || scope.PolicyVersion == 0 || scope.ContributorVersion != 1 {
					t.Fatal("original sealed scope lost", err)
				}
				return
			}
			if err == nil || scope.Snapshot.Valid() {
				t.Fatal("changed or retained invocation exposed original scope")
			}
		})
	}
}

func TestEmailLifecycleExportCannotSubstituteUncapturedCallbackResult(t *testing.T) {
	w, h := emailLifecycleInvocationFixture(t)
	result, err := h.state.owner.CapturePrivacyExportFragment(w.state.ctx, h.state.work)
	if err == nil || result != (PrivacyExportFragmentCapture{}) || w.usable() == nil {
		t.Fatal("callback metadata substituted for actual native capture or did not poison original Work")
	}
}
