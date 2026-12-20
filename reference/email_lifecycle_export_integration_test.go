//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	emailpg "github.com/faustbrian/go-identity/email/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestReferencePostgresEmailLifecycleExportCheckpoint(t *testing.T) {
	dispatcher := &referenceEmailLifecycleExportDispatcher{t: t}
	fixture := &referenceEmailHistoryPrivacyExportFixture{projections: func(t *testing.T) []kernel.Contributor {
		owner, err := kernel.NewEmailHistoryLifecycleExportContributor(dispatcher)
		if err != nil {
			t.Fatal(err)
		}
		projections := []kernel.Contributor{owner}
		for _, id := range identity.PrivacyExportContributorsV1() {
			if id != "identity/email" {
				projections = append(projections, referenceLocalErasureAbsentProjection{owner: id})
			}
		}
		return projections
	}}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailManagementResend: true, emailChangeCase: "graph", emailHistoryPrivacyExport: fixture}, true)
	if dispatcher.calls != 2 || dispatcher.first.Fragment != fixture.fragment || dispatcher.first.ContentDigest != fixture.fragment.ContentDigest || dispatcher.first.ValidateExportFor(dispatcher.first.Command) != nil {
		t.Fatal("typed original result differs from the actually committed encrypted fragment")
	}
	// This is the real port retained only to demonstrate its callback lifetime:
	// no new transaction, recapture or completion is possible after Work closes.
	denied, err := dispatcher.retained.ContributeLifecycle(t.Context(), dispatcher.first.Command)
	if err == nil || denied.ContentDigest != ([32]byte{}) || denied.Fragment.ContentLength != 0 || denied.Acknowledgement.Valid() {
		t.Fatal("retained typed port renewed original export authority")
	}
}

type referenceEmailLifecycleExportDispatcher struct {
	t        *testing.T
	calls    int
	first    email.LifecycleCheckpointResult
	retained *emailpg.ExportLifecycleContributor
}

func (d *referenceEmailLifecycleExportDispatcher) ContributeEmailLifecycleExport(ctx context.Context, work kernel.EmailExportLifecycleWork) (kernel.PrivacyExportFragmentCapture, error) {
	d.t.Helper()
	d.calls++
	scope, err := work.Scope()
	if err != nil {
		return kernel.PrivacyExportFragmentCapture{}, err
	}
	record := scope.Snapshot.Record()
	command := email.LifecycleCheckpointCommand{Operation: email.LifecycleCheckpointExport,
		TenantID: record.TenantID, SubjectID: record.SubjectID, CommandID: record.CommandID,
		ExpectedVersion: record.IdentityVersion, PrivacyEpoch: record.PrivacyEpoch,
		PolicyVersion: scope.PolicyVersion, ContributorVersion: scope.ContributorVersion, ExportSnapshot: scope.Snapshot}
	if command.Validate() != nil || command.PolicyVersion != 9 || command.ContributorVersion != 1 {
		d.t.Fatal("native original request policy/contributor/snapshot unavailable")
	}
	owner, err := emailpg.NewExportLifecycleContributor(work)
	if err != nil {
		return kernel.PrivacyExportFragmentCapture{}, err
	}
	wrongPolicy := command
	wrongPolicy.PolicyVersion++
	d.proveDenied(ctx, owner, wrongPolicy)
	// Construct a different valid integrity value, not caller assertions posing
	// as the original Work. Its complete altered original command must deny.
	other := identity.PrivacyExportSnapshotSpecV1{ExportID: record.ExportID, TenantID: record.TenantID, SubjectID: record.SubjectID,
		CommandID: "AwMDAwMDAwMDAwMDAwMDAw", IdentityVersion: record.IdentityVersion, PrivacyEpoch: record.PrivacyEpoch,
		LifecycleSequence: record.LifecycleSequence, RequestedAtMicroseconds: record.RequestedAtMicroseconds}
	for _, cut := range record.Contributors {
		other.Cuts = append(other.Cuts, identity.PrivacyExportContributorCutV1{ContributorID: cut.ContributorID, ProjectionID: cut.ProjectionID, CheckpointPosition: cut.Checkpoint.Position})
	}
	key, _ := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xee})
	otherSnapshot, err := key.SealSnapshotV1(other)
	if err != nil {
		d.t.Fatal(err)
	}
	wrongCommand := command
	wrongCommand.CommandID, wrongCommand.ExportSnapshot = other.CommandID, otherSnapshot
	d.proveDenied(ctx, owner, wrongCommand)
	if d.calls == 2 {
		// Also execute the production default dispatcher, not only this test's
		// direct storage-neutral consumer, on the second genuine native export.
		return (emailpg.ExportLifecycleDispatcher{}).ContributeEmailLifecycleExport(ctx, work)
	}
	result, err := owner.ContributeLifecycle(ctx, command)
	if err != nil || result.ValidateExportFor(command) != nil || result.Outcome != email.LifecycleCheckpointApplied || result.Acknowledgement.Valid() || result.RetiredCount != 0 {
		d.t.Fatal("genuine typed port did not stage its exact original fragment", err)
	}
	d.first, d.retained = result, owner
	if duplicate, err := owner.ContributeLifecycle(ctx, command); err == nil || duplicate.Fragment.ContentLength != 0 || duplicate.ContentDigest != ([32]byte{}) {
		d.t.Fatal("same invocation staged its fragment twice")
	}
	return kernel.PrivacyExportFragmentCapture{Position: result.Fragment.ObservedCheckpoint.Position, Classification: result.Fragment.Classification}, nil
}

func (d *referenceEmailLifecycleExportDispatcher) proveDenied(ctx context.Context, owner email.LifecycleCheckpointContributor, command email.LifecycleCheckpointCommand) {
	d.t.Helper()
	if command.Validate() != nil {
		d.t.Fatal("denial fixture did not reach actual original Work binding")
	}
	result, err := owner.ContributeLifecycle(ctx, command)
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || result.ContentDigest != ([32]byte{}) || result.Fragment != (identity.PrivacyExportFragmentV1{}) || result.Acknowledgement.Valid() {
		d.t.Fatal("foreign original policy/command crossed live Work or disclosed partial output", err)
	}
}
