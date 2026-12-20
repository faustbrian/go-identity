package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// ExportLifecycleContributor is usable only inside one original native email
// export callback. It borrows no pool and cannot start/commit a transaction.
// A snapshot passed to ContributeLifecycle cannot create or renew authority.
type ExportLifecycleContributor struct {
	work kernel.EmailExportLifecycleWork
}

var _ email.LifecycleCheckpointContributor = (*ExportLifecycleContributor)(nil)
var _ kernel.EmailExportLifecycleDispatcher = ExportLifecycleDispatcher{}

func (*ExportLifecycleContributor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.ExportLifecycleContributor(redacted)"))
}

// NewExportLifecycleContributor binds the storage-neutral port to an already
// admitted native invocation. Zero, retained and foreign Work deny. Use only
// serially during that callback; the returned contributor must not be retained.
func NewExportLifecycleContributor(work kernel.EmailExportLifecycleWork) (*ExportLifecycleContributor, error) {
	if _, err := work.Scope(); err != nil {
		return nil, err
	}
	return &ExportLifecycleContributor{work: work}, nil
}

func commandForEmailExport(scope kernel.EmailExportLifecycleScope) email.LifecycleCheckpointCommand {
	snapshot := scope.Snapshot.Record()
	return email.LifecycleCheckpointCommand{Operation: email.LifecycleCheckpointExport,
		TenantID: snapshot.TenantID, SubjectID: snapshot.SubjectID, CommandID: snapshot.CommandID,
		ExpectedVersion: snapshot.IdentityVersion, PrivacyEpoch: snapshot.PrivacyEpoch,
		PolicyVersion: scope.PolicyVersion, ContributorVersion: scope.ContributorVersion, ExportSnapshot: scope.Snapshot}
}

// ContributeLifecycle authenticates the exact original scope, cut and policy
// before invoking the existing native projection. Applied means staged in that
// original transaction, not committed, published or erased. No acknowledgement
// or retirement count is produced; later owner failure rolls staging back.
func (p *ExportLifecycleContributor) ContributeLifecycle(ctx context.Context, c email.LifecycleCheckpointCommand) (email.LifecycleCheckpointResult, error) {
	zero := email.LifecycleCheckpointResult{}
	if p == nil || ctx == nil || c.Operation != email.LifecycleCheckpointExport || c.Validate() != nil {
		return zero, email.InvalidLifecycleCheckpointError{}
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	scope, err := p.work.Scope()
	if err != nil {
		return zero, err
	}
	expected, actual := commandForEmailExport(scope), c
	expected.ExportSnapshot, actual.ExportSnapshot = identity.PrivacyExportSnapshotV1{}, identity.PrivacyExportSnapshotV1{}
	if expected != actual || scope.Snapshot.Record().Digest != c.ExportSnapshot.Record().Digest {
		return zero, identity.ConflictError{}
	}
	fragment, err := p.work.Capture(ctx)
	if err != nil {
		return zero, err
	}
	outcome := email.LifecycleCheckpointNotApplicable
	if fragment.Classification == identity.PrivacyExportFragmentData {
		outcome = email.LifecycleCheckpointApplied
	}
	result := email.LifecycleCheckpointResult{Command: c, Outcome: outcome, ContentDigest: fragment.ContentDigest, Fragment: fragment}
	if err := result.ValidateExportFor(c); err != nil {
		return zero, err
	}
	return result, nil
}

// ExportLifecycleDispatcher selects the storage-neutral port during the exact
// native callback. Its zero value is usable and immutable. Separate invocations
// may run concurrently; each borrowed Work remains serial and callback-bound.
type ExportLifecycleDispatcher struct{}

// ContributeEmailLifecycleExport constructs and consumes the exact typed
// command inside the original callback. The native owner checks that its
// returned capture is the one actually staged, not substitute metadata.
func (ExportLifecycleDispatcher) ContributeEmailLifecycleExport(ctx context.Context, work kernel.EmailExportLifecycleWork) (kernel.PrivacyExportFragmentCapture, error) {
	zero := kernel.PrivacyExportFragmentCapture{}
	scope, err := work.Scope()
	if err != nil {
		return zero, err
	}
	owner, err := NewExportLifecycleContributor(work)
	if err != nil {
		return zero, err
	}
	command := commandForEmailExport(scope)
	result, err := owner.ContributeLifecycle(ctx, command)
	if err != nil {
		return zero, err
	}
	if err := result.ValidateExportFor(command); err != nil {
		return zero, err
	}
	return kernel.PrivacyExportFragmentCapture{Position: result.Fragment.ObservedCheckpoint.Position, Classification: result.Fragment.Classification}, nil
}

// NewExportLifecycleProjection selects only the existing birth-tracked email
// state/verification-history projection through the typed port. Install and
// configure that original history owner first; no schema or activation is added.
// It replaces neither legacy factories nor the separate delivery-metadata
// profile. Register only one email projection in the original registry.
func NewExportLifecycleProjection() (kernel.PrivacyExportStagedContributor, error) {
	return kernel.NewEmailHistoryLifecycleExportContributor(ExportLifecycleDispatcher{})
}
