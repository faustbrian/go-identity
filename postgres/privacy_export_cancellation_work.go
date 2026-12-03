package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

const (
	privacyExportCancellationID      = "identity.privacy-export.cancel"
	privacyExportCancellationProfile = "identity-privacy-export-cancellation-v1"
	// PrivacyExportCancellationAudit is the protected archive control event.
	PrivacyExportCancellationAudit = "identity.privacy_export.cancel"
)

// PrivacyExportCancellationRegistration selects the native session owner of
// the original fresh-cookie cancellation command. Registration alone neither
// proves ownership nor acquires authority to run cleanup.
func PrivacyExportCancellationRegistration() FeatureRegistration {
	return FeatureRegistration{
		Operation: identity.FeatureOperation{Owner: "identity/postgres", OperationID: privacyExportCancellationID,
			SchemaID: privacyExportCancellationID + ".native-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.privacy_export.cancel", Version: 1},
	}
}

func privacyExportCancellationBinding(b identity.CommandBinding) bool {
	return privacyDownloadBinding(b, PrivacyExportCancellationRegistration().Operation)
}

func privacyExportCancellationSelected(p *FeatureRegistration) bool {
	return p != nil && *p == PrivacyExportCancellationRegistration()
}

func validPrivacyExportCancellationPlan(b identity.CommandBinding, p CommandPlan) bool {
	return privacyExportCancellationBinding(b) && privacyExportCancellationSelected(p.Feature) &&
		p.PrivacyExportCancellationVersion != 0 && p.Capability == nil && p.CapabilityIssuance == nil &&
		validPrivacyExportProtectedAudit(p, PrivacyExportCancellationAudit)
}

func privacyExportCancellationCommand(command identity.Command, version uint64) bool {
	spec, ok := command.Feature()
	if !ok || !privacyExportCancellationBinding(spec.Binding) || spec.Operation != PrivacyExportCancellationRegistration().Operation || len(spec.Fields) != 4 {
		return false
	}
	for _, field := range spec.Fields {
		switch field.Name {
		case "privacy-cancel.export-version":
			if field.Value.Kind != identity.FeatureUint64 || field.Value.Uint64 != version || version == 0 {
				return false
			}
		case "privacy-cancel.session-version":
			if field.Value.Kind != identity.FeatureUint64 || field.Value.Uint64 == 0 {
				return false
			}
		case "privacy-cancel.session", "privacy-cancel.origin":
			if field.Value.Kind != identity.FeatureText || field.Value.Text == "" {
				return false
			}
		default:
			return false
		}
	}
	return true // Feature commands have already rejected duplicate fields.
}

// LockPrivacyExportCancellationOrder takes the identity lock before any of the
// cancellation owner's credential/session checks can take a shared lock on it.
// It admits only the original command's registered native invocation. It does
// not prove freshness or change any record.
func (w Work) LockPrivacyExportCancellationOrder(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) error {
	key, _, err := w.privacyExportCancellationScope(ctx, owner, command)
	if err != nil {
		return err
	}
	w.state.sqlStarted = true
	if _, err := lockPrivacyExportOwner(w.state.ctx, w.state.tx, key); err != nil {
		return w.fail(w.state.ctx, err)
	}
	return nil
}

// ApplyPrivacyExportCancellation denies download and records retained cleanup
// in this Work, never in another transaction or an archive store. Call only
// after the original session, current owner/policy and CSRF gates. Return no
// provisional result to a caller until the exact Work and audit commit.
func (w Work) ApplyPrivacyExportCancellation(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, keys []identity.PrivacyExportEvidenceKey) (identity.PrivacyExportCancelResult, error) {
	var zero identity.PrivacyExportCancelResult
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	key, version, err := w.privacyExportCancellationScope(ctx, owner, command)
	if err != nil {
		return zero, err
	}
	s := w.state
	if s.privacyExportCancellationApplied {
		return zero, w.fail(s.ctx, invalidWork())
	}
	s.sqlStarted = true
	call, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	result, err := applyPrivacyExportCancellation(call, s.tx, keys, key, version)
	if err != nil {
		return zero, w.fail(s.ctx, err)
	}
	s.privacyExportCancellationApplied = true
	return result, nil
}

func (w Work) privacyExportCancellationScope(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) (PrivacyExportWorkerJobKey, uint64, error) {
	var zero PrivacyExportWorkerJobKey
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return zero, 0, err
	}
	s := w.state
	if s.rows != nil || s.tx == nil || !privacyExportCancellationSelected(s.feature) || !privacyExportCancellationBinding(s.binding) ||
		s.execution == nil || s.execution.reservation == nil || s.execution.reservation.plan == nil {
		return zero, 0, w.fail(s.ctx, invalidWork())
	}
	p := s.execution.reservation.plan
	version := p.privacyExportCancellationVersion
	if p.binding != s.binding || p.registry != s.registry || !privacyExportCancellationSelected(p.feature) || !privacyExportCancellationCommand(command, version) {
		return zero, 0, w.fail(s.ctx, invalidWork())
	}
	return PrivacyExportWorkerJobKey{TenantID: s.binding.TenantID, UserID: s.binding.UserID, ExportID: identity.PrivacyExportJobID(s.binding.RecordID)}, version, nil
}
