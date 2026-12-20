package postgres

import (
	"context"
	"crypto/sha256"
	"fmt"

	identity "github.com/faustbrian/go-identity"
)

// EmailExportLifecycleDispatcher is the trusted email adapter's closed typed
// dispatch during one original staged callback. It must not retain Work or
// introduce IO outside its fixed native Capture. Returning a different capture
// cannot substitute a different plan or commit partial staged data.
type EmailExportLifecycleDispatcher interface {
	ContributeEmailLifecycleExport(context.Context, EmailExportLifecycleWork) (PrivacyExportFragmentCapture, error)
}

type emailHistoryLifecycleExportContributor struct {
	dispatcher EmailExportLifecycleDispatcher
}

// NewEmailHistoryLifecycleExportContributor selects the existing birth-tracked
// email state/verification-history projection through a typed lifecycle adapter.
// The same helper, cut, bounds and original transaction own its bytes. Register
// only one email factory. Existing current/history/delivery factories are not
// replaced; this constructor starts no work and creates no store or schema.
func NewEmailHistoryLifecycleExportContributor(dispatcher EmailExportLifecycleDispatcher) (*emailHistoryLifecycleExportContributor, error) {
	if nilQueryDependency(dispatcher) {
		return nil, identity.InvalidInputError{Field: "email_export_dispatcher"}
	}
	return &emailHistoryLifecycleExportContributor{dispatcher: dispatcher}, nil
}

func (*emailHistoryLifecycleExportContributor) Descriptor() ContributorDescriptor {
	return NewEmailWithVerificationHistoryPrivacyExportContributor().Descriptor()
}

func (*emailHistoryLifecycleExportContributor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.emailHistoryLifecycleExportContributor(redacted)"))
}

func (p *emailHistoryLifecycleExportContributor) CapturePrivacyExportCut(ctx context.Context, w PrivacyExportCutWork) (uint64, error) {
	tenant, user, projection, err := w.Scope(p)
	if err != nil {
		return 0, err
	}
	if p == nil || nilQueryDependency(p.dispatcher) || projection.ContributorID != p.Descriptor().Owner || projection.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		return 0, w.deny()
	}
	rows, err := w.Query(ctx, p, emailVerificationCoverageSQL, string(tenant), string(user))
	if err != nil {
		return 0, err
	}
	if err := requireEmailVerificationCoverage(rows); err != nil {
		return 0, err
	}
	return w.ReadTrackedLifecyclePosition(ctx, p)
}

func (p *emailHistoryLifecycleExportContributor) CapturePrivacyExportFragment(ctx context.Context, w PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error) {
	zero := PrivacyExportFragmentCapture{}
	if p == nil || nilQueryDependency(p.dispatcher) || w.state == nil {
		return zero, invalidWork()
	}
	invocation := &emailExportLifecycleInvocation{owner: p, work: w, active: true}
	defer func() { invocation.active = false }()
	work := EmailExportLifecycleWork{state: invocation}
	if _, err := work.Scope(); err != nil {
		return zero, err
	}
	capture, err := p.dispatcher.ContributeEmailLifecycleExport(ctx, work)
	if err != nil {
		return zero, err
	}
	if !invocation.captured || capture != invocation.capture {
		original := w.state.access.state.work
		return zero, original.fail(original.state.ctx, invalidPlan())
	}
	return capture, nil
}

// EmailExportLifecycleScope binds only this original already-sealed snapshot,
// request policy version and registered email contributor version. Integrity
// evidence is not current authority without the accompanying live borrowed Work.
type EmailExportLifecycleScope struct {
	Snapshot           identity.PrivacyExportSnapshotV1
	PolicyVersion      uint64
	ContributorVersion uint32
}

// EmailExportLifecycleWork borrows one exact email history invocation. Its only
// effect is Capture: existing native projection reads and encrypted staging in
// the original Work. There is no plaintext getter, caller SQL, transaction,
// alternate sink, new command, erase operation or commit capability. Use serially.
type EmailExportLifecycleWork struct {
	state *emailExportLifecycleInvocation
}

type emailExportLifecycleInvocation struct {
	owner    *emailHistoryLifecycleExportContributor
	work     PrivacyExportFragmentWork
	active   bool
	captured bool
	capture  PrivacyExportFragmentCapture
}

func (EmailExportLifecycleWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailExportLifecycleWork(redacted)"))
}
func (EmailExportLifecycleWork) MarshalJSON() ([]byte, error) { return nil, invalidWork() }
func (EmailExportLifecycleWork) MarshalText() ([]byte, error) { return nil, invalidWork() }
func (EmailExportLifecycleScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailExportLifecycleScope(redacted)"))
}

// Scope checks the exact registered native owner and the already-sealed job.
// No externally supplied snapshot, participant or scope can replace it.
func (h EmailExportLifecycleWork) Scope() (EmailExportLifecycleScope, error) {
	zero := EmailExportLifecycleScope{}
	if h.state == nil || !h.state.active || h.state.owner == nil || h.state.work.state == nil {
		return zero, invalidWork()
	}
	s := h.state
	tenant, user, binding, err := s.work.Scope(s.owner)
	if err != nil {
		return zero, err
	}
	native := s.work.state
	if !native.snapshot.Valid() {
		return zero, invalidWork()
	}
	record := native.snapshot.Record()
	cut, selected := native.snapshot.Contributor(s.owner.Descriptor().Owner)
	original := native.access.state.work.state.binding
	sameScope := record.TenantID == tenant && record.SubjectID == user && record.CommandID == original.CommandID && record.ExportID == native.job.export && record.Digest == native.job.digest
	if !selected || cut != binding || !sameScope || original.PolicyVersion == 0 {
		return zero, invalidWork()
	}
	return EmailExportLifecycleScope{Snapshot: native.snapshot, PolicyVersion: original.PolicyVersion, ContributorVersion: s.owner.Descriptor().Version}, nil
}

// Capture stages only the original bounded state/verification-history bytes.
// The returned fragment is staging metadata; the original owning coordinator
// must still commit before a worker may disclose it. Repeat capture is invalid.
func (h EmailExportLifecycleWork) Capture(ctx context.Context) (identity.PrivacyExportFragmentV1, error) {
	zero := identity.PrivacyExportFragmentV1{}
	scope, err := h.Scope()
	if err != nil {
		return zero, err
	}
	s := h.state
	if ctx == nil || s.captured {
		return zero, invalidWork()
	}
	position, err := s.work.ReadTrackedLifecyclePosition(ctx, s.owner)
	if err != nil {
		return zero, err
	}
	record := scope.Snapshot.Record()
	content, err := captureEmailHistoryContent(ctx, s.work, s.owner, record.TenantID, record.SubjectID)
	if err != nil {
		return zero, err
	}
	defer clear(content)
	header := privacyFragmentHeader{Classification: identity.PrivacyExportFragmentNotApplicable, Digest: sha256.Sum256(nil)}
	if len(content) != 0 {
		if err := s.work.Stage(ctx, s.owner, content); err != nil {
			return zero, err
		}
		header = privacyFragmentHeader{Classification: identity.PrivacyExportFragmentData, Length: uint64(len(content)), Chunks: 1, Digest: sha256.Sum256(content)}
	}
	s.captured = true
	s.capture = PrivacyExportFragmentCapture{Position: position, Classification: header.Classification}
	return privacyWorkerFragmentMetadata(record, s.work.state.binding, header), nil
}
