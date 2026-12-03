package postgres

import (
	"context"
	"fmt"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// PrivacyExportCutContributor is one trusted native projection owner. Registry
// selection is exact: Owner is the V1 manifest's semantic contributor ID,
// ContractID is Owner+"/privacy-cut-v1", and Version is 1. This reuses the sole
// immutable ContributorRegistry; storage/cache adapters are not extra owners.
// CapturePrivacyExportCut returns the selected projection's positive monotonic
// visibility position, never a timestamp, aggregate version or placeholder.
// Every earlier subject mutation must be visible at that reproducible cut.
// Implementations must support concurrent calls with separate serial-use Work.
// They must use bounded primary reads only: no writes, transactions, network
// IO, retained handles or mutable-current fallback for unavailable history.
type PrivacyExportCutContributor interface {
	Contributor
	CapturePrivacyExportCut(context.Context, PrivacyExportCutWork) (uint64, error)
}

type privacyCutCaptureState struct {
	generation       uint64
	registry         *contributorRegistryState
	admission        *privacyAdmissionProgress
	active           bool
	cuts             []identity.PrivacyExportContributorCutV1
	fragmentSnapshot [32]byte
	fragmentsSealed  bool
}

type privacyCutInvocation struct {
	work        Work
	allocation  *privacyAllocation
	capture     *privacyCutCaptureState
	participant PrivacyExportCutContributor
	projection  identity.PrivacyExportProjectionSpecV1
	active      bool
}

// PrivacyExportCutWork borrows only the selected tenant/subject/projection and
// bounded primary queries inside one participant invocation on the original
// reserved Work. The existing allocation holds the original user lock until
// that Work closes; this handle cannot allocate, write, seal or close anything.
// It is not a SQL sandbox: trusted adapters must scope reads to Scope and must
// not issue writable SQL/functions. Copies share serial invocation lifetime.
// Zero, retained, foreign and stale handles deny; failures on the original live
// Work poison it even when ignored. It confers no export-worker authority.
type PrivacyExportCutWork struct{ state *privacyCutInvocation }

// Format redacts all subject and transaction correlations for every verb.
func (PrivacyExportCutWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PrivacyExportCutWork(redacted)"))
}

// MarshalJSON rejects serialization of invocation authority.
func (PrivacyExportCutWork) MarshalJSON() ([]byte, error) { return nil, invalidWork() }

// MarshalText rejects implicit serialization of invocation authority.
func (PrivacyExportCutWork) MarshalText() ([]byte, error) { return nil, invalidWork() }

func (h PrivacyExportCutWork) deny() error {
	if h.state == nil {
		return invalidWork()
	}
	w := h.state.work
	if err := w.usable(); err != nil {
		return err
	}
	return w.fail(w.state.ctx, invalidWork())
}

func (h PrivacyExportCutWork) usable(p PrivacyExportCutContributor) error {
	if h.state == nil {
		return invalidWork()
	}
	s := h.state
	if err := s.work.usable(); err != nil {
		return err
	}
	if !s.active || !sameParticipant(p, s.participant) || !boundPrivacyCutCapture(s.work, s.allocation, s.capture) || !s.capture.active {
		return h.deny()
	}
	return nil
}

// Scope returns only this exact selected participant's tenant, subject and
// projection value. It exposes no session, proof, command or other owner's cut.
func (h PrivacyExportCutWork) Scope(p PrivacyExportCutContributor) (identity.TenantID, identity.UserID, identity.PrivacyExportProjectionSpecV1, error) {
	if err := h.usable(p); err != nil {
		return "", "", identity.PrivacyExportProjectionSpecV1{}, err
	}
	binding := h.state.work.state.binding
	return binding.TenantID, binding.UserID, h.state.projection, nil
}

// Query executes one bounded trusted primary read with the original Work's
// limits and earlier deadline. Close rows before returning. This is not an SQL
// sandbox: the selected trusted adapter must never issue writes or alter locks,
// ownership or isolation, including through SQL functions.
func (h PrivacyExportCutWork) Query(ctx context.Context, p PrivacyExportCutContributor, sql string, args ...any) (*WorkRows, error) {
	if err := h.usable(p); err != nil {
		return nil, err
	}
	if ctx == nil {
		return nil, h.deny()
	}
	rows, err := h.state.work.Query(ctx, sql, args...)
	if err != nil {
		return nil, h.state.work.fail(ctx, err)
	}
	return rows, nil
}

func boundPrivacyCutCapture(w Work, allocation *privacyAllocation, capture *privacyCutCaptureState) bool {
	if allocation == nil || capture == nil || w.state.privacyAllocation != allocation || allocation.cutCapture != capture || w.state.generation != capture.generation || w.state.registry != capture.registry || w.state.privacyReceipt != nil {
		return false
	}
	admission := capture.admission
	if admission == nil || w.state.privacyAdmission != admission || !admission.initialDone || admission.active || admission.finalDone {
		return false
	}
	c := admission.command
	return c.Binding == w.state.binding && admission.digest == allocation.intentDigest && allocation.identityVersion == c.ExpectedIdentityVersion && allocation.authorityVersion == c.ExpectedAuthorityVersion && allocation.privacyEpoch == c.ExpectedPrivacyEpoch+1
}

// capturePrivacyExportCuts is only a private command phase, after native initial
// admission and allocation under the original user lock. No public receive API,
// placeholder/absent owner, seal, lifecycle sequence or runnable job is created.
// The protected command/audit/proof and erasure composition remains separate.
func capturePrivacyExportCuts(ctx context.Context, w Work, c identity.PrivacyExportRequestCommand) (cuts []identity.PrivacyExportContributorCutV1, err error) {
	if err = w.usable(); err != nil {
		return nil, err
	}
	fail := func(e error) error { return w.fail(w.state.ctx, e) }
	if ctx == nil || w.state.generation == 0 || c.Binding != w.state.binding || w.state.registry == nil {
		return nil, fail(invalidWork())
	}
	if err = ctx.Err(); err != nil {
		return nil, w.fail(ctx, err)
	}
	digest, e := identity.PrivacyExportIntentDigest(c)
	if e != nil {
		return nil, fail(invalidWork())
	}
	allocation, admission := w.state.privacyAllocation, w.state.privacyAdmission
	if allocation == nil || admission == nil || allocation.cutCapture != nil || !admission.initialDone || admission.active || admission.finalDone || w.state.privacyReceipt != nil {
		return nil, fail(invalidWork())
	}
	if admission.digest != digest || admission.command.Proof.EnvelopeDigest() != c.Proof.EnvelopeDigest() || allocation.intentDigest != digest || allocation.identityVersion != c.ExpectedIdentityVersion || allocation.authorityVersion != c.ExpectedAuthorityVersion || allocation.privacyEpoch != c.ExpectedPrivacyEpoch+1 {
		return nil, fail(invalidWork())
	}
	if _, e = identity.ParsePrivacyExportJobID(string(allocation.exportID)); e != nil || !postgresExactTime(time.UnixMicro(allocation.requestedAtMicroseconds).UTC()) {
		return nil, fail(invalidWork())
	}

	// Admission owns this frozen slice. The caller's command slice must not
	// redirect later participants while an earlier trusted adapter is running.
	projections := admission.command.Projections
	// Validate the complete immutable selection before any owner's callback.
	descriptors := make([]ContributorDescriptor, len(projections))
	for i, projection := range projections {
		owner := projection.ContributorID
		descriptors[i] = ContributorDescriptor{Owner: owner, ContractID: owner + "/privacy-cut-v1", Version: 1}
	}
	entries, e := (&ContributorRegistry{state: w.state.registry}).selectContributors(descriptors)
	if e != nil {
		return nil, fail(invalidPlan())
	}
	participants := make([]PrivacyExportCutContributor, len(entries))
	for i, entry := range entries {
		p, ok := entry.contributor.(PrivacyExportCutContributor)
		if !ok || !sameParticipant(p, p) {
			return nil, fail(invalidPlan())
		}
		participants[i] = p
	}

	capture := &privacyCutCaptureState{generation: w.state.generation, registry: w.state.registry, admission: admission, active: true}
	allocation.cutCapture = capture
	defer func() {
		capture.active = false
		if recover() != nil {
			cuts = nil
			err = fail(identity.UnavailableError{})
		}
	}()
	result := make([]identity.PrivacyExportContributorCutV1, 0, len(participants))
	for i, p := range participants {
		invocation := &privacyCutInvocation{work: w, allocation: allocation, capture: capture, participant: p, projection: projections[i], active: true}
		position, e := invokePrivacyExportCut(ctx, invocation)
		if e != nil {
			return nil, e
		}
		result = append(result, identity.PrivacyExportContributorCutV1{ContributorID: projections[i].ContributorID, ProjectionID: projections[i].ProjectionID, CheckpointPosition: position})
	}
	// Retain the successful vector on the original Work. The caller may build
	// a snapshot from its copy but cannot change the comparison at persistence.
	capture.cuts = result
	return slices.Clone(result), nil
}

func invokePrivacyExportCut(ctx context.Context, invocation *privacyCutInvocation) (uint64, error) {
	defer func() { invocation.active = false }()
	h := PrivacyExportCutWork{state: invocation}
	w := invocation.work
	position, err := invocation.participant.CapturePrivacyExportCut(ctx, h)
	if err != nil {
		_, _, _, safe := abortClassification(err)
		return 0, w.fail(w.state.ctx, safe)
	}
	if err := ctx.Err(); err != nil {
		return 0, w.fail(ctx, err)
	}
	if err := h.usable(invocation.participant); err != nil {
		return 0, err
	}
	if position == 0 || w.state.rows != nil {
		return 0, w.fail(w.state.ctx, identity.UnavailableError{})
	}
	return position, nil
}
