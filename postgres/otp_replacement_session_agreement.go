package postgres

import (
	"context"
	"fmt"
	"math"

	identity "github.com/faustbrian/go-identity"
)

// OTPReplacementSessionSource identifies the complete original session admitted
// by the native OTP owner. RecordDigest must cover the session owner's canonical
// full immutable record, not just its ID/version. This tuple is correlation,
// never active-session admission, proof of possession or permission to revoke.
type OTPReplacementSessionSource struct {
	SessionID      string
	SessionVersion uint64
	RecordDigest   [32]byte
}

// OTPReplacementSessionPhase is the live coordinator-selected OTP-check phase,
// not authentication or a caller-selected session-admission mode. Zero denies.
type OTPReplacementSessionPhase uint8

const (
	// OTPReplacementSessionInitialActiveRequired requires unchanged native active
	// session admission followed by AdmitOTPReplacementSession in this CheckOTP.
	OTPReplacementSessionInitialActiveRequired OTPReplacementSessionPhase = iota + 1
	// OTPReplacementSessionSameWorkDisposed reports a complete exact same-Work
	// admission/disposition agreement, not permission for continuing session use.
	OTPReplacementSessionSameWorkDisposed
)

// OTPReplacementSessionEvidence lends the actual same-Work lifecycle and
// session-result digest only during the exact terminal OTP callback that proved
// their agreement. Zero is invalid. The native OTP owner passes it directly to
// the static session owner's authoritative readback using its actual protected
// query handle, not a configurable session callback. Evidence is not persistence
// proof, active-session authority or a new validity lease. Do not retain it.
type OTPReplacementSessionEvidence struct {
	state     *otpExecutionState
	agreement *otpReplacementSessionAgreement
	phase     otpExecutionPhase
}

// Format hides private callback and session disposition correlation.
func (OTPReplacementSessionEvidence) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OTPReplacementSessionEvidence(redacted)"))
}

// MarshalJSON denies exporting private invocation evidence.
func (OTPReplacementSessionEvidence) MarshalJSON() ([]byte, error) { return nil, invalidWork() }

// MarshalText denies implicit export of private invocation evidence.
func (OTPReplacementSessionEvidence) MarshalText() ([]byte, error) { return nil, invalidWork() }

// Bindings returns owned copies of the coordinator's actual lifecycle and the
// native session result recorded in this Work, for the exact original command
// and full source tuple. It rechecks live terminal callback custody; returned,
// zero, foreign and expired evidence returns only zero values. A live mismatch
// poisons Work. No SQL, participant callback or freshness renewal occurs. The
// static session owner must independently read/validate the exact retained
// result and current authority through the native OTP owner's actual handle.
func (e OTPReplacementSessionEvidence) Bindings(binding identity.CommandBinding, source OTPReplacementSessionSource) (LifecyclePlan, [32]byte, error) {
	if e.state == nil || e.agreement == nil || e.phase != otpCheck && e.phase != otpFinalize {
		return LifecyclePlan{}, [32]byte{}, invalidWork()
	}
	if err := e.state.usable(e.phase); err != nil {
		return LifecyclePlan{}, [32]byte{}, err
	}
	r, original := &e.state.reservation, e.agreement
	w := r.work
	b, err := e.state.binding(original.otpOwner, e.phase)
	if err != nil || b.Command != binding || w.state.otpReplacementSession != original {
		return LifecyclePlan{}, [32]byte{}, w.fail(w.state.ctx, invalidWork())
	}
	if err := w.requireOTPReplacementSessionTerminal(w.state.ctx, r, original.otpOwner, source); err != nil {
		return LifecyclePlan{}, [32]byte{}, err
	}
	return *original.plan.lifecycle, original.disposition, nil
}

// Format hides private session correlation.
func (OTPReplacementSessionSource) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OTPReplacementSessionSource(redacted)"))
}

// MarshalJSON denies exporting private invocation correlation.
func (OTPReplacementSessionSource) MarshalJSON() ([]byte, error) { return nil, invalidWork() }

// MarshalText denies implicit export of private invocation correlation.
func (OTPReplacementSessionSource) MarshalText() ([]byte, error) { return nil, invalidWork() }

func (s OTPReplacementSessionSource) valid() bool {
	if s.SessionID == "" || len(s.SessionID) > 128 || s.SessionVersion == 0 || s.RecordDigest == ([32]byte{}) {
		return false
	}
	for i := range len(s.SessionID) {
		if s.SessionID[i] < '!' || s.SessionID[i] > '~' {
			return false
		}
	}
	return true
}

// The coordinator's original Work is the sole owner. In particular, copying all
// Work scalar fields into another workState cannot copy this agreement's owner.
// Trusted native composition privately installs its MFA participant; these
// guards prove that exact registered instance, not arbitrary graph integrity.
type otpReplacementSessionAgreement struct {
	work         *workState
	otpOwner     OTPReservationContributor
	featureOwner FeatureExecutionContributor
	plan         *admittedKernelPlan
	binding      identity.CommandBinding
	command      identity.Command
	generation   uint64
	source       OTPReplacementSessionSource
	disposition  [32]byte
}

// AdmitOTPReplacementSession retains original active-session admission only
// during the first protected CheckOTP, before native replacement Apply starts.
// The exact registered OTP owner must first authenticate the original bearer,
// compare the full source record and perform unchanged active-session/current
// authority admission in this Work. This no-IO guard does none of those checks.
// It retains no authority outside Work, renews no deadline and cannot be called
// after the deliberate source revocation to manufacture earlier admission.
// Live denials poison Work; a returned callback cannot affect later invocations.
func (h OTPApplyWork) AdmitOTPReplacementSession(ctx context.Context, owner OTPReservationContributor, source OTPReplacementSessionSource) error {
	w, _, err := h.authorityScope(ctx, owner)
	if err != nil {
		return err
	}
	r := &h.state.reservation
	featureOwner, err := w.otpReplacementSessionScope(r.plan, r.command, owner)
	if err != nil || !source.valid() || !w.otpReplacementSessionInitial() {
		return w.fail(ctx, invalidWork())
	}
	if original := w.state.otpReplacementSession; original != nil {
		if !original.matches(w, r.plan, r.command, owner, source) || original.disposition != ([32]byte{}) {
			return w.fail(ctx, invalidWork())
		}
		return nil
	}
	w.state.otpReplacementSession = &otpReplacementSessionAgreement{work: w.state, otpOwner: owner,
		featureOwner: featureOwner, plan: r.plan, binding: w.state.binding, command: r.command,
		generation: w.state.generation, source: source}
	return nil
}

// RecordOTPReplacementSessionDisposition links the exact original admission to
// one native session disposition during the registered MFA participant's Apply.
// The session owner must first run the private native MFA replacement fence,
// revoke the original/siblings and persist/read back its exact retained result.
// resultDigest is that native result's digest, not a caller verdict. Work alone
// proves no session mutation. Duplicate, foreign, late or divergent records
// poison Work. No SQL, participant callback, transaction or reusable receipt is
// created; current authority and original validity remain native-owner duties.
func (w Work) RecordOTPReplacementSessionDisposition(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, source OTPReplacementSessionSource, resultDigest [32]byte) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	original := w.state.otpReplacementSession
	if original == nil || !original.matches(w, original.plan, command, original.otpOwner, source) ||
		!sameParticipant(original.featureOwner, owner) || w.state.rows != nil || !w.state.featureAttempted ||
		w.state.featureReceipt != nil || w.state.otpCommand == nil || *w.state.otpCommand != command ||
		w.state.featureCommitting || resultDigest == ([32]byte{}) || original.disposition != ([32]byte{}) {
		return w.fail(ctx, invalidWork())
	}
	original.disposition = resultDigest
	return nil
}

// OTPReplacementSessionDisposition selects only the exact initial protected
// CheckOTP or its completed native replacement counterpart. Initial selection
// does not record admission: the OTP owner must perform unchanged active-source
// admission before AdmitOTPReplacementSession. Completed selection requires the
// full same-Work agreement; a missing or middle state denies instead of probing
// active-session admission as a fallback. Neither result grants session use.
// The OTP owner must still authenticate original custody, compare full source
// equality and recheck current non-session authority, challenge state and all
// original time bounds. Initial selection returns zero evidence. For completed
// selection, the OTP owner must pass the returned evidence to the static native
// session readback; a configurable Sessions.Check is insufficient. The native
// feature's final check independently validates its effects too. No IO, callback
// or renewal occurs.
func (h OTPApplyWork) OTPReplacementSessionDisposition(ctx context.Context, owner OTPReservationContributor, source OTPReplacementSessionSource) (OTPReplacementSessionPhase, OTPReplacementSessionEvidence, error) {
	w, _, err := h.authorityScope(ctx, owner)
	if err != nil {
		return 0, OTPReplacementSessionEvidence{}, err
	}
	r := &h.state.reservation
	if _, err := w.otpReplacementSessionScope(r.plan, r.command, owner); err != nil || !source.valid() {
		return 0, OTPReplacementSessionEvidence{}, w.fail(ctx, invalidWork())
	}
	if w.state.featureReceipt == nil {
		original := w.state.otpReplacementSession
		if !w.otpReplacementSessionInitial() || original != nil &&
			(!original.matches(w, r.plan, r.command, owner, source) || original.disposition != ([32]byte{})) {
			return 0, OTPReplacementSessionEvidence{}, w.fail(ctx, invalidWork())
		}
		return OTPReplacementSessionInitialActiveRequired, OTPReplacementSessionEvidence{}, nil
	}
	if err := w.requireOTPReplacementSessionTerminal(ctx, r, owner, source); err != nil {
		return 0, OTPReplacementSessionEvidence{}, err
	}
	evidence := OTPReplacementSessionEvidence{state: h.state, agreement: w.state.otpReplacementSession, phase: otpCheck}
	return OTPReplacementSessionSameWorkDisposed, evidence, nil
}

// RequireOTPReplacementSessionDisposition requires the same original admission
// and native disposition again during terminal OTP finalization. It neither
// consumes OTP nor renews source/challenge validity; those remain the native
// owner's authoritative checks before its existing terminal CAS. The OTP owner
// must use the returned live evidence in the static native session readback,
// independently of the configurable native feature's final callback.
func (h OTPFinalizeWork) RequireOTPReplacementSessionDisposition(ctx context.Context, owner OTPReservationContributor, source OTPReplacementSessionSource) (OTPReplacementSessionEvidence, error) {
	w, _, err := h.authorityScope(ctx, owner)
	if err != nil {
		return OTPReplacementSessionEvidence{}, err
	}
	if err := w.requireOTPReplacementSessionTerminal(ctx, &h.state.reservation, owner, source); err != nil {
		return OTPReplacementSessionEvidence{}, err
	}
	return OTPReplacementSessionEvidence{state: h.state, agreement: w.state.otpReplacementSession, phase: otpFinalize}, nil
}

func (w Work) requireOTPReplacementSessionTerminal(ctx context.Context, r *otpReservationState, owner OTPReservationContributor, source OTPReplacementSessionSource) error {
	original := w.state.otpReplacementSession
	if original == nil || !original.matches(w, r.plan, r.command, owner, source) ||
		original.disposition == ([32]byte{}) || !w.otpReplacementSessionCompleted(original.command) ||
		w.state.featureApplying || w.state.featureCommitting || w.state.featureInvocation != nil {
		return w.fail(ctx, invalidWork())
	}
	return nil
}

// RequireOTPReplacementSessionDisposition compares native final readback with
// the exact result recorded during Apply. Call only from the actual registered
// MFA participant's final check, after the session owner independently verifies
// the complete retained disposition, source record, absence of active siblings,
// current authority and original bounds. A digest or descriptor alone is not
// authority. This no-IO equality guard never records a missing disposition.
func (w Work) RequireOTPReplacementSessionDisposition(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, source OTPReplacementSessionSource, resultDigest [32]byte) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	original := w.state.otpReplacementSession
	if original == nil || !original.matches(w, original.plan, command, original.otpOwner, source) ||
		!sameParticipant(original.featureOwner, owner) || !w.state.featureCommitting || w.state.featureApplying ||
		!w.otpReplacementSessionCompleted(command) || resultDigest == ([32]byte{}) || original.disposition != resultDigest {
		return w.fail(ctx, invalidWork())
	}
	return nil
}

func (w Work) otpReplacementSessionCompleted(command identity.Command) bool {
	return w.state.rows == nil && w.state.featureAttempted && w.state.featureReceipt != nil &&
		w.state.featureReceipt.Operation == w.state.feature.Operation && w.state.otpCommand != nil && *w.state.otpCommand == command
}

func (w Work) otpReplacementSessionInitial() bool {
	return w.state.rows == nil && w.state.featureAttempted && w.state.featureReceipt == nil &&
		w.state.otpCommand == nil && w.state.featureInvocation == nil && !w.state.featureApplying && !w.state.featureCommitting
}

func (a *otpReplacementSessionAgreement) matches(w Work, plan *admittedKernelPlan, command identity.Command, owner OTPReservationContributor, source OTPReplacementSessionSource) bool {
	if a.work != w.state || a.plan != plan || a.binding != w.state.binding || a.command != command ||
		a.generation != w.state.generation || !sameParticipant(a.otpOwner, owner) || a.source != source {
		return false
	}
	featureOwner, err := w.otpReplacementSessionScope(plan, command, owner)
	return err == nil && sameParticipant(a.featureOwner, featureOwner)
}

func (w Work) otpReplacementSessionScope(plan *admittedKernelPlan, command identity.Command, owner OTPReservationContributor) (FeatureExecutionContributor, error) {
	if plan == nil || plan.otp == nil || plan.otp.Mode != OTPConsume || plan.feature == nil || plan.lifecycle == nil || plan.fingerprint == ([32]byte{}) ||
		w.state.execution == nil || w.state.execution.reservation == nil || w.state.execution.reservation.plan != plan ||
		w.state.binding != plan.binding || w.state.generation == 0 || w.state.execution.reservation.journal.generation != w.state.generation ||
		w.state.feature == nil || *w.state.feature != *plan.feature || w.state.lifecycle == nil || w.state.lifecycle.plan != *plan.lifecycle ||
		!sameParticipant(otpReservationOwner(plan), owner) {
		return nil, invalidWork()
	}
	c := w.state.execution.coordinator
	if !c.owns(w) || plan.belongsTo(c.registry) != nil {
		return nil, invalidWork()
	}
	spec, ok := otpCommandSpec(command, plan.snapshot())
	if !ok || spec.Binding != plan.binding || !otpReplacementSessionCommand(spec, *plan.feature, *plan.lifecycle) {
		return nil, invalidWork()
	}
	if _, ok := command.SessionToken(); !ok {
		return nil, invalidWork()
	}
	entry, err := c.registry.selectFeatureOperation(*plan.feature)
	featureOwner, native := entry.contributor.(FeatureExecutionContributor)
	if err != nil || !native || nilContributor(featureOwner) {
		return nil, invalidWork()
	}
	return featureOwner, nil
}

func otpReplacementSessionCommand(spec identity.FeatureCommandSpec, feature FeatureRegistration, life LifecyclePlan) bool {
	b := spec.Binding
	operation := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.otp-verify", SchemaID: "mfa-otp-enrollment-confirm", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	descriptor := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	_, recordErr := identity.ParseCommandID(b.RecordID)
	if b.ValidateFor(operation) != nil || b.UserID == "" || b.AnonymousFlowID != "" || recordErr != nil ||
		b.RecordID == string(b.UserID) || spec.Operation != operation || feature.Operation != operation || feature.Contributor != descriptor ||
		life.EventType != "factor.enrolled.v1" || life.BeforeVersion == 0 || life.BeforeVersion == math.MaxUint64 || life.AfterVersion != life.BeforeVersion+1 {
		return false
	}
	var parent, purpose, channel string
	for _, field := range spec.Fields {
		var value *string
		switch field.Name {
		case "factor.parent-command":
			value = &parent
		case "factor.parent-purpose":
			value = &purpose
		case "factor.otp.channel":
			value = &channel
		default:
			continue
		}
		if field.Value.Kind != identity.FeatureText || *value != "" {
			return false
		}
		*value = field.Value.Text
	}
	parentID, err := identity.ParseCommandID(parent)
	return err == nil && parentID != b.CommandID && parent != b.RecordID && purpose == "identity.mfa.factor-update" && channel == "email"
}
