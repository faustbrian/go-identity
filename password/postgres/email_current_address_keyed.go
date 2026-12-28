package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// keyedCurrentAddressInvocation is the selected keyed current-address stage.
// The winning mapping prepares and executes in the same call. A replay
// observes the original journal command; only a mapped original that never
// reached the journal is prepared again, at its retained identity.
type keyedCurrentAddressInvocation struct {
	service *KeyedEmailManagementService
	confirm bool
	// prepare builds the native phase for a command. The request stage uses
	// candidate when it is set and generates one otherwise.
	prepare  func(ctx context.Context, command identity.CommandID, candidate identity.IdentifierID) (*emailManagementPhase, keyedCurrentAddressInput, error)
	prepared *emailManagementPhase
	wire     []byte
	// err keeps the native preparation denial. The request-key coordinator
	// redacts callback errors; this owner's own denial is not a dependency
	// failure and is returned unchanged after the mapping was not created.
	err error
}

// keyedCurrentAddressInput is the authenticated original correlation retained
// in the immutable request mapping. It carries no proof, bearer or mailbox.
type keyedCurrentAddressInput struct {
	Schema    uint8
	Confirm   bool
	RecordID  identity.IdentifierID
	Candidate identity.IdentifierID
}

// CurrentAddressRequest is the keyed old-address challenge request. Both
// Primary.CommandID and Primary.AddressID must be empty: the winning mapping
// selects the command and a server-generated candidate ID, which is returned
// as CandidateID for the separate continuation. A matching retry observes the
// original command through CurrentAddressRequestRecover and never prepares,
// assesses, charges, issues or delivers again; changed intent conflicts. A
// mapping whose original call never reached the journal (a lost
// acknowledgement) is prepared again from the retry at the retained command
// and candidate and executed once; see replayAbsentCurrentAddress. No address
// is attached here.
func (s *KeyedEmailManagementService) CurrentAddressRequest(ctx context.Context, r EmailManagementRequest, key identity.IdempotencyKey) (out EmailCurrentAddressRequestResult, err error) {
	if ctx == nil || s == nil || s.native == nil || s.config == nil || s.native.currentAddress == nil {
		return out, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, s.native.config().MaximumDuration)
	defer stop()
	defer currentAddressRequestFailure(ctx, &err)
	defer func() {
		if err != nil {
			out.CandidateID = ""
		}
	}()
	intent, err := s.currentAddressIntent(ctx, r, nil)
	if err != nil {
		return out, err
	}
	stage := &keyedCurrentAddressInvocation{service: s, prepare: func(ctx context.Context, command identity.CommandID, candidate identity.IdentifierID) (*emailManagementPhase, keyedCurrentAddressInput, error) {
		if candidate == "" {
			id, err := identity.NewCommandID()
			if err != nil {
				return nil, keyedCurrentAddressInput{}, password.ErrPasswordWork
			}
			candidate = identity.IdentifierID(id)
		}
		selected := r
		selected.Primary.CommandID, selected.Primary.AddressID = command, candidate
		p, err := s.native.prepareCurrentAddressRequest(ctx, selected)
		if err != nil {
			return nil, keyedCurrentAddressInput{}, err
		}
		return p, keyedCurrentAddressInput{Schema: 1, RecordID: p.currentAddress.original.Previous.Identifier.ID, Candidate: p.currentAddress.candidate}, nil
	}}
	binding, input, result, err := s.resolveCurrentAddress(ctx, r.Primary, key, intent, stage)
	out.CommandID, out.Outcome, out.RetryAfter = binding.Admission.CommandID, result.Outcome, result.RetryAfter
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		if err == nil && stage.prepared == nil {
			// Replay of an original that has no committed journal receipt.
			observed, e := s.native.CurrentAddressRequestRecover(ctx, s.currentAddressQuery(r.Primary, binding.Admission.CommandID, input.RecordID), r.Primary.Caller)
			out.Outcome, out.RetryAfter = observed.Outcome, observed.RetryAfter
			if e == nil && observed.Outcome == identity.CommitOutcomeCommitted {
				out.CandidateID = input.Candidate
			}
			return out, e
		}
		return out, err
	}
	out.CandidateID = input.Candidate
	return out, nil
}

// CurrentAddressConfirm is the keyed continuation. Primary.CommandID must be
// empty and Primary.AddressID must be the CandidateID returned by the original
// request. It requires a separate fresh action proof and the delivered
// old-address token; the winning mapping prepares and executes the existing
// same-Work consumption, pending attachment and new-address delivery. A matching
// retry observes the original command with ChangeRequestRecover, never the
// spent proof or token again; a lost acknowledgement is prepared again and
// executed once, as for CurrentAddressRequest. Promotion still requires
// ChangeConfirm.
func (s *KeyedEmailManagementService) CurrentAddressConfirm(ctx context.Context, r EmailCurrentAddressConfirmRequest, key identity.IdempotencyKey) (out EmailManagementResult, err error) {
	if ctx == nil || s == nil || s.native == nil || s.config == nil || s.native.currentAddress == nil {
		return out, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, s.native.config().MaximumDuration)
	defer stop()
	defer currentAddressRequestFailure(ctx, &err)
	defer func() {
		if err != nil {
			out.AddressID, out.IdentifierVersion, out.VerificationVersion = "", 0, 0
		}
	}()
	intent, err := s.currentAddressIntent(ctx, EmailManagementRequest{Primary: r.Primary, Network: r.Network}, &r)
	if err != nil {
		return out, err
	}
	stage := &keyedCurrentAddressInvocation{service: s, confirm: true, prepare: func(ctx context.Context, command identity.CommandID, _ identity.IdentifierID) (*emailManagementPhase, keyedCurrentAddressInput, error) {
		selected := r
		selected.Primary.CommandID = command
		p, err := s.native.prepareCurrentAddressConfirm(ctx, selected)
		if err != nil {
			return nil, keyedCurrentAddressInput{}, err
		}
		return p, keyedCurrentAddressInput{Schema: 1, Confirm: true, RecordID: p.currentAddress.candidate, Candidate: p.currentAddress.candidate}, nil
	}}
	binding, input, result, err := s.resolveCurrentAddress(ctx, r.Primary, key, intent, stage)
	out.CommandID, out.Outcome, out.RetryAfter = binding.Admission.CommandID, result.Outcome, result.RetryAfter
	if err == nil && stage.prepared == nil {
		observed, e := s.native.ChangeRequestRecover(ctx, s.currentAddressQuery(r.Primary, binding.Admission.CommandID, input.RecordID), r.Primary.Caller)
		observed.CommandID = binding.Admission.CommandID
		return observed, e
	}
	if err == nil && result.Outcome == identity.CommitOutcomeCommitted {
		p := stage.prepared
		out.AddressID, out.IdentifierVersion, out.VerificationVersion = p.link.IdentifierID, p.link.IdentifierVersion, p.link.VerificationVersion
	}
	return out, err
}

func (s *KeyedEmailManagementService) currentAddressQuery(primary EmailPrimaryRequest, command identity.CommandID, record identity.IdentifierID) identity.RecoveryQuery {
	user := identity.UserID(primary.Caller.Request.Subject.ID)
	return identity.RecoveryQuery{CommandID: command, TenantID: primary.TenantID, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: "identity.email.change-request", RecordID: string(record)}
}

// resolveCurrentAddress correlates the key with one original command. Only the
// caller whose own preparation won the immutable mapping executes it.
func (s *KeyedEmailManagementService) resolveCurrentAddress(ctx context.Context, primary EmailPrimaryRequest, key identity.IdempotencyKey, intent identity.RequestIntent, stage *keyedCurrentAddressInvocation) (binding kernel.RequestKeyPreparationBinding, input keyedCurrentAddressInput, result identity.CommandResult, err error) {
	defer func() { clear(stage.wire) }()
	current := &emailCurrentAddressInvocation{confirmation: stage.confirm}
	p := &emailManagementPhase{service: s.native, currentAddress: current, keyedCurrent: stage}
	c, _, err := s.coordinator(p)
	if err != nil {
		return binding, input, result, err
	}
	op := kernel.CurrentAddressChangeRequestOperation()
	if stage.confirm {
		op = kernel.CurrentAddressChangeConfirmationOperation()
	}
	scope := kernel.RequestKeyScope{TenantID: primary.TenantID, ActorID: identity.ActorID(primary.Caller.Request.Subject.ID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}
	caller := primary.Caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.config().RequestKeys.Policy.PolicyVersion)
	caller.Request.Tenant, caller.Request.Action = authorization.TenantID(scope.TenantID), authorization.Action(op.OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	binding, wire, err := c.ResolvePreparedRequestKey(ctx, scope, key, intent, caller, kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, p)
	defer clear(wire)
	if err != nil && stage.err != nil && identity.CallerCause(ctx) == nil {
		return binding, input, result, stage.err
	}
	if err != nil {
		var unknown identity.UnknownCommitError
		var conflict identity.ConflictError
		if errors.As(err, &unknown) {
			binding.Admission.CommandID = unknown.CommandID
			result.Outcome = identity.CommitOutcomeUnknown
		}
		if errors.As(err, &conflict) {
			result.Outcome = identity.CommitOutcomeConflict
		}
		return binding, input, result, err
	}
	input, err = p.restoreCurrentAddressKey(ctx, binding, wire)
	if err != nil {
		return binding, input, result, err
	}
	if stage.prepared == nil || len(stage.wire) == 0 || !bytes.Equal(stage.wire, wire) {
		// Replay or a lost preparation race: the original owner executes.
		stage.prepared = nil
		return s.replayAbsentCurrentAddress(ctx, c, primary, binding, input, stage)
	}
	return s.executeCurrentAddressStage(ctx, binding, input, stage)
}

// replayAbsentCurrentAddress handles a matching replay. A journaled original,
// committed, denied or pending, keeps its own recovery: stage.prepared stays
// nil and the caller observes it. Only an authorized, actually absent command
// (the original call's acknowledgement was lost before it reached the
// journal) is prepared again from the retry, which carries the same proof,
// bearer and token the mapping's intent digest binds. The re-prepared input
// must equal the retained one, or the replay is refused with nothing
// attached. The journal's command reservation stays the atomic fence against
// a concurrent original or a second replay.
func (s *KeyedEmailManagementService) replayAbsentCurrentAddress(ctx context.Context, c *kernel.Coordinator, primary EmailPrimaryRequest, binding kernel.RequestKeyPreparationBinding, input keyedCurrentAddressInput, stage *keyedCurrentAddressInvocation) (kernel.RequestKeyPreparationBinding, keyedCurrentAddressInput, identity.CommandResult, error) {
	var result identity.CommandResult
	observed, err := c.ObserveCommandAdmission(ctx, s.currentAddressQuery(primary, binding.Admission.CommandID, input.RecordID), s.currentAddressObserver(primary))
	if err != nil || !observed.Absent {
		return binding, input, result, err
	}
	p, again, err := stage.prepare(ctx, binding.Admission.CommandID, input.Candidate)
	if err != nil {
		return binding, input, result, err
	}
	if again != input {
		return binding, input, result, identity.ForbiddenError{}
	}
	stage.prepared = p
	return s.executeCurrentAddressStage(ctx, binding, input, stage)
}

// executeCurrentAddressStage executes the stage's own prepared command.
func (s *KeyedEmailManagementService) executeCurrentAddressStage(ctx context.Context, binding kernel.RequestKeyPreparationBinding, input keyedCurrentAddressInput, stage *keyedCurrentAddressInvocation) (kernel.RequestKeyPreparationBinding, keyedCurrentAddressInput, identity.CommandResult, error) {
	var result identity.CommandResult
	if spec, ok := stage.prepared.command.Feature(); !ok || spec.Binding.CommandID != binding.Admission.CommandID {
		return binding, input, result, password.ErrPasswordWork
	}
	result.Outcome = identity.CommitOutcomeUnknown
	if s.lostAcknowledgement != nil {
		if err := s.lostAcknowledgement(stage.confirm); err != nil {
			return binding, input, result, err
		}
	}
	executed, err := stage.prepared.executeCurrentAddress(ctx)
	if executed.Outcome != identity.CommitOutcomeInvalid {
		result.Outcome = executed.Outcome
	}
	result.RetryAfter = executed.RetryAfter
	return binding, input, result, err
}

// currentAddressObserver is the trusted caller for the replay's absence read:
// the authenticated user on its own identity.user resource at the admission
// policy revision.
func (s *KeyedEmailManagementService) currentAddressObserver(primary EmailPrimaryRequest) authorization.DecisionContext {
	caller := primary.Caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.native.primary.source.c.Coordinator.AdmissionPolicy.PolicyVersion)
	caller.Request.Tenant, caller.Request.Action = authorization.TenantID(primary.TenantID), "identity.email.change-request"
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(primary.Caller.Request.Subject.ID)}
	return caller
}

// currentAddressIntent binds the complete original keyed input. Confirmation
// additionally binds the candidate and a keyed digest of the old-address token.
func (s *KeyedEmailManagementService) currentAddressIntent(ctx context.Context, r EmailManagementRequest, confirm *EmailCurrentAddressConfirmRequest) (identity.RequestIntent, error) {
	stage := "request"
	if confirm != nil {
		stage = "confirm"
		if r.Address != "" || r.CallbackURL != "" {
			return identity.RequestIntent{}, password.ErrPasswordWork
		}
		if _, err := identity.ParseIdentifierID(string(r.Primary.AddressID)); err != nil {
			return identity.RequestIntent{}, password.ErrPasswordWork
		}
		// The shared request profile requires a callback; the confirmation
		// stage has none, so a fixed marker occupies that original slot.
		r.CallbackURL = "current-address-confirm"
	}
	candidate := r.Primary.AddressID
	r.Primary.AddressID = ""
	base, err := s.requestIntent(ctx, r, false)
	if err != nil {
		return identity.RequestIntent{}, err
	}
	fields, ok := base.Fields()
	if !ok {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	fields = append(fields, identity.FeatureField{Name: "current-address.stage", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: stage}})
	if confirm != nil {
		digest, err := confirm.Token.CommandDigest(s.config().intentKey(), "identity.email.current-address.token", 4096)
		if err != nil {
			return identity.RequestIntent{}, identity.ForbiddenError{}
		}
		fields = append(fields, identity.FeatureField{Name: "current-address.candidate", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(candidate)}}, identity.FeatureField{Name: "current-address.token", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}})
	}
	return identity.NewRequestIntent(fields)
}

func (p *emailManagementPhase) currentAddressKeyAAD(k kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if p == nil || p.keyedCurrent == nil || p.keyedCurrent.service == nil {
		return envelope.Context{}, password.ErrPasswordWork
	}
	s := p.keyedCurrent.service
	op := kernel.CurrentAddressChangeRequestOperation()
	if p.keyedCurrent.confirm {
		op = kernel.CurrentAddressChangeConfirmationOperation()
	}
	if k.Namespace != s.config().RequestKeys.Namespace || k.Scope.Method != "POST" || k.Scope.RouteID != op.OperationID || k.Feature.Contributor != p.Descriptor() || k.Feature.Operation != op || k.PolicyVersion != s.config().RequestKeys.Policy.PolicyVersion || k.IntentDigest == ([32]byte{}) || k.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, password.ErrPasswordWork
	}
	frame, err := json.Marshal(struct {
		Namespace             string
		Scope                 kernel.RequestKeyScope
		Admission             kernel.RequestKeyAdmission
		Feature               kernel.FeatureRegistration
		Policy                uint64
		Intent, Configuration [32]byte
	}{k.Namespace, k.Scope, k.Admission, k.Feature, k.PolicyVersion, k.IntentDigest, s.profile})
	if err != nil {
		return envelope.Context{}, password.ErrPasswordWork
	}
	digest := sha256.Sum256(frame)
	clear(frame)
	return envelope.NewContext(map[string]string{"profile": "identity-email-current-address-key-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

// prepareCurrentAddressKey runs the native bounded preparation for the
// candidate command. It performs no counter, risk, proof, delivery or domain
// effect; a discarded racing candidate is simply never executed.
func (p *emailManagementPhase) prepareCurrentAddressKey(ctx context.Context, k kernel.RequestKeyPreparationBinding) ([]byte, error) {
	aad, err := p.currentAddressKeyAAD(k)
	if err != nil {
		return nil, err
	}
	stage := p.keyedCurrent
	prepared, input, err := stage.prepare(ctx, k.Admission.CommandID, "")
	if err != nil {
		stage.err = err
		return nil, err
	}
	spec, ok := prepared.command.Feature()
	if !ok || spec.Binding.CommandID != k.Admission.CommandID || spec.Binding.TenantID != k.Scope.TenantID || spec.Binding.ActorID != k.Scope.ActorID || spec.Binding.ActorKind != k.Scope.ActorKind || spec.Binding.UserID != identity.UserID(k.Scope.ActorID) || spec.Operation != k.Feature.Operation {
		return nil, identity.ForbiddenError{}
	}
	plain, err := json.Marshal(input)
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	defer clear(plain)
	sealed, err := p.service.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.service.config().ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, readerFailure(ctx)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > maximumKeyedPasswordCustody {
		clear(wire)
		return nil, password.ErrPasswordWork
	}
	clear(stage.wire)
	stage.prepared, stage.wire = prepared, bytes.Clone(wire)
	return wire, nil
}

func (p *emailManagementPhase) restoreCurrentAddressKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (keyedCurrentAddressInput, error) {
	aad, err := p.currentAddressKeyAAD(k)
	if err != nil {
		return keyedCurrentAddressInput{}, err
	}
	if len(wire) == 0 || len(wire) > maximumKeyedPasswordCustody {
		return keyedCurrentAddressInput{}, password.ErrPasswordWork
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return keyedCurrentAddressInput{}, password.ErrPasswordWork
	}
	plain, err := p.service.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil {
		return keyedCurrentAddressInput{}, readerFailure(ctx)
	}
	var input keyedCurrentAddressInput
	if decodeKeyedPasswordJSON(plain, &input) != nil || input.Schema != 1 || input.Confirm != p.keyedCurrent.confirm {
		return keyedCurrentAddressInput{}, password.ErrPasswordWork
	}
	for _, id := range []identity.IdentifierID{input.RecordID, input.Candidate} {
		if _, err := identity.ParseIdentifierID(string(id)); err != nil {
			return keyedCurrentAddressInput{}, password.ErrPasswordWork
		}
	}
	if input.Confirm != (input.RecordID == input.Candidate) {
		return keyedCurrentAddressInput{}, password.ErrPasswordWork
	}
	return input, nil
}

// Format redacts original keyed correlation.
func (keyedCurrentAddressInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.keyedCurrentAddressInput(redacted)"))
}
