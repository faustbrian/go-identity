package postgres

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
)

// TransferConsumer redeems a proof for the generator's exact response-only
// target. It borrows the same PostgreSQL authority and its protected owners.
type TransferConsumer struct {
	g          *TransferGenerator
	native     *Repository
	targetKeys []session.DigestKey
}

// NewTransferConsumer selects retained target pre-auth cookie keys, not
// source browser credentials. Install both transfer migration sources and
// the generator's documented prerequisites before activation. The configured
// source session lookup keys are also used by the target's response-only reader.
func NewTransferConsumer(g *TransferGenerator, targetKeys []session.DigestKey) (*TransferConsumer, error) {
	if g == nil || g.pool == nil || g.source == nil || len(targetKeys) == 0 || len(targetKeys) > 4 {
		return nil, session.ErrInvalidInput
	}
	for i, key := range targetKeys {
		if key == (session.DigestKey{}) || slices.Contains(targetKeys[:i], key) {
			return nil, session.ErrInvalidInput
		}
	}
	r, err := NewRepository(g.pool, g.config.Source.Repository)
	if err != nil {
		return nil, err
	}
	return &TransferConsumer{g: g, native: r, targetKeys: slices.Clone(targetKeys)}, nil
}

// Format hides configured owner handles and keys.
func (TransferConsumer) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.TransferConsumer(redacted)"))
}

// TransferConsumeRequest borrows the original target flow cookie and the
// source's distinct one-use proof. Origin and Network come from trusted
// transport admission. Neither input selects a source session or user.
type TransferConsumeRequest struct {
	Origin     string
	TenantID   identity.TenantID
	FlowID     identity.PreAuthTransactionID
	Cookie     session.Token
	Proof      capability.Proof
	RequestKey identity.IdempotencyKey
	Network    netip.Addr
}

// Format hides private request fields.
func (TransferConsumeRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.TransferConsumeRequest(redacted)"))
}

// MarshalJSON prevents incidental serialization of credentials.
func (TransferConsumeRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// TransferConsumeResult carries child and token only for a newly acknowledged
// commit. Retry and unknown outcomes never return a credential. The result is
// not authentication; present the token to the exact target's transferred
// session reader for admission.
type TransferConsumeResult struct {
	Receipt  identity.CommandResult
	Child    session.Session
	Token    session.Token
	Replayed bool
	Recovery TransferConsumeRecovery
}

// Format hides credentials and private receipt fields.
func (TransferConsumeResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.TransferConsumeResult(redacted)"))
}

// MarshalJSON rejects credential serialization.
func (TransferConsumeResult) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// TransferConsumeRecovery is opaque native correlation for a pending or
// uncertain operation. It contains no bearer or flow cookie. It is not current
// authority, an HTTP recovery token or serializable browser state. Retain the
// native value for recovery with a currently authenticated, authorized caller.
type TransferConsumeRecovery struct {
	binding    identity.CommandBinding
	proof      kernel.CapabilityPlan
	target     session.SessionTransferTarget
	deployment string
}

// Format hides the full native correlation.
func (TransferConsumeRecovery) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.TransferConsumeRecovery(redacted)"))
}

// MarshalJSON prevents inadvertent disclosure or durable export.
func (TransferConsumeRecovery) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Recover returns only the outcome of an original pending or uncertain
// command, including after the browser cookie or proof has expired. Construct
// caller from current authenticated native authority, not request assertions.
// The coordinator checks the exact target action, tenant, actor and user under
// current policy, plus the retained original capability and command. Recovery
// never creates a command, consumes again, or returns child or bearer custody.
func (s *TransferConsumer) Recover(ctx context.Context, recovery TransferConsumeRecovery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if ctx == nil || s == nil || s.g == nil || recovery.binding.CommandID == "" || recovery.target != s.g.config.Target ||
		recovery.deployment != s.g.config.Deployment || recovery.binding.ValidateFor(kernel.SessionTransferConsumeRegistration().Operation) != nil {
		return identity.CommandResult{}, session.ErrInvalidInput
	}
	p := &transferConsumePhase{owner: s, binding: recovery.binding}
	coord, _, err := s.g.transferCoordinator(p, capabilitypg.NewParticipant(), s.g.config.TargetPolicyVersion)
	if err != nil {
		return identity.CommandResult{}, err
	}
	return coord.RecoverSessionTransferConsumption(ctx, p.query(), recovery.proof, caller)
}

// Consume checks exact target cookie and proof custody before staging a new
// child. A matching retry can recover the original receipt while both original
// credentials are verifiable, without requiring the already-used proof to be
// usable again. Earlier deadlines win. All owners are borrowed.
func (s *TransferConsumer) Consume(ctx context.Context, req TransferConsumeRequest) (out TransferConsumeResult, err error) {
	var executing identity.CommandBinding
	var recovery TransferConsumeRecovery
	defer func() {
		if recover() != nil {
			out, err = TransferConsumeResult{}, session.ErrUnavailable
			if executing.CommandID != "" {
				out.Receipt = transferConsumeUnknown(executing)
				err = identity.UnknownCommitError{CommandID: executing.CommandID}
			}
		}
		if recovery.binding.CommandID != "" && out.Receipt.Binding == recovery.binding &&
			(out.Receipt.Outcome == identity.CommitOutcomeInProgress || out.Receipt.Outcome == identity.CommitOutcomeUnknown) {
			out.Recovery = recovery
		}
	}()
	if ctx == nil || s == nil || s.g == nil || req.Origin != s.g.config.Target.Origin() || !scopeID(string(req.TenantID)) ||
		!req.Network.IsValid() || req.Network.Zone() != "" || req.Cookie == (session.Token{}) || req.Proof == (capability.Proof{}) {
		return out, session.ErrInvalidInput
	}
	if _, err := identity.ParsePreAuthTransactionID(string(req.FlowID)); err != nil {
		return out, session.ErrInvalidInput
	}
	x := s.g.config.Execution
	ctx, cancel := context.WithTimeout(ctx, x.Coordinator.MaximumDuration)
	defer cancel()
	flow, err := ReadPreAuth(ctx, s.g.pool.Raw(), s.g.config.Source.Repository, req.TenantID, req.FlowID)
	if err != nil {
		return out, err
	}
	flowSpec, err := flow.Bindings()
	if err != nil || flowSpec.Binding.Intent.TenantID != req.TenantID || !s.g.validTargetFlow(flowSpec.Binding, req.FlowID) {
		return out, identity.ForbiddenError{}
	}
	digest, err := s.authenticateTargetCookie(x.Clock.Now(), req.Cookie, flow, flowSpec)
	if err != nil {
		return out, err
	}
	origin, err := s.g.readTransferOrigin(ctx, req.TenantID, req.FlowID, req.Proof)
	if err != nil {
		return out, err
	}
	op := kernel.SessionTransferConsumeRegistration().Operation
	user := origin.scope.UserID
	p := &transferConsumePhase{owner: s, origin: origin, flow: flow, flowSpec: flowSpec, cookie: digest,
		binding: identity.CommandBinding{TenantID: req.TenantID, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser,
			OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: origin.scope.SourceSessionID,
			PolicyID: s.g.config.TargetPolicy, PolicyVersion: s.g.config.TargetPolicyVersion}}
	coord, registry, err := s.g.transferCoordinator(p, capabilitypg.NewParticipant(), p.binding.PolicyVersion)
	if err != nil {
		return out, err
	}
	fields := transferConsumeFields(p.binding, origin, req.FlowID)
	intent, err := identity.NewRequestIntent(fields)
	if err != nil {
		return out, err
	}
	keyScope := kernel.RequestKeyScope{TenantID: p.binding.TenantID, ActorID: p.binding.ActorID, ActorKind: p.binding.ActorKind, Method: "POST", RouteID: op.OperationID}
	keyCaller := p.caller()
	keyCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	admission, err := coord.ResolveRequestKey(ctx, keyScope, req.RequestKey, intent, keyCaller)
	if err != nil {
		var unknown identity.UnknownCommitError
		if errors.As(err, &unknown) && unknown.CommandID != "" {
			p.bindCommand(unknown.CommandID)
			out.Receipt = transferConsumeUnknown(p.binding)
		}
		return out, err
	}
	p.bindCommand(admission.CommandID)
	recovery = TransferConsumeRecovery{binding: p.binding, proof: origin.proof, target: s.g.config.Target, deployment: s.g.config.Deployment}
	caller, query := p.caller(), p.query()
	if err = (&IssueExecutor{authorize: x.Authorization, clock: x.Clock, policyVersion: p.binding.PolicyVersion}).allow(ctx, caller); err != nil {
		return out, err
	}
	recoverOriginal := func() (TransferConsumeResult, error) {
		receipt, e := coord.RecoverSessionTransferConsumption(ctx, query, origin.proof, caller)
		return TransferConsumeResult{Receipt: receipt, Replayed: true}, e
	}
	history, err := coord.ObserveCommandAdmission(ctx, query, caller)
	if history.Validate() == nil && !history.Absent {
		return recoverOriginal()
	}
	if err != nil || !history.Absent {
		if err == nil {
			err = session.ErrUnavailable
		}
		return out, err
	}
	// Only a previously absent command may begin a new activation. Active
	// proof validation can race an exact replay between observation and here.
	plan, err := s.g.config.Capabilities.PrepareSessionTransferConsumption(ctx, s.g.pool, origin.command, origin.scope, req.Proof)
	if err != nil || plan != origin.proof {
		if h, _ := coord.ObserveCommandAdmission(ctx, query, caller); h.Validate() == nil && !h.Absent {
			return recoverOriginal()
		}
		if err == nil {
			err = identity.ForbiddenError{}
		}
		return out, err
	}
	stored, err := s.native.Get(ctx, p.binding.TenantID, p.binding.RecordID)
	if err != nil {
		return out, err
	}
	p.source = stored.Session
	if stored.Revoked || stored.FamilyRevoked || stored.CurrentFamilyVersion != origin.scope.SourceFamilyVersion || !p.sourceMatches() {
		return out, identity.ForbiddenError{}
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op, Fields: fields})
	if err != nil {
		return out, err
	}
	now := x.Clock.Now()
	p.command, p.counters, err = s.g.config.Counters.PrepareCommandCounters(command, risk.Subject{Actor: string(user), Resource: p.binding.RecordID,
		Network: req.Network.Unmap().String()}, now.UTC().Truncate(time.Microsecond))
	if err != nil {
		return out, err
	}
	if err = p.declare(registry, now); err != nil {
		return out, err
	}
	executing = p.binding
	out.Receipt, err = coord.ExecutePreparedFeature(ctx, p.command, p.plan)
	if err != nil {
		var conflict identity.ConflictError
		if errors.As(err, &conflict) {
			if h, _ := coord.ObserveCommandAdmission(ctx, query, caller); h.Validate() == nil && !h.Absent {
				return recoverOriginal()
			}
		}
		return out, err
	}
	if out.Receipt.Binding != p.binding || out.Receipt.Feature == nil || out.Receipt.Feature.Operation != op {
		return TransferConsumeResult{}, session.ErrUnavailable
	}
	out.Replayed = !p.applied || p.token == (session.Token{})
	if out.Receipt.Outcome == identity.CommitOutcomeInProgress || out.Replayed && out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		return out, nil
	}
	if out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, session.ErrUnavailable
	}
	if ctx.Err() != nil || p.checkTime(x.Clock.Now()) != nil {
		return out, identity.ForbiddenError{}
	}
	out.Child, out.Token = p.child, p.token
	return out, nil
}

func (s *TransferConsumer) authenticateTargetCookie(now time.Time, cookie session.Token, flow session.PreAuthTransaction, spec session.PreAuthTransactionSpec) (session.TokenDigest, error) {
	for _, key := range s.targetKeys {
		got, err := cookie.PreAuthDigest(key, spec.Binding)
		if err == nil && flow.Check(now, spec.Binding, got) == nil {
			return got, nil
		}
	}
	return session.TokenDigest{}, identity.ForbiddenError{}
}

func transferConsumeUnknown(b identity.CommandBinding) identity.CommandResult {
	return identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown, Feature: &identity.FeatureReceipt{Operation: kernel.SessionTransferConsumeRegistration().Operation}}
}

func transferConsumeFields(b identity.CommandBinding, o transferOrigin, flow identity.PreAuthTransactionID) []identity.FeatureField {
	return []identity.FeatureField{
		transferTextField("transfer.generation", string(o.command)), transferTextField("transfer.target-flow", string(flow)),
		transferTextField("transfer.source", o.scope.SourceSessionID), transferTextField("transfer.family", o.scope.SourceFamilyID),
		transferTextField("transfer.target-origin", o.scope.TargetOrigin), transferTextField("transfer.audience", o.scope.TargetAudience),
		transferTextField("transfer.policy", b.PolicyID),
		{Name: "transfer.proof", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: o.proof.ProofFingerprint[:]}},
		{Name: "transfer.source-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: o.scope.SourceSessionVersion}},
		{Name: "transfer.family-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: o.scope.SourceFamilyVersion}},
		{Name: "transfer.policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: b.PolicyVersion}},
	}
}
