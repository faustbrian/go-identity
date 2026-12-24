package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

var ErrDeletionCheckpointAbsent = errors.New("apikey/postgres: deletion checkpoint absent")
var ErrDeletionOutcomeUnknown = errors.New("apikey/postgres: deletion outcome unknown")

// DeletionConfig selects one real native USER-key owner and an independent
// service actor. BatchSize1..8 fits the existing bounded Work result budget
// even for64KiB canonical records. Keep original acknowledgement key versions.
type DeletionConfig struct {
	TenantID                  identity.TenantID
	ActorID                   identity.ActorID
	ActorPolicyNamespace      string
	ConsumerContract          kernel.StatusConsumerContract
	RetentionPolicyVersion    uint64
	BatchSize                 uint16
	CurrentEvidenceKeyVersion uint32
	RetainedEvidenceKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

type DeletionContributor struct {
	primary *Service
	config  DeletionConfig
}

var _ apikey.DeletionKeyContributor = (*DeletionContributor)(nil)
var _ kernel.DeletionConsumerCompletionSource = (*DeletionContributor)(nil)

func NewDeletionContributor(primary *Service, c DeletionConfig) (*DeletionContributor, error) {
	if primary == nil || primary.pool == nil || primary.config == nil || primary.pool.Raw() == nil || !scope(string(c.TenantID)) || !scope(string(c.ActorID)) || !scope(c.ActorPolicyNamespace) || c.ActorPolicyNamespace == primary.config().Profile.PolicyNamespace || c.ConsumerContract.Version == 0 || c.ConsumerContract.Fingerprint == ([32]byte{}) || c.RetentionPolicyVersion == 0 || c.BatchSize < 1 || c.BatchSize > 8 || c.CurrentEvidenceKeyVersion == 0 || len(c.RetainedEvidenceKeys) == 0 || len(c.RetainedEvidenceKeys) > 64 {
		return nil, apikey.ErrInvalid
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(c.RetainedEvidenceKeys))
	for version, key := range c.RetainedEvidenceKeys {
		sample, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, ConsumerID: "identity/apikey", ContractVersion: 1, EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: "AgICAgICAgICAgICAgICAg", EventSchemaMajor: 1, Status: identity.LifecycleAcknowledgementPending, LimitationCode: identity.LifecycleLimitationVersionGap}, key)
		if err != nil || version == 0 || sample.Record().EvidenceKeyVersion != version {
			return nil, apikey.ErrInvalid
		}
		keys[version] = key
	}
	if _, ok := keys[c.CurrentEvidenceKeyVersion]; !ok {
		return nil, apikey.ErrInvalid
	}
	c.RetainedEvidenceKeys = keys
	return &DeletionContributor{primary: primary, config: c}, nil
}

func (DeletionConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey/postgres.DeletionConfig(redacted)")
}
func (*DeletionContributor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey/postgres.DeletionContributor(redacted)")
}
func (DeletionConfig) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }

func (s *DeletionContributor) selection() kernel.DeletionConsumerSelection {
	return kernel.DeletionConsumerSelection{ID: "identity/apikey", Contract: s.config.ConsumerContract, RetentionPolicyVersion: s.config.RetentionPolicyVersion}
}
func deletionScope(r apikey.DeletionKeyCommand) kernel.DeletionCascadeScope {
	return kernel.DeletionCascadeScope{TenantID: r.TenantID, UserID: r.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
}
func (s *DeletionContributor) admission(r apikey.DeletionKeyCommand) kernel.APIKeyDeletionAdmission {
	return kernel.APIKeyDeletionAdmission{Scope: deletionScope(r), Selection: s.selection(), OriginalCommandID: r.OriginalCommandID, UserVersion: r.UserVersion, AuthorityVersion: r.AuthorityVersion, PrivacyEpoch: r.PrivacyEpoch, ActorID: s.config.ActorID}
}
func (s *DeletionContributor) actorScope() authority.AuthorityScope {
	return authority.AuthorityScope{TenantID: authorization.TenantID(s.config.TenantID), PolicyNamespace: s.config.ActorPolicyNamespace, SubjectID: authorization.SubjectID(s.config.ActorID)}
}
func (s *DeletionContributor) caller(r apikey.DeletionKeyCommand) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(s.primary.config().PolicyVersion), CorrelationID: string(r.CommandID), Request: authorization.Request{Tenant: authorization.TenantID(r.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(s.config.ActorID)}, Action: "identity.apikey.deletion-revoke", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(r.UserID)}}}
}

func (s *DeletionContributor) observeAdmission(ctx context.Context, r apikey.DeletionKeyCommand) (kernel.DeletionConsumerAdmission, error) {
	tx, err := s.primary.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return kernel.DeletionConsumerAdmission{}, nativeError(ctx, err)
	}
	defer func() {
		//glippy:ignore context/no-background -- Release the original read transaction even after caller cancellation.
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	x, err := kernel.LockDeletionConsumerAdmission(ctx, tx, deletionScope(r), s.selection())
	if err != nil {
		return x, err
	}
	if x.CommandID != r.OriginalCommandID || x.UserVersion != r.UserVersion || x.AuthorityVersion != r.AuthorityVersion || x.PrivacyEpoch != r.PrivacyEpoch {
		return kernel.DeletionConsumerAdmission{}, identity.ConflictError{}
	}
	return x, nil
}

// ContributeDeletionKeys executes one fixed-size batch through the original
// coordinator journal and canonical effects. The pending user fence excludes
// new owned issuance; only actual USER rows are visited, not creator references.
// Every exact retry uses the original batch command and returns its old result.
func (s *DeletionContributor) ContributeDeletionKeys(ctx context.Context, r apikey.DeletionKeyCommand) (apikey.DeletionKeyResult, error) {
	var zero apikey.DeletionKeyResult
	if s == nil || ctx == nil || r.Validate() != nil || r.TenantID != s.config.TenantID {
		return zero, apikey.ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.primary.config().MaximumDuration)
	defer cancel()
	actor, err := authority.NewAuthorityStore(s.primary.pool.Raw(), s.primary.config().MaximumDuration)
	if err != nil {
		return zero, nativeError(call, err)
	}
	current, err := actor.Get(call, s.actorScope())
	if err != nil {
		return zero, apikey.ErrDenied
	}
	if err := s.primary.allow(call, s.caller(r)); err != nil {
		return zero, err
	}
	admission, err := s.observeAdmission(call, r)
	if err != nil {
		return zero, err
	}
	if admission.Held {
		// A hold blocks new batches but never hides a committed completion.
		ack, err := s.recordedCompletion(call, r)
		if err == nil {
			return apikey.DeletionKeyResult{State: apikey.DeletionKeysApplied, Held: true, Acknowledgement: ack}, nil
		}
		if !errors.Is(err, ErrDeletionCheckpointAbsent) {
			return zero, err
		}
		return apikey.DeletionKeyResult{State: apikey.DeletionKeysPending, Held: true}, nil
	}
	p := &deletionPhase{owner: s, request: r, actorVersion: current.Version, originalEvent: admission.EventID}
	op := kernel.APIKeyDeletionRevokeOperation()
	p.binding = identity.CommandBinding{CommandID: r.CommandID, TenantID: r.TenantID, UserID: r.UserID, ActorID: s.config.ActorID, ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, RecordID: string(r.UserID), SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: s.primary.config().PolicyID, PolicyVersion: s.primary.config().PolicyVersion, CorrelationID: string(r.OriginalCommandID)}
	// An authorized actor epoch advance does not change original batch intent.
	// The live epoch still fences every new mutation through p.admit's Work lock.
	wire, err := json.Marshal(struct {
		Request   deletionRequest
		Actor     string
		Namespace string
		BatchSize uint16
		Contract  kernel.StatusConsumerContract
		Retention uint64
	}{deletionWire(r), string(s.config.ActorID), s.config.ActorPolicyNamespace, s.config.BatchSize, s.config.ConsumerContract, s.config.RetentionPolicyVersion})
	if err != nil {
		return zero, apikey.ErrInvalid
	}
	digest := sha256.Sum256(wire)
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op, Fields: []identity.FeatureField{{Name: "apikey.deletion.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}}})
	if err != nil {
		return zero, err
	}
	p.coordinator, p.registry, err = s.primary.compose(p)
	if err != nil {
		return zero, err
	}
	plan, err := p.plan()
	if err != nil {
		return zero, err
	}
	reservation, receipt, err := p.coordinator.ReserveCommand(call, p.binding, p.command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return p.result(call, receipt, err)
	}
	w, err := p.coordinator.Begin(call, reservation)
	if err != nil {
		return apikey.DeletionKeyResult{State: apikey.DeletionKeysOutcomeUnknown}, ErrDeletionOutcomeUnknown
	}
	//glippy:ignore discarded-error -- safety net for panics; after Commit or the explicit Abort it only reports closed Work.
	defer p.coordinator.Abort(w, identity.UnavailableError{})
	provisional, err := p.coordinator.ApplyFeature(call, w, p.command)
	if err != nil {
		receipt, err = p.coordinator.Abort(w, err)
		return p.result(call, receipt, err)
	}
	receipt, err = p.coordinator.Commit(w, provisional)
	return p.result(call, receipt, err)
}

func revokeDeletionRecord(before apikey.Record, c apikey.Configuration, tenant identity.TenantID, user identity.UserID) (apikey.Record, bool, error) {
	o := before.Owner.Spec()
	if before.Validate(c) != nil || o.Kind != apikey.OwnerUser || o.TenantID != tenant || o.UserID != user || o.OrganizationID != "" {
		return apikey.Record{}, false, apikey.ErrDenied
	}
	if before.Status == apikey.KeyRevoked {
		return before, false, nil
	}
	if before.Version == ^uint64(0) || before.AuthorityVersion == ^uint64(0) || before.RootVersion == ^uint64(0) {
		return apikey.Record{}, false, apikey.ErrDenied
	}
	after := before
	after.Version++
	after.AuthorityVersion++
	after.RootVersion++
	after.Status = apikey.KeyRevoked
	after.Grant = []string{}
	if after.Validate(c) != nil {
		return apikey.Record{}, false, apikey.ErrInvalid
	}
	return after, true, nil
}

// recordedCompletion returns this scope's committed full-set acknowledgement,
// or an error when none is recorded.
func (s *DeletionContributor) recordedCompletion(ctx context.Context, r apikey.DeletionKeyCommand) (identity.LifecycleAcknowledgementV1, error) {
	tx, err := s.primary.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, nativeError(ctx, err)
	}
	defer func() {
		//glippy:ignore context/no-background -- Roll back the bounded transaction even after caller cancellation, within its own 3s bound.
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	return s.ReadDeletionConsumerCompletion(ctx, tx, deletionScope(r))
}
