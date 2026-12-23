package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-organization/postgres/credentialauthority"
)

// ErrOrganizationArchiveOutcomeUnknown reports a batch whose commit cannot be
// proven. Retry the same command; it never revokes a key twice.
var ErrOrganizationArchiveOutcomeUnknown = errors.New("apikey/postgres: organization archive revocation outcome unknown")

// OrganizationArchiveConfig selects the trusted service actor that retires an
// archived or deleted organization's keys. BatchSize 1..8 keeps one batch
// within the bounded Work result budget for 64 KiB canonical records.
type OrganizationArchiveConfig struct {
	TenantID               identity.TenantID
	ActorID                identity.ActorID
	ActorPolicyNamespace   string
	RetentionPolicyVersion uint64
	BatchSize              uint16
}

// OrganizationArchiveRevocation is one bounded batch of an organization's key
// retirement. ExpectedCheckpointVersion starts at zero for each credential
// epoch and is the previous result's CheckpointVersion afterwards.
type OrganizationArchiveRevocation struct {
	CommandID                 identity.CommandID
	TenantID                  identity.TenantID
	OrganizationID            apikey.OrganizationID
	ExpectedCheckpointVersion uint64
}

func (r OrganizationArchiveRevocation) validate() error {
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil || !scope(string(r.TenantID)) || !scope(string(r.OrganizationID)) || r.ExpectedCheckpointVersion == ^uint64(0) {
		return apikey.ErrInvalid
	}
	return nil
}

// OrganizationArchiveState is a batch result's progress.
type OrganizationArchiveState uint8

const (
	OrganizationArchiveUnspecified OrganizationArchiveState = iota
	// OrganizationArchivePending means more keys may remain: run the next
	// batch with the returned CheckpointVersion.
	OrganizationArchivePending
	// OrganizationArchiveComplete means every key issued before the observed
	// credential epoch is revoked.
	OrganizationArchiveComplete
	// OrganizationArchiveOutcomeUnknown means the commit cannot be proven;
	// retry the same command.
	OrganizationArchiveOutcomeUnknown
)

// OrganizationArchiveResult is one committed batch, replayed exactly by a
// retry of the same command. Revoked counts this batch's newly revoked keys.
type OrganizationArchiveResult struct {
	Receipt           identity.CommandResult
	State             OrganizationArchiveState
	CheckpointVersion uint64
	CredentialVersion uint64
	Revoked           uint64
}

// OrganizationArchiveRevoker durably revokes the keys of an organization whose
// credential epoch advanced past them. Archive and deletion advance that epoch
// and restore never rewinds it, so those keys already deny verification; this
// writes their terminal tombstones. It runs in any lifecycle state, because a
// key from an older epoch is unusable for good.
type OrganizationArchiveRevoker struct {
	primary *Service
	epochs  *credentialauthority.Repository
	config  OrganizationArchiveConfig
}

// NewOrganizationArchiveRevoker borrows the native key owner and the
// organization's credential-epoch reader. It performs no I/O.
func NewOrganizationArchiveRevoker(primary *Service, epochs *credentialauthority.Repository, c OrganizationArchiveConfig) (*OrganizationArchiveRevoker, error) {
	if primary == nil || primary.pool == nil || primary.config == nil || primary.pool.Raw() == nil || epochs == nil || !scope(string(c.TenantID)) || !scope(string(c.ActorID)) || !scope(c.ActorPolicyNamespace) || c.ActorPolicyNamespace == primary.config().Profile.PolicyNamespace || c.RetentionPolicyVersion == 0 || c.BatchSize < 1 || c.BatchSize > 8 {
		return nil, apikey.ErrInvalid
	}
	return &OrganizationArchiveRevoker{primary: primary, epochs: epochs, config: c}, nil
}

func (OrganizationArchiveConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey/postgres.OrganizationArchiveConfig(redacted)")
}
func (*OrganizationArchiveRevoker) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey/postgres.OrganizationArchiveRevoker(redacted)")
}

func (s *OrganizationArchiveRevoker) actorScope() authority.AuthorityScope {
	return authority.AuthorityScope{TenantID: authorization.TenantID(s.config.TenantID), PolicyNamespace: s.config.ActorPolicyNamespace, SubjectID: authorization.SubjectID(s.config.ActorID)}
}

func (s *OrganizationArchiveRevoker) caller(r OrganizationArchiveRevocation) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(s.primary.config().PolicyVersion), CorrelationID: string(r.CommandID), Request: authorization.Request{Tenant: authorization.TenantID(r.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(s.config.ActorID)}, Action: authorization.Action(organizationArchiveOperation().OperationID), Resource: authorization.Resource{Type: "organization", ID: authorization.ResourceID(r.OrganizationID)}}}
}

// RevokeArchivedKeys executes one bounded batch through the original
// coordinator journal. An exact retry returns the original batch result. The
// caller authorization, actor epoch and credential epoch are rechecked in the
// Work; no key is revoked twice and no current-epoch key is touched.
//
// identity.ConflictError means ExpectedCheckpointVersion is not the stored
// checkpoint of the organization's current credential epoch: another batch
// advanced it, or the epoch itself advanced (restore and archive again), whose
// checkpoint starts at 0. It is also returned once the epoch's checkpoint is
// complete. Re-observe the current epoch and its checkpoint (0
// when none is stored) and continue from there under a new CommandID; never
// retry the conflicting checkpoint.
func (s *OrganizationArchiveRevoker) RevokeArchivedKeys(ctx context.Context, r OrganizationArchiveRevocation) (OrganizationArchiveResult, error) {
	var zero OrganizationArchiveResult
	if s == nil || ctx == nil || r.validate() != nil || r.TenantID != s.config.TenantID {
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
	epoch, err := s.epochs.ObserveCredentialEpoch(call, r.TenantID, organization.ID(r.OrganizationID))
	if err != nil {
		return zero, apikey.ErrDenied
	}
	p := &organizationArchivePhase{owner: s, request: r, actorVersion: current.Version, epoch: epoch}
	op := organizationArchiveOperation()
	p.binding = identity.CommandBinding{CommandID: r.CommandID, TenantID: r.TenantID, AnonymousFlowID: string(r.CommandID), ActorID: s.config.ActorID, ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, RecordID: string(r.OrganizationID), SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.primary.config().PolicyID, PolicyVersion: s.primary.config().PolicyVersion, CorrelationID: string(r.CommandID)}
	// The batch intent omits the observed epoch: a retry after the epoch moved
	// replays the original batch, and the Work fences the current epoch.
	wire, err := json.Marshal(struct {
		Request   OrganizationArchiveRevocation
		Actor     string
		Namespace string
		BatchSize uint16
		Retention uint64
	}{r, string(s.config.ActorID), s.config.ActorPolicyNamespace, s.config.BatchSize, s.config.RetentionPolicyVersion})
	if err != nil {
		return zero, apikey.ErrInvalid
	}
	digest := sha256.Sum256(wire)
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op, Fields: []identity.FeatureField{{Name: "apikey.organization-archive.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}}})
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
		return OrganizationArchiveResult{State: OrganizationArchiveOutcomeUnknown}, ErrOrganizationArchiveOutcomeUnknown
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

// retireOrganizationKey tombstones one organization-owned key issued before
// the given credential epoch. A revoked or current-epoch key is unchanged.
func retireOrganizationKey(before apikey.Record, c apikey.Configuration, tenant identity.TenantID, org apikey.OrganizationID, epoch uint64) (apikey.Record, bool, error) {
	o := before.Owner.Spec()
	if before.Validate(c) != nil || o.Kind != apikey.OwnerOrganization || o.TenantID != tenant || o.OrganizationID != org || o.UserID != "" {
		return apikey.Record{}, false, apikey.ErrDenied
	}
	if before.Status == apikey.KeyRevoked || o.Version >= epoch {
		return before, false, nil
	}
	if before.Version == ^uint64(0) || before.AuthorityVersion == ^uint64(0) || before.RootVersion == ^uint64(0) {
		return apikey.Record{}, false, apikey.ErrDenied
	}
	after := before
	after.Version++
	after.AuthorityVersion++
	after.RootVersion++
	after.Status, after.Grant = apikey.KeyRevoked, []string{}
	if after.Validate(c) != nil {
		return apikey.Record{}, false, apikey.ErrInvalid
	}
	return after, true, nil
}
