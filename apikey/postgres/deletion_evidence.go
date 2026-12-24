package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/jackc/pgx/v5"
)

type deletionRequest apikey.DeletionKeyCommand

func deletionWire(r apikey.DeletionKeyCommand) deletionRequest { return deletionRequest(r) }
func decimal(v uint64) string                                  { return strconv.FormatUint(v, 10) }

type deletionChange struct {
	ConfigurationID             string
	KeyID                       apikey.KeyID
	BeforeVersion, AfterVersion uint64
	BeforeDigest, AfterDigest   [32]byte
}
type deletionCore struct {
	Schema                      uint16
	Request                     deletionRequest
	ActorID                     identity.ActorID
	Contract                    kernel.StatusConsumerContract
	RetentionPolicyVersion      uint64
	EventID                     string
	Version, Processed, Revoked uint64
	CursorConfiguration         string
	CursorKey                   apikey.KeyID
	PriorDigest                 [32]byte
	Changes                     []deletionChange
	Complete                    bool
	OccurredAtMicroseconds      int64
}
type deletionPayload struct {
	Core       deletionCore
	Evidence   []byte
	KeyVersion uint32
}
type deletionEffect struct {
	deletionPayload
	Wire []byte
}

func (s *DeletionContributor) effectContext(r apikey.DeletionKeyCommand, event string) (envelope.Context, error) {
	r.CommandID = ""
	r.ExpectedCheckpointVersion = 0
	wire, err := json.Marshal(struct {
		Request   deletionRequest
		Actor     identity.ActorID
		Contract  kernel.StatusConsumerContract
		Retention uint64
		Event     string
	}{deletionWire(r), s.config.ActorID, s.config.ConsumerContract, s.config.RetentionPolicyVersion, event})
	if err != nil {
		return envelope.Context{}, apikey.ErrInvalid
	}
	digest := sha256.Sum256(wire)
	return envelope.NewContext(map[string]string{"profile": "api-key-deletion-checkpoint-v1", "scope": hex.EncodeToString(digest[:])})
}

func (s *DeletionContributor) sealEffect(ctx context.Context, core deletionCore, now time.Time) (deletionEffect, error) {
	core.OccurredAtMicroseconds = now.UnixMicro()
	spec := identity.LifecycleAcknowledgementSpecV1{CascadeID: core.Request.CascadeID, Generation: core.Request.Generation, ConsumerID: "identity/apikey", ContractVersion: s.config.ConsumerContract.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: core.EventID, EventSchemaMajor: 1, CheckpointVersion: core.Version, MutationVersion: core.Version, OccurredAtMicroseconds: now.UnixMicro(), Status: identity.LifecycleAcknowledgementApplied}
	if !core.Complete {
		spec.Status = identity.LifecycleAcknowledgementPending
		spec.LimitationCode = identity.LifecycleLimitationVersionGap
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(spec, s.config.RetainedEvidenceKeys[s.config.CurrentEvidenceKeyVersion])
	if err != nil {
		return deletionEffect{}, err
	}
	evidence, err := ack.MarshalBinary()
	if err != nil {
		return deletionEffect{}, err
	}
	payload := deletionPayload{Core: core, Evidence: evidence, KeyVersion: s.config.CurrentEvidenceKeyVersion}
	plain, err := json.Marshal(payload)
	if err != nil {
		return deletionEffect{}, err
	}
	defer clear(plain)
	aad, err := s.effectContext(apikey.DeletionKeyCommand(core.Request), core.EventID)
	if err != nil {
		return deletionEffect{}, err
	}
	wire, err := s.primary.seal(ctx, aad, plain)
	if err != nil {
		return deletionEffect{}, err
	}
	return deletionEffect{deletionPayload: payload, Wire: wire}, nil
}

func sameDeletionSubject(a, b deletionRequest) bool {
	return a.TenantID == b.TenantID && a.UserID == b.UserID && a.CascadeID == b.CascadeID && a.Generation == b.Generation && a.OriginalCommandID == b.OriginalCommandID && a.UserVersion == b.UserVersion && a.AuthorityVersion == b.AuthorityVersion && a.PrivacyEpoch == b.PrivacyEpoch
}

func (s *DeletionContributor) authenticateEffect(effect deletionEffect, request apikey.DeletionKeyCommand, event string) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	c := effect.Core
	if c.Schema != 1 || !sameDeletionSubject(c.Request, deletionWire(request)) || c.ActorID != s.config.ActorID || c.Contract != s.config.ConsumerContract || c.RetentionPolicyVersion != s.config.RetentionPolicyVersion || c.EventID != event || c.Version == 0 || c.Version != c.Request.ExpectedCheckpointVersion+1 || apikey.DeletionKeyCommand(c.Request).Validate() != nil || c.Revoked > c.Processed || c.Changes == nil || len(c.Changes) > 8 || c.CursorConfiguration == "" && c.CursorKey != "" || c.CursorConfiguration != "" && c.CursorKey == "" {
		return zero, identity.ConflictError{}
	}
	key, retained := s.config.RetainedEvidenceKeys[effect.KeyVersion]
	if !retained {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(effect.Evidence, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	status := identity.LifecycleAcknowledgementPending
	if c.Complete {
		status = identity.LifecycleAcknowledgementApplied
	}
	if r.CascadeID != request.CascadeID || r.Generation != request.Generation || r.ConsumerID != "identity/apikey" || r.ContractVersion != s.config.ConsumerContract.Version || r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != event || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 || r.Status != status || r.CheckpointVersion != c.Version || r.MutationVersion != c.Version || r.OccurredAtMicroseconds != c.OccurredAtMicroseconds || r.EvidenceKeyVersion != effect.KeyVersion {
		return zero, identity.ConflictError{}
	}
	return ack, nil
}

// readEffect authenticates original checkpoint and cursor bytes using the
// existing native envelope owner. The acknowledgement alone never authorizes
// trusting arbitrary cursor/record data or skipping unfinished keys.
func (s *DeletionContributor) readEffect(ctx context.Context, wire []byte, r apikey.DeletionKeyCommand, event string) (deletionEffect, error) {
	aad, err := s.effectContext(r, event)
	if err != nil {
		return deletionEffect{}, err
	}
	plain, err := s.primary.open(ctx, aad, wire, maximumCommandEffectBytes)
	if err != nil {
		return deletionEffect{}, identity.UnavailableError{}
	}
	defer clear(plain)
	var payload deletionPayload
	if decodeCanonical(plain, &payload) != nil {
		return deletionEffect{}, identity.UnavailableError{}
	}
	effect := deletionEffect{deletionPayload: payload, Wire: append([]byte(nil), wire...)}
	if _, err := s.authenticateEffect(effect, r, event); err != nil {
		return deletionEffect{}, err
	}
	return effect, nil
}

// ReadDeletionConsumerCompletion authenticates only this same-primary owner's
// already committed full-set checkpoint. It performs no revocation or commit.
// A recorded acknowledgement is returned before the hold is checked: a hold
// blocks a first erasure but never hides a committed one.
func (s *DeletionContributor) ReadDeletionConsumerCompletion(ctx context.Context, tx pgx.Tx, scope kernel.DeletionCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if s == nil || ctx == nil || tx == nil || scope.TenantID != s.config.TenantID {
		return zero, apikey.ErrInvalid
	}
	admission, err := kernel.LockDeletionConsumerAdmission(ctx, tx, scope, s.selection())
	if err != nil {
		return zero, err
	}
	var wire []byte
	err = tx.QueryRow(ctx, `SELECT state FROM identity_api_keys.deletion_checkpoints WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::numeric AND user_id=$4`, string(scope.TenantID), string(scope.CascadeID), decimal(scope.Generation), string(scope.UserID)).Scan(&wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrDeletionCheckpointAbsent
	}
	if err != nil {
		return zero, nativeError(ctx, err)
	}
	r := apikey.DeletionKeyCommand{OriginalCommandID: admission.CommandID, TenantID: scope.TenantID, UserID: scope.UserID, CascadeID: scope.CascadeID, Generation: scope.Generation, UserVersion: admission.UserVersion, AuthorityVersion: admission.AuthorityVersion, PrivacyEpoch: admission.PrivacyEpoch}
	// The child command is authenticated inside the retained payload; it is not
	// supplied as caller authority or replaced during this read-only lookup.
	effect, err := s.readEffect(ctx, wire, r, admission.EventID)
	if err != nil {
		return zero, err
	}
	if !effect.Core.Complete {
		// Only an incomplete checkpoint is pending; a hold changes nothing
		// about that, and a complete one is returned even when held.
		return zero, ErrDeletionCheckpointAbsent
	}
	return s.authenticateEffect(effect, r, admission.EventID)
}
