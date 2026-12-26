package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const phoneAnonymizationConsumer = "identity/phone"

// ErrPhoneLifecycleCheckpointAbsent proves neither absent phones nor completion.
var ErrPhoneLifecycleCheckpointAbsent = errors.New("identity/postgres: phone lifecycle checkpoint absent")

// ErrPhoneLifecycleFactorPending refuses erasure while another owner, such as
// an SMS MFA factor, still references a phone identifier. Nothing was written.
// The identity/mfa owner must erase its factor references first; retry the
// exact original command after that.
var ErrPhoneLifecycleFactorPending = errors.New("identity/postgres: phone identifier still referenced by an MFA factor")

// ErrPhoneLifecycleCheckpointOutcomeUnknown requires original-command
// reconciliation with the exact same command.
var ErrPhoneLifecycleCheckpointOutcomeUnknown = errors.New("identity/postgres: phone lifecycle checkpoint outcome unknown")

// PhoneLifecycleConfig selects the native identity/phone anonymization owner.
// Identifier keys and cooldown are the existing directory reuse policy; the
// retired verification history is bounded by the same cooldown. Evidence keys
// sign this owner's checkpoint; retain their versions while checkpoints stay
// readable.
//
// Ordering: identity/mfa erases first. An SMS factor references its phone
// identifier, so while one remains this owner refuses with
// ErrPhoneLifecycleFactorPending and writes nothing.
//
// The retired verification history is pseudonymized, not anonymized, until
// PurgeExpiredPhoneVerificationHistory deletes it: anyone holding the retained
// identifier key, the user ID and the identifier ID can recompute a digest
// until then. Keep the purge scheduled.
type PhoneLifecycleConfig struct {
	MaximumDuration           time.Duration
	ConsumerContract          StatusConsumerContract
	RetentionPolicyVersion    uint64
	CurrentKeyVersion         uint32
	RetainedKeys              map[uint32][32]byte
	ReuseCooldown             time.Duration
	CurrentEvidenceKeyVersion uint32
	RetainedEvidenceKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// PhoneLifecycleCommand binds the original admitted anonymization command.
// SnapshotID is the original cascade ID and ExpectedVersion its frozen
// post-admission user version. It grants no permission to read or erase.
type PhoneLifecycleCommand struct {
	TenantID        identity.TenantID
	SubjectID       identity.UserID
	SnapshotID      identity.CascadeID
	Generation      uint64
	CommandID       identity.CommandID
	ExpectedVersion uint64
	PrivacyEpoch    uint64
}

// PhoneLifecycleOutcome is this owner's result, not account closure.
type PhoneLifecycleOutcome string

const (
	// PhoneLifecycleApplied retired phones or reduced verification history.
	PhoneLifecycleApplied PhoneLifecycleOutcome = "applied"
	// PhoneLifecycleNotApplicable is proved absence of any phone state.
	PhoneLifecycleNotApplicable PhoneLifecycleOutcome = "not-applicable"
	// PhoneLifecyclePending is a held admission; nothing was written.
	PhoneLifecyclePending PhoneLifecycleOutcome = "pending"
	// PhoneLifecycleOutcomeUnknown requires exact-command reconciliation.
	PhoneLifecycleOutcomeUnknown PhoneLifecycleOutcome = "unknown"
)

// PhoneLifecycleResult binds the retired-set digest and terminal outcome to the
// original command. The acknowledgement exists only after the retirement,
// tracking deletion, history reduction and checkpoint committed together.
type PhoneLifecycleResult struct {
	Command         PhoneLifecycleCommand
	Outcome         PhoneLifecycleOutcome
	Held            bool
	ContentDigest   [32]byte
	RetiredCount    uint32
	HistoryCount    uint32
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// PhoneLifecycleContributor borrows a primary pool, owns no goroutine and
// atomically commits the native phone erasure with its sole checkpoint.
type PhoneLifecycleContributor struct {
	pool      *database.Pool
	config    PhoneLifecycleConfig
	selection UserAnonymizeConsumerSelection
	policy    identifierMutationPolicy
	evidence  map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// Format hides keys and policy.
func (*PhoneLifecycleContributor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PhoneLifecycleContributor(redacted)"))
}

// Format hides keys.
func (PhoneLifecycleConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PhoneLifecycleConfig(redacted)"))
}

// MarshalJSON rejects implicit key export.
func (PhoneLifecycleConfig) MarshalJSON() ([]byte, error) { return nil, invalidPhoneAnonymization() }

// MarshalText rejects implicit key export.
func (PhoneLifecycleConfig) MarshalText() ([]byte, error) { return nil, invalidPhoneAnonymization() }

func invalidPhoneAnonymization() error {
	return identity.InvalidInputError{Field: "phone_anonymization"}
}

// NewPhoneLifecycleContributor copies immutable policy and keys without I/O.
// The caller retains ownership of pool.
func NewPhoneLifecycleContributor(pool *database.Pool, c PhoneLifecycleConfig) (*PhoneLifecycleContributor, error) {
	if pool == nil || pool.Raw() == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second ||
		c.ConsumerContract.Version == 0 || c.ConsumerContract.Fingerprint == ([32]byte{}) || c.RetentionPolicyVersion == 0 ||
		len(c.RetainedKeys) > 16 || c.CurrentEvidenceKeyVersion == 0 || len(c.RetainedEvidenceKeys) == 0 || len(c.RetainedEvidenceKeys) > 64 {
		return nil, invalidPhoneAnonymization()
	}
	p := identifierMutationPolicy{currentKeyVersion: c.CurrentKeyVersion, keys: make(map[uint32][32]byte, len(c.RetainedKeys)), reuseCooldown: c.ReuseCooldown}
	for v, k := range c.RetainedKeys {
		p.keys[v] = k
	}
	if !p.valid() {
		return nil, invalidPhoneAnonymization()
	}
	evidence := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(c.RetainedEvidenceKeys))
	for v, k := range c.RetainedEvidenceKeys {
		evidence[v] = k
	}
	if _, ok := evidence[c.CurrentEvidenceKeyVersion]; !ok {
		return nil, invalidPhoneAnonymization()
	}
	c.RetainedKeys, c.RetainedEvidenceKeys = nil, nil
	return &PhoneLifecycleContributor{pool: pool, config: c, policy: p, evidence: evidence,
		selection: UserAnonymizeConsumerSelection{ID: phoneAnonymizationConsumer, Contract: c.ConsumerContract, RetentionPolicyVersion: c.RetentionPolicyVersion}}, nil
}

func (c PhoneLifecycleCommand) valid() bool {
	user := identity.User{TenantID: c.TenantID, ID: c.SubjectID, Status: identity.StatusActive, Version: 1}
	_, cascade := identity.ParseCascadeID(string(c.SnapshotID))
	_, command := identity.ParseCommandID(string(c.CommandID))
	return user.Validate(c.TenantID) == nil && cascade == nil && command == nil && c.Generation != 0 && c.ExpectedVersion != 0 && c.PrivacyEpoch != 0
}

// ContributeLifecycle consumes only the exact original admitted command. Holds
// return pending without writes. An exact retry returns the retained
// checkpoint before observing the now-empty directory.
func (p *PhoneLifecycleContributor) ContributeLifecycle(ctx context.Context, c PhoneLifecycleCommand) (PhoneLifecycleResult, error) {
	var zero PhoneLifecycleResult
	if p == nil || p.pool == nil || ctx == nil || !c.valid() {
		return zero, invalidPhoneAnonymization()
	}
	call, cancel := context.WithTimeout(ctx, p.config.MaximumDuration)
	defer cancel()
	tx, err := p.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readFailure(call, err)
	}
	defer func() {
		//glippy:ignore context/no-background -- bounded rollback must release this owned transaction after caller cancellation
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	scope := UserAnonymizeCascadeScope{TenantID: c.TenantID, UserID: c.SubjectID, CascadeID: c.SnapshotID, Generation: c.Generation}
	admission, err := LockUserAnonymizeConsumerAdmission(call, tx, scope, p.selection)
	if err != nil {
		return zero, err
	}
	if err := RequireUserAnonymizeOwnerStorage(call, tx, UserAnonymizePhoneStorageShape()); err != nil {
		return zero, err
	}
	if admission.CommandID != c.CommandID || admission.UserVersion != c.ExpectedVersion || admission.PrivacyEpoch != c.PrivacyEpoch {
		return zero, identity.ConflictError{}
	}
	// A checkpoint recorded before a later hold stays the original result:
	// read it first, and report pending only when none exists yet.
	prior, err := p.read(call, tx, scope)
	if err == nil {
		if prior.command != c.CommandID || prior.userVersion != c.ExpectedVersion || prior.privacyEpoch != c.PrivacyEpoch || prior.ack.Record().EventID != admission.EventID {
			return zero, identity.ConflictError{}
		}
		return prior.result(c), nil
	}
	if !errors.Is(err, ErrPhoneLifecycleCheckpointAbsent) {
		return zero, err
	}
	if admission.Held {
		return PhoneLifecycleResult{Command: c, Outcome: PhoneLifecyclePending, Held: true}, nil
	}
	effect, err := p.retire(call, tx, scope, c.CommandID)
	if err != nil {
		return zero, err
	}
	outcome := PhoneLifecycleApplied
	if effect.retired == 0 && effect.history == 0 && !effect.tracked {
		outcome = PhoneLifecycleNotApplicable
	}
	key := p.evidence[p.config.CurrentEvidenceKeyVersion]
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: c.SnapshotID, Generation: c.Generation, ConsumerID: phoneAnonymizationConsumer,
		ContractVersion: p.config.ConsumerContract.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementStatus(outcome), OccurredAtMicroseconds: effect.occurred.UnixMicro()}, key)
	if err != nil || ack.Record().EvidenceKeyVersion != p.config.CurrentEvidenceKeyVersion {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	fingerprint := p.config.ConsumerContract.Fingerprint
	if _, err := tx.Exec(call, `INSERT INTO identity.phone_lifecycle_checkpoints
 (tenant_id,subject_id,snapshot_id,generation,command_id,user_version,privacy_epoch,policy_version,contributor_version,contract_fingerprint,content_digest,retired_count,history_count,tracking_deleted,outcome,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6::text::numeric,$7::text::numeric,$8::text::numeric,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		string(c.TenantID), string(c.SubjectID), string(c.SnapshotID), strconv.FormatUint(c.Generation, 10), string(c.CommandID), strconv.FormatUint(c.ExpectedVersion, 10),
		strconv.FormatUint(c.PrivacyEpoch, 10), strconv.FormatUint(p.config.RetentionPolicyVersion, 10), int64(p.config.ConsumerContract.Version), fingerprint[:], effect.content[:],
		int64(effect.retired), int64(effect.history), effect.tracked, string(outcome), effect.occurred, int64(p.config.CurrentEvidenceKeyVersion), wire); err != nil {
		return zero, readFailure(call, err)
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return PhoneLifecycleResult{Command: c, Outcome: PhoneLifecycleOutcomeUnknown}, ErrPhoneLifecycleCheckpointOutcomeUnknown
	}
	return PhoneLifecycleResult{Command: c, Outcome: outcome, ContentDigest: effect.content, RetiredCount: effect.retired, HistoryCount: effect.history, Acknowledgement: ack}, nil
}

// ReadUserAnonymizePhoneCompletion authenticates the retained phone checkpoint
// for the exact original scope inside the caller's transaction. The trusted
// identity owner must hold the original pending admission lock on the same
// primary and own the transaction; this method never begins, commits, rolls
// back or retains it, erases nothing and signs nothing. The earlier caller
// deadline or MaximumDuration bounds the read. The identity owner alone
// compares the acknowledgement with the original admission and event.
func (p *PhoneLifecycleContributor) ReadUserAnonymizePhoneCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if p == nil || p.pool == nil || nilQueryDependency(tx) || !validSessionApplicationScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, invalidPhoneAnonymization()
	}
	call, cancel := context.WithTimeout(ctx, p.config.MaximumDuration)
	defer cancel()
	if err := RequireUserAnonymizeOwnerStorage(call, tx, UserAnonymizePhoneStorageShape()); err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	stored, err := p.read(call, tx, scope)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, phoneCompletionPending(err)
	}
	return stored.ack, nil
}

// phoneCompletionPending marks an absent phone checkpoint as the retryable
// ErrUserAnonymizeCompletionPending class, keeping
// ErrPhoneLifecycleCheckpointAbsent in the chain. Other errors pass unchanged.
func phoneCompletionPending(err error) error {
	if errors.Is(err, ErrPhoneLifecycleCheckpointAbsent) {
		return fmt.Errorf("%w: %w", ErrUserAnonymizeCompletionPending, err)
	}
	return err
}

// PurgeExpiredPhoneVerificationHistory deletes at most limit retired
// verification-history rows whose retention ended, in one bounded statement.
// Until it runs, expired rows remain pseudonymous evidence; schedule it.
// It returns the number deleted; zero means none were due.
func (p *PhoneLifecycleContributor) PurgeExpiredPhoneVerificationHistory(ctx context.Context, tenant identity.TenantID, limit int) (int, error) {
	if p == nil || p.pool == nil || ctx == nil || limit < 1 || limit > 1000 || (identity.User{TenantID: tenant, ID: "structural", Status: identity.StatusActive, Version: 1}).Validate(tenant) != nil {
		return 0, invalidPhoneAnonymization()
	}
	call, cancel := context.WithTimeout(ctx, p.config.MaximumDuration)
	defer cancel()
	tx, err := p.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return 0, readFailure(call, err)
	}
	defer func() {
		//glippy:ignore context/no-background -- bounded rollback must release this owned transaction after caller cancellation
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	if err := RequireUserAnonymizeOwnerStorage(call, tx, UserAnonymizePhoneStorageShape()); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(call, `DELETE FROM identity.phone_verification_history_retired WHERE ctid IN (
 SELECT ctid FROM identity.phone_verification_history_retired WHERE tenant_id=$1 AND retain_until<=pg_catalog.clock_timestamp() LIMIT $2)`, string(tenant), limit)
	if err != nil {
		return 0, readFailure(call, err)
	}
	if err := tx.Commit(call); err != nil {
		return 0, readFailure(call, err)
	}
	return int(tag.RowsAffected()), nil
}

type storedPhoneCheckpoint struct {
	command      identity.CommandID
	userVersion  uint64
	privacyEpoch uint64
	content      [32]byte
	retired      uint32
	history      uint32
	outcome      PhoneLifecycleOutcome
	ack          identity.LifecycleAcknowledgementV1
}

func (s storedPhoneCheckpoint) result(c PhoneLifecycleCommand) PhoneLifecycleResult {
	return PhoneLifecycleResult{Command: c, Outcome: s.outcome, ContentDigest: s.content, RetiredCount: s.retired, HistoryCount: s.history, Acknowledgement: s.ack}
}

func (p *PhoneLifecycleContributor) read(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (storedPhoneCheckpoint, error) {
	var zero storedPhoneCheckpoint
	var command, version, epoch, policy, outcome string
	var contributor, keyVersion, retired, history int64
	var tracked bool
	var fingerprint, digest, wire []byte
	var occurred time.Time
	err := tx.QueryRow(ctx, `SELECT command_id,user_version::text,privacy_epoch::text,policy_version::text,contributor_version,contract_fingerprint,content_digest,retired_count,history_count,tracking_deleted,outcome,occurred_at,key_version,acknowledgement
 FROM identity.phone_lifecycle_checkpoints WHERE tenant_id=$1 AND subject_id=$2 AND snapshot_id=$3 AND generation=$4::text::numeric`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(
		&command, &version, &epoch, &policy, &contributor, &fingerprint, &digest, &retired, &history, &tracked, &outcome, &occurred, &keyVersion, &wire)
	if ctx.Err() != nil {
		return zero, readFailure(ctx, ctx.Err())
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrPhoneLifecycleCheckpointAbsent
	}
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	contract := p.config.ConsumerContract
	if policy != strconv.FormatUint(p.config.RetentionPolicyVersion, 10) || contributor != int64(contract.Version) || subtle.ConstantTimeCompare(fingerprint, contract.Fingerprint[:]) != 1 ||
		len(digest) != 32 || retired < 0 || retired > 128 || history < 0 || history > 1024 || keyVersion < 1 || keyVersion > math.MaxUint32 {
		return zero, identity.ConflictError{}
	}
	key, ok := p.evidence[uint32(keyVersion)]
	if !ok {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	expected := PhoneLifecycleApplied
	if retired == 0 && history == 0 && !tracked {
		expected = PhoneLifecycleNotApplicable
	}
	r := ack.Record()
	if outcome != string(expected) || r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != phoneAnonymizationConsumer || r.ContractVersion != contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.CheckpointVersion != 1 || r.MutationVersion != 1 ||
		string(r.Status) != outcome || r.OccurredAtMicroseconds != occurred.UnixMicro() || r.EvidenceKeyVersion != uint32(keyVersion) {
		return zero, identity.UnavailableError{}
	}
	cid, cidErr := identity.ParseCommandID(command)
	userVersion, versionErr := strconv.ParseUint(version, 10, 64)
	privacy, epochErr := strconv.ParseUint(epoch, 10, 64)
	if cidErr != nil || versionErr != nil || epochErr != nil {
		return zero, identity.UnavailableError{}
	}
	out := storedPhoneCheckpoint{command: cid, userVersion: userVersion, privacyEpoch: privacy, retired: uint32(retired), history: uint32(history), outcome: expected, ack: ack}
	copy(out.content[:], digest)
	return out, nil
}

type phoneRetiredEntry struct {
	IdentifierID        string   `json:"identifier_id"`
	RecordVersion       uint64   `json:"record_version"`
	VerificationVersion uint64   `json:"verification_version"`
	ValueDigest         [32]byte `json:"value_digest"`
}

type phoneRetirementEffect struct {
	retired, history uint32
	tracked          bool
	content          [32]byte
	occurred         time.Time
}

// retire retires the exact phone set, deletes the tracking row and moves the
// verification history into the digest-only retained table. Only this user's
// phone rows change; the caller holds the admission lock and owns commit.
func (p *PhoneLifecycleContributor) retire(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, command identity.CommandID) (phoneRetirementEffect, error) {
	var zero phoneRetirementEffect
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, readFailure(ctx, err)
	}
	until := now.Add(p.policy.reuseCooldown)
	if !postgresExactTime(now) || !postgresExactTime(until) {
		return zero, identity.UnavailableError{}
	}
	key := p.policy.keys[p.policy.currentKeyVersion]
	rows, err := tx.Query(ctx, `SELECT identifier_id,canonical_value,version::text,verification_version::text
 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='phone' ORDER BY identifier_id LIMIT 129 FOR UPDATE`, string(scope.TenantID), string(scope.UserID))
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	entries := make([]phoneRetiredEntry, 0)
	for rows.Next() {
		if len(entries) == 128 {
			rows.Close()
			return zero, identity.UnavailableError{}
		}
		var e phoneRetiredEntry
		var canonical, record, verification string
		if err := rows.Scan(&e.IdentifierID, &canonical, &record, &verification); err != nil {
			rows.Close()
			return zero, readFailure(ctx, err)
		}
		e.RecordVersion, err = strconv.ParseUint(record, 10, 64)
		if err != nil {
			rows.Close()
			return zero, identity.UnavailableError{}
		}
		e.VerificationVersion, err = strconv.ParseUint(verification, 10, 64)
		if err != nil || e.RecordVersion == 0 || e.VerificationVersion == 0 || len(canonical) == 0 || len(canonical) > 64 {
			rows.Close()
			return zero, identity.UnavailableError{}
		}
		e.ValueDigest = identifierReuseDigest(key, scope.TenantID, identity.IdentifierPhone, canonical)
		entries = append(entries, e)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	for _, e := range entries {
		tag, err := tx.Exec(ctx, `INSERT INTO identity.identifier_retirements(tenant_id,user_id,identifier_id,kind,record_version,verification_version,removed,command_id,key_version,value_digest,retired_at,reuse_until)
 VALUES($1,$2,$3,'phone',$4::text::numeric,$5::text::numeric,true,$6,$7,$8,$9,$10)`, string(scope.TenantID), string(scope.UserID), e.IdentifierID, strconv.FormatUint(e.RecordVersion, 10),
			strconv.FormatUint(e.VerificationVersion, 10), string(command), p.policy.currentKeyVersion, e.ValueDigest[:], now, until)
		if err != nil {
			return zero, readFailure(ctx, err)
		}
		if tag.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
		tag, err = tx.Exec(ctx, `DELETE FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3 AND kind='phone' AND version=$4::text::numeric AND verification_version=$5::text::numeric`,
			string(scope.TenantID), string(scope.UserID), e.IdentifierID, strconv.FormatUint(e.RecordVersion, 10), strconv.FormatUint(e.VerificationVersion, 10))
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23503" && ctx.Err() == nil {
			return zero, ErrPhoneLifecycleFactorPending
		}
		if err != nil {
			return zero, readFailure(ctx, err)
		}
		if tag.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
	}
	history, tracked, err := p.reduceHistory(ctx, tx, scope, key, now, until)
	if err != nil {
		return zero, err
	}
	content, err := json.Marshal(struct {
		Retired []phoneRetiredEntry `json:"retired"`
		History uint32              `json:"history"`
		Tracked bool                `json:"tracked"`
	}{entries, history, tracked})
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	return phoneRetirementEffect{retired: uint32(len(entries)), history: history, tracked: tracked, content: sha256.Sum256(content), occurred: now}, nil
}

// reduceHistory moves every verification-history row of this user into the
// digest-only retained table, then deletes the originals and the tracking row.
func (p *PhoneLifecycleContributor) reduceHistory(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, key [32]byte, now, until time.Time) (uint32, bool, error) {
	rows, err := tx.Query(ctx, `SELECT identifier_id,command_id,identifier_version::text,verification_version::text,state,removed,recorded_at,verified_at
 FROM identity.phone_verification_history WHERE tenant_id=$1 AND user_id=$2 ORDER BY identifier_id,identifier_version LIMIT 1025 FOR UPDATE`, string(scope.TenantID), string(scope.UserID))
	if err != nil {
		return 0, false, readFailure(ctx, err)
	}
	type row struct {
		identifier, command, identifierVersion, verificationVersion string
		state                                                       int16
		removed                                                     bool
		recorded                                                    time.Time
		verified                                                    *time.Time
	}
	var history []row
	for rows.Next() {
		if len(history) == 1024 {
			rows.Close()
			return 0, false, identity.UnavailableError{}
		}
		var r row
		if err := rows.Scan(&r.identifier, &r.command, &r.identifierVersion, &r.verificationVersion, &r.state, &r.removed, &r.recorded, &r.verified); err != nil {
			rows.Close()
			return 0, false, readFailure(ctx, err)
		}
		history = append(history, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, false, readFailure(ctx, err)
	}
	for _, r := range history {
		identifierDigest := phoneHistoryDigest(key, scope.TenantID, "identifier", string(scope.UserID), r.identifier)
		commandDigest := phoneHistoryDigest(key, scope.TenantID, "command", r.command)
		tag, err := tx.Exec(ctx, `INSERT INTO identity.phone_verification_history_retired
 (tenant_id,key_version,identifier_digest,command_digest,identifier_version,verification_version,state,removed,recorded_at,verified_at,retired_at,retain_until)
 VALUES($1,$2,$3,$4,$5::text::numeric,$6::text::numeric,$7,$8,$9,$10,$11,$12)`, string(scope.TenantID), int64(p.policy.currentKeyVersion), identifierDigest[:], commandDigest[:],
			r.identifierVersion, r.verificationVersion, r.state, r.removed, r.recorded, r.verified, now, until)
		if err != nil {
			return 0, false, readFailure(ctx, err)
		}
		if tag.RowsAffected() != 1 {
			return 0, false, identity.ConflictError{}
		}
	}
	tag, err := tx.Exec(ctx, `DELETE FROM identity.phone_verification_history WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID))
	if err != nil {
		return 0, false, readFailure(ctx, err)
	}
	if tag.RowsAffected() != int64(len(history)) {
		return 0, false, identity.ConflictError{}
	}
	tracking, err := tx.Exec(ctx, `DELETE FROM identity.phone_verification_tracking WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID))
	if err != nil {
		return 0, false, readFailure(ctx, err)
	}
	return uint32(len(history)), tracking.RowsAffected() == 1, nil
}

// phoneHistoryDigest keys one retired history field under the identifier
// reuse key, so neither the user nor the raw identifier is stored. Identifier
// IDs are unique per user, so the identifier digest also binds the user ID.
func phoneHistoryDigest(key [32]byte, tenant identity.TenantID, field string, values ...string) [32]byte {
	h := hmac.New(sha256.New, key[:])
	_, _ = h.Write([]byte("identity-phone-verification-retired-v1\x00"))
	for _, part := range append([]string{string(tenant), field}, values...) {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(part)))
		_, _ = h.Write(length[:])
		_, _ = h.Write([]byte(part))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
