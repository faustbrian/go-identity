package postgres

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

const (
	userAnonymizationConsumerID      = "identity/apikey"
	userAnonymizationCacheConsumerID = "identity/apikey/valkey"
	maximumUserAnonymizationBatch    = 64
	maximumUserAnonymizationEvidence = 1024
)

// ErrUserAnonymizationOutcomeUnknown means the primary did not confirm a
// commit. Retry the exact scope; every step is idempotent.
var ErrUserAnonymizationOutcomeUnknown = errors.New("apikey/postgres: user anonymization outcome unknown")

// UserAnonymizationConfig is trusted composition input. ConsumerContract and
// CacheConsumerContract are the frozen contracts of identity/apikey and
// identity/apikey/valkey. RetainedKeys holds this consumer's acknowledgement
// evidence keys; keep earlier versions while their acknowledgements are read.
type UserAnonymizationConfig struct {
	ConsumerContract       kernel.StatusConsumerContract
	CacheConsumerContract  kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	BatchSize              uint16
	EvidenceBatchSize      uint16
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

func (UserAnonymizationConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey/postgres.UserAnonymizationConfig(redacted)")
}
func (UserAnonymizationConfig) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }

// UserAnonymization is the identity/apikey and identity/apikey/valkey user
// anonymization consumer. Anonymizing a user revokes every key the user owns
// (status revoked, empty grant), blanks its user-supplied Name and Metadata,
// and removes the user's keys' command evidence, which holds record copies,
// so their retries report ErrRetryHorizonExpired. Legacy import provenance is
// permanent, so its record copy is blanked in place and its source
// fingerprint recomputed; a re-import of the original record under a new
// request key is then a conflict. The legacy source digest is the credential verifier, not derived
// from Name or Metadata, and is unchanged. Organization-owned keys are organization data and stay
// unchanged. It borrows one user-key primary, starts no background work and
// runs each step as one bounded transaction under the kernel admission lock.
// The revocations are recorded by the kernel's anonymization cascade, with its
// audit, and by these signed acknowledgements, not by a coordinator command,
// audit or lifecycle event per key. A key under a configuration this primary
// does not serve makes Scrub fail closed rather than skip it.
type UserAnonymization struct {
	primary   *Service
	config    UserAnonymizationConfig
	selection kernel.UserAnonymizeConsumerSelection
	cache     kernel.UserAnonymizeConsumerSelection
	keys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// NewUserAnonymization validates composition without I/O. The primary must be
// a NewService user-key primary; with a retained revision, its older keys
// decode under their stored revision behind the installed retained row.
// Install UserAnonymizationMigrationSource.
func NewUserAnonymization(primary *Service, c UserAnonymizationConfig) (*UserAnonymization, error) {
	if primary == nil || primary.config == nil || primary.pool == nil || primary.pool.Raw() == nil || primary.organization != nil || primary.organizationID != "" ||
		c.ConsumerContract.Version == 0 || c.ConsumerContract.Fingerprint == ([32]byte{}) || c.CacheConsumerContract.Version == 0 || c.CacheConsumerContract.Fingerprint == ([32]byte{}) ||
		c.RetentionPolicyVersion == 0 || c.BatchSize < 1 || c.BatchSize > maximumUserAnonymizationBatch || c.EvidenceBatchSize < 1 || c.EvidenceBatchSize > maximumUserAnonymizationEvidence || c.CurrentKeyVersion == 0 || len(c.RetainedKeys) == 0 || len(c.RetainedKeys) > 64 {
		return nil, apikey.ErrInvalid
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(c.RetainedKeys))
	for version, key := range c.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, apikey.ErrInvalid
		}
		keys[version] = key
	}
	if _, ok := keys[c.CurrentKeyVersion]; !ok {
		return nil, apikey.ErrInvalid
	}
	c.RetainedKeys = nil
	return &UserAnonymization{primary: primary, config: c, keys: keys,
		selection: kernel.UserAnonymizeConsumerSelection{ID: userAnonymizationConsumerID, Contract: c.ConsumerContract, RetentionPolicyVersion: c.RetentionPolicyVersion},
		cache:     kernel.UserAnonymizeConsumerSelection{ID: userAnonymizationCacheConsumerID, Contract: c.CacheConsumerContract, RetentionPolicyVersion: c.RetentionPolicyVersion}}, nil
}

func (*UserAnonymization) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey/postgres.UserAnonymization(redacted)")
}

// UserAnonymizationCursor is the position after the last key a Scrub page
// finished, in (configuration ID, key ID) order.
type UserAnonymizationCursor struct {
	ConfigurationID string
	KeyID           apikey.KeyID
}

// UserAnonymizationPage reports one Scrub page. Held means a live hold
// stopped the page before any change.
type UserAnonymizationPage struct {
	Next     UserAnonymizationCursor
	Done     bool
	Held     bool
	Scrubbed uint64
	// Evidence counts the command evidence rows this call removed or blanked.
	Evidence int64
}

// UserAnonymizationState describes this consumer only.
type UserAnonymizationState string

const (
	UserAnonymizationHeld      UserAnonymizationState = "held"
	UserAnonymizationRemaining UserAnonymizationState = "remaining"
	UserAnonymizationApplied   UserAnonymizationState = "applied"
)

// UserAnonymizationResult is not authority to terminalize a user.
type UserAnonymizationResult struct {
	State           UserAnonymizationState
	Acknowledgement identity.LifecycleAcknowledgementV1
}

func validUserAnonymizationScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func (s *UserAnonymization) begin(ctx context.Context) (context.Context, pgx.Tx, func(), error) {
	call, cancel := context.WithTimeout(ctx, s.primary.config().MaximumDuration)
	tx, err := s.primary.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		cancel()
		return nil, nil, nil, nativeError(call, err)
	}
	return call, tx, func() {
		//glippy:ignore context/no-background -- Roll back the bounded transaction even after caller cancellation, within its own 3s bound.
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
		cancel()
	}, nil
}

// Scrub runs two bounded transactions. The first anonymizes at most BatchSize
// of the user's own keys after the cursor: it revokes each, blanks Name and
// Metadata and bumps the configuration authority, holding the configuration
// rows only for that. After it commits, the second removes or blanks at most
// EvidenceBatchSize of the user's keys' command evidence rows, without any
// configuration lock. Pass each Next back until Done, which needs both the
// keys and their evidence drained, then call Complete. A hold stops either
// step without changes.
func (s *UserAnonymization) Scrub(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after UserAnonymizationCursor) (UserAnonymizationPage, error) {
	if s == nil || !validUserAnonymizationScope(ctx, scope) || !validAnonymizationCursor(after) {
		return UserAnonymizationPage{}, apikey.ErrInvalid
	}
	page, err := s.scrubKeys(ctx, scope, after)
	if err != nil || page.Held {
		return page, err
	}
	evidence, drained, held, err := s.scrubEvidence(ctx, scope)
	if err != nil {
		return UserAnonymizationPage{}, err
	}
	page.Evidence, page.Held = evidence, held
	page.Done = page.Done && drained && !held
	return page, nil
}

func (s *UserAnonymization) scrubKeys(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after UserAnonymizationCursor) (UserAnonymizationPage, error) {
	call, tx, done, err := s.begin(ctx)
	if err != nil {
		return UserAnonymizationPage{}, err
	}
	defer done()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, s.selection)
	if err != nil {
		return UserAnonymizationPage{}, err
	}
	if admission.Held {
		return UserAnonymizationPage{Next: after, Held: true}, nil
	}
	installed, err := s.lockConfigurations(call, tx, scope.TenantID)
	if err != nil {
		return UserAnonymizationPage{}, err
	}
	rows, err := tx.Query(call, `SELECT configuration_id,key_id,record FROM identity_api_keys.keys WHERE tenant_id=$1 AND user_id=$2 AND (configuration_id,key_id)>($3,$4) ORDER BY configuration_id,key_id LIMIT $5 FOR UPDATE`, string(scope.TenantID), string(scope.UserID), after.ConfigurationID, string(after.KeyID), int64(s.config.BatchSize))
	if err != nil {
		return UserAnonymizationPage{}, nativeError(call, err)
	}
	type entry struct {
		configuration string
		key           string
		wire          []byte
	}
	var entries []entry
	for rows.Next() {
		var e entry
		if err := rows.Scan(&e.configuration, &e.key, &e.wire); err != nil {
			rows.Close()
			return UserAnonymizationPage{}, nativeError(call, err)
		}
		entries = append(entries, e)
	}
	readErr := rows.Err()
	rows.Close()
	if readErr != nil {
		return UserAnonymizationPage{}, nativeError(call, readErr)
	}
	page := UserAnonymizationPage{Next: after, Done: len(entries) < int(s.config.BatchSize)}
	changed := map[string]bool{}
	for _, e := range entries {
		before, config, err := s.primary.storedRecord(e.configuration, e.wire, installed && s.primary.retainsConfiguration(e.configuration))
		if err != nil || string(before.ID) != e.key {
			return UserAnonymizationPage{}, identity.UnavailableError{}
		}
		scrubbed, modified, err := anonymizeUserKey(before, config, scope.TenantID, scope.UserID)
		if err != nil {
			return UserAnonymizationPage{}, err
		}
		if modified {
			wire, err := encodeRecord(scrubbed, config)
			if err != nil {
				return UserAnonymizationPage{}, err
			}
			tag, err := tx.Exec(call, `UPDATE identity_api_keys.keys SET record=$4 WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3 AND user_id=$5 AND record=$6`, string(scope.TenantID), e.configuration, e.key, wire, string(scope.UserID), e.wire)
			if err != nil {
				return UserAnonymizationPage{}, nativeError(call, err)
			}
			if tag.RowsAffected() != 1 {
				return UserAnonymizationPage{}, identity.ConflictError{}
			}
			changed[e.configuration] = true
			page.Scrubbed++
		}
		page.Next = UserAnonymizationCursor{ConfigurationID: e.configuration, KeyID: apikey.KeyID(e.key)}
	}
	configurations := make([]string, 0, len(changed))
	for id := range changed {
		configurations = append(configurations, id)
	}
	sort.Strings(configurations)
	for _, id := range configurations {
		// The authority bump is the cache and verification fence for the
		// revoked keys.
		tag, err := tx.Exec(call, `UPDATE identity_api_keys.configurations SET authority_version=authority_version+1 WHERE tenant_id=$1 AND configuration_id=$2 AND authority_version<18446744073709551615::numeric`, string(scope.TenantID), id)
		if err != nil {
			return UserAnonymizationPage{}, nativeError(call, err)
		}
		if tag.RowsAffected() != 1 {
			return UserAnonymizationPage{}, identity.UnavailableError{}
		}
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return UserAnonymizationPage{}, ErrUserAnonymizationOutcomeUnknown
	}
	return page, nil
}

func validAnonymizationCursor(c UserAnonymizationCursor) bool {
	return c.KeyID == "" && c.ConfigurationID == "" || scope(string(c.KeyID)) && scope(c.ConfigurationID)
}

// anonymizeUserKey revokes a user-owned key and blanks its user-supplied
// fields. An already anonymized key is unchanged.
func anonymizeUserKey(before apikey.Record, c apikey.Configuration, tenant identity.TenantID, user identity.UserID) (apikey.Record, bool, error) {
	after, revoked, err := revokeDeletionRecord(before, c, tenant, user)
	if err != nil {
		return apikey.Record{}, false, err
	}
	if after.Name == "" && after.Metadata == (apikey.Metadata{}) {
		return after, revoked, nil
	}
	if !revoked {
		if after.Version == ^uint64(0) {
			return apikey.Record{}, false, apikey.ErrDenied
		}
		after.Version++
	}
	after.Name, after.Metadata = "", apikey.Metadata{}
	if after.Validate(c) != nil {
		return apikey.Record{}, false, apikey.ErrInvalid
	}
	return after, true, nil
}

// lockConfigurations locks this primary's configuration rows in ID order and
// checks they still hold the selected profiles, before any key row. With a
// retained revision it then holds the exact installed retained row and
// reports whether one is installed, so older keys decode under their stored
// revision. Like the terminal fence it ignores the cutoff and the enabled
// switch: anonymizing a key never renews its verification.
func (s *UserAnonymization) lockConfigurations(ctx context.Context, tx pgx.Tx, tenant identity.TenantID) (bool, error) {
	profiles := []string{s.primary.config().Configuration.Spec().ID}
	if legacy := s.primary.config().LegacyConfiguration; legacy != (apikey.Configuration{}) {
		profiles = append(profiles, legacy.Spec().ID)
	}
	sort.Strings(profiles)
	var parent string
	for _, id := range profiles {
		var digest []byte
		var version string
		err := tx.QueryRow(ctx, `SELECT configuration_digest,authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2 FOR UPDATE`, string(tenant), id).Scan(&digest, &version)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, nativeError(ctx, err)
		}
		profile, err := s.primary.selectedConfiguration(id, 0)
		if err != nil {
			return false, err
		}
		want, err := configurationDigest(profile)
		if err != nil || !bytes.Equal(digest, want[:]) {
			return false, apikey.ErrDenied
		}
		if s.primary.retainsConfiguration(id) {
			parent = version
		}
	}
	if parent == "" {
		return false, nil
	}
	epoch, err := positive(parent)
	if err != nil {
		return false, identity.UnavailableError{}
	}
	return s.primary.retainedInstalledTx(ctx, tx, tenant, epoch)
}

func legacyProvenanceInstalled(ctx context.Context, tx pgx.Tx) (bool, error) {
	var present bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('identity_api_keys.legacy_imports') IS NOT NULL`).Scan(&present); err != nil {
		return false, nativeError(ctx, err)
	}
	return present, nil
}

// scrubEvidence removes, in its own transaction under the admission lock and
// with no configuration lock, at most EvidenceBatchSize of the user's keys'
// command evidence rows, found through the per-key evidence index. Legacy
// import provenance, which the deferred foreign key keeps permanent, has its
// record copy blanked in place and its source fingerprint, a hash over the
// full record, recomputed from the blanked record and the unchanged source
// binding, so no hash of the old text remains. A re-import of the original
// record under a new request key then fails its fingerprint check with a
// conflict; the exact original request still replays only its committed
// status. Neither re-executes. It reports whether the evidence is drained.
func (s *UserAnonymization) scrubEvidence(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (int64, bool, bool, error) {
	call, tx, done, err := s.begin(ctx)
	if err != nil {
		return 0, false, false, err
	}
	defer done()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, s.selection)
	if err != nil {
		return 0, false, false, err
	}
	if admission.Held {
		return 0, false, true, nil
	}
	provenance, err := legacyProvenanceInstalled(call, tx)
	if err != nil {
		return 0, false, false, err
	}
	var changed int64
	keep := ""
	if provenance {
		keep = ` AND NOT EXISTS(SELECT 1 FROM identity_api_keys.legacy_imports l WHERE l.command_id=e.command_id)`
		blanked, err := s.blankProvenance(call, tx, scope)
		if err != nil {
			return 0, false, false, err
		}
		changed += blanked
	}
	tag, err := tx.Exec(call, `DELETE FROM identity_api_keys.command_effects WHERE command_id IN (
 SELECT e.command_id FROM identity_api_keys.command_effects e
 WHERE e.tenant_id=$1 AND e.key_id IN (SELECT k.key_id FROM identity_api_keys.keys k WHERE k.tenant_id=$1 AND k.user_id=$2)`+keep+`
 LIMIT $3)`, string(scope.TenantID), string(scope.UserID), int64(s.config.EvidenceBatchSize))
	if err != nil {
		return 0, false, false, nativeError(call, err)
	}
	deleted := tag.RowsAffected()
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return 0, false, false, ErrUserAnonymizationOutcomeUnknown
	}
	return changed + deleted, deleted < int64(s.config.EvidenceBatchSize), false, nil
}

// blankProvenance blanks every legacy import provenance copy of the user's
// keys that still carries Name or Metadata, and recomputes its fingerprint.
func (s *UserAnonymization) blankProvenance(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (int64, error) {
	rows, err := tx.Query(ctx, `SELECT e.command_id,e.record,l.configuration_id,l.source_id,l.source_version::text,k.lookup_digest
 FROM identity_api_keys.command_effects e
 JOIN identity_api_keys.legacy_imports l ON l.command_id=e.command_id
 JOIN identity_api_keys.keys k ON k.tenant_id=l.tenant_id AND k.configuration_id=l.configuration_id AND k.key_id=l.key_id
 WHERE e.tenant_id=$1 AND k.user_id=$2 FOR UPDATE OF e,l`, string(scope.TenantID), string(scope.UserID))
	if err != nil {
		return 0, nativeError(ctx, err)
	}
	type kept struct {
		command, configuration, source, version string
		wire, lookup                            []byte
	}
	var imports []kept
	for rows.Next() {
		var k kept
		if err := rows.Scan(&k.command, &k.wire, &k.configuration, &k.source, &k.version, &k.lookup); err != nil {
			rows.Close()
			return 0, nativeError(ctx, err)
		}
		imports = append(imports, k)
	}
	readErr := rows.Err()
	rows.Close()
	if readErr != nil {
		return 0, nativeError(ctx, readErr)
	}
	var blanked int64
	for _, k := range imports {
		c, err := s.primary.selectedConfiguration(k.configuration, 0)
		if err != nil {
			return 0, err
		}
		record, err := decodeRecord(k.wire, c)
		if err != nil {
			return 0, identity.UnavailableError{}
		}
		if record.Name == "" && record.Metadata == (apikey.Metadata{}) {
			continue
		}
		version, err := positive(k.version)
		if err != nil || len(k.lookup) != 32 {
			return 0, identity.UnavailableError{}
		}
		digest, err := apikey.NewLegacyDigest([32]byte(k.lookup))
		if err != nil {
			return 0, identity.UnavailableError{}
		}
		record.Name, record.Metadata = "", apikey.Metadata{}
		wire, err := encodeRecord(record, c)
		if err != nil {
			return 0, err
		}
		fingerprint, err := importFingerprint(apikey.ImportRequest{Record: record, SourceID: k.source, SourceVersion: version, Digest: digest}, c)
		if err != nil {
			return 0, err
		}
		tag, err := tx.Exec(ctx, `UPDATE identity_api_keys.command_effects SET record=$3 WHERE command_id=$1 AND tenant_id=$2 AND record=$4`, k.command, string(scope.TenantID), wire, k.wire)
		if err != nil {
			return 0, nativeError(ctx, err)
		}
		if tag.RowsAffected() != 1 {
			return 0, identity.ConflictError{}
		}
		tag, err = tx.Exec(ctx, `UPDATE identity_api_keys.legacy_imports SET source_fingerprint=$4 WHERE tenant_id=$1 AND configuration_id=$2 AND command_id=$3`, string(scope.TenantID), k.configuration, k.command, fingerprint[:])
		if err != nil {
			return 0, nativeError(ctx, err)
		}
		if tag.RowsAffected() != 1 {
			return 0, identity.ConflictError{}
		}
		blanked++
	}
	return blanked, nil
}

// CheckSchema reports whether UserAnonymizationMigrationSource is installed
// with a valid, ready evidence index; it never provisions or repairs.
func (s *UserAnonymization) CheckSchema(ctx context.Context) error {
	if s == nil || ctx == nil {
		return apikey.ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.primary.config().MaximumDuration)
	defer cancel()
	var ready bool
	if err := s.primary.pool.Raw().QueryRow(call, userAnonymizationSchemaReadySQL).Scan(&ready); err != nil {
		return nativeError(call, err)
	}
	if !ready {
		return apikey.ErrDenied
	}
	return nil
}

// Complete records the identity/apikey acknowledgement once no user-owned key
// is unrevoked or still carries a Name or Metadata and no command evidence
// copy remains: Applied, or NotApplicable when the user never owned a key. A
// hold or remaining data leaves the scope pending. It never trusts a previous
// page's counts.
func (s *UserAnonymization) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizationResult, error) {
	if s == nil || !validUserAnonymizationScope(ctx, scope) {
		return UserAnonymizationResult{}, apikey.ErrInvalid
	}
	call, tx, done, err := s.begin(ctx)
	if err != nil {
		return UserAnonymizationResult{}, err
	}
	defer done()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, s.selection)
	if err != nil {
		return UserAnonymizationResult{}, err
	}
	// A recorded acknowledgement is returned before the hold is checked: a
	// hold blocks a first erasure but never hides a committed one.
	if prior, err := s.read(call, tx, scope, s.selection); err == nil {
		return UserAnonymizationResult{State: UserAnonymizationApplied, Acknowledgement: prior}, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return UserAnonymizationResult{}, err
	}
	if admission.Held {
		return UserAnonymizationResult{State: UserAnonymizationHeld}, nil
	}
	owned, remaining, err := s.residue(call, tx, scope)
	if err != nil {
		return UserAnonymizationResult{}, err
	}
	if remaining {
		return UserAnonymizationResult{State: UserAnonymizationRemaining}, nil
	}
	status := identity.LifecycleAcknowledgementApplied
	if !owned {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	ack, err := s.record(call, tx, scope, s.selection, admission, status)
	if err != nil {
		return UserAnonymizationResult{}, err
	}
	return UserAnonymizationResult{State: UserAnonymizationApplied, Acknowledgement: ack}, nil
}

// CompleteCache records the identity/apikey/valkey acknowledgement as
// NotApplicable. Rule: the positive projection stores no user-supplied data,
// only the opaque user ID in envelope-sealed entries that expire at their
// bounded ValidUntil, and every entry is bound to its key's authority version,
// so the revoked key's cached principal is refused at its next use by that
// version fence. There is nothing to erase from Valkey.
func (s *UserAnonymization) CompleteCache(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (UserAnonymizationResult, error) {
	if s == nil || !validUserAnonymizationScope(ctx, scope) {
		return UserAnonymizationResult{}, apikey.ErrInvalid
	}
	call, tx, done, err := s.begin(ctx)
	if err != nil {
		return UserAnonymizationResult{}, err
	}
	defer done()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(call, tx, scope, s.cache)
	if err != nil {
		return UserAnonymizationResult{}, err
	}
	// A recorded acknowledgement is returned before the hold is checked: a
	// hold blocks a first erasure but never hides a committed one.
	if prior, err := s.read(call, tx, scope, s.cache); err == nil {
		return UserAnonymizationResult{State: UserAnonymizationApplied, Acknowledgement: prior}, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return UserAnonymizationResult{}, err
	}
	if admission.Held {
		return UserAnonymizationResult{State: UserAnonymizationHeld}, nil
	}
	ack, err := s.record(call, tx, scope, s.cache, admission, identity.LifecycleAcknowledgementNotApplicable)
	if err != nil {
		return UserAnonymizationResult{}, err
	}
	return UserAnonymizationResult{State: UserAnonymizationApplied, Acknowledgement: ack}, nil
}

// residue reports whether the user owns any key and whether anonymization
// data remains: an unrevoked key, a Name or Metadata, or command evidence
// other than blanked import provenance.
func (s *UserAnonymization) residue(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (bool, bool, error) {
	// Only a retained revision needs the parent and retained rows held, so
	// its older keys decode under their stored revision.
	installed := false
	if s.primary.config().RetainedRevision != nil {
		var err error
		if installed, err = s.lockConfigurations(ctx, tx, scope.TenantID); err != nil {
			return false, false, err
		}
	}
	rows, err := tx.Query(ctx, `SELECT configuration_id,key_id,record FROM identity_api_keys.keys WHERE tenant_id=$1 AND user_id=$2 ORDER BY configuration_id,key_id`, string(scope.TenantID), string(scope.UserID))
	if err != nil {
		return false, false, nativeError(ctx, err)
	}
	type owned struct {
		configuration apikey.Configuration
		key           string
	}
	var keys []owned
	remaining := false
	for rows.Next() {
		var configuration, key string
		var wire []byte
		if err := rows.Scan(&configuration, &key, &wire); err != nil {
			rows.Close()
			return false, false, nativeError(ctx, err)
		}
		record, c, err := s.primary.storedRecord(configuration, wire, installed && s.primary.retainsConfiguration(configuration))
		if err != nil {
			rows.Close()
			return false, false, identity.UnavailableError{}
		}
		if record.Status != apikey.KeyRevoked || record.Name != "" || record.Metadata != (apikey.Metadata{}) {
			remaining = true
		}
		keys = append(keys, owned{configuration: c, key: key})
	}
	readErr := rows.Err()
	rows.Close()
	if readErr != nil {
		return false, false, nativeError(ctx, readErr)
	}
	provenance, err := legacyProvenanceInstalled(ctx, tx)
	if err != nil {
		return false, false, err
	}
	for _, k := range keys {
		if !provenance {
			// Without import provenance any evidence row remains.
			var present bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id=$2)`, string(scope.TenantID), k.key).Scan(&present); err != nil {
				return false, false, nativeError(ctx, err)
			}
			remaining = remaining || present
			continue
		}
		// Evidence that is not import provenance always remains; only the
		// provenance rows need reading for their blanked fields.
		var other bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity_api_keys.command_effects e WHERE e.tenant_id=$1 AND e.key_id=$2 AND NOT EXISTS(SELECT 1 FROM identity_api_keys.legacy_imports l WHERE l.command_id=e.command_id))`, string(scope.TenantID), k.key).Scan(&other); err != nil {
			return false, false, nativeError(ctx, err)
		}
		remaining = remaining || other
		query := `SELECT e.record,true FROM identity_api_keys.command_effects e WHERE e.tenant_id=$1 AND e.key_id=$2 AND EXISTS(SELECT 1 FROM identity_api_keys.legacy_imports l WHERE l.command_id=e.command_id)`
		effects, err := tx.Query(ctx, query, string(scope.TenantID), k.key)
		if err != nil {
			return false, false, nativeError(ctx, err)
		}
		for effects.Next() {
			var wire []byte
			var imported bool
			if err := effects.Scan(&wire, &imported); err != nil {
				effects.Close()
				return false, false, nativeError(ctx, err)
			}
			if !imported {
				remaining = true
				continue
			}
			record, err := decodeRecord(wire, k.configuration)
			if err != nil || record.Name != "" || record.Metadata != (apikey.Metadata{}) {
				remaining = true
			}
		}
		readErr := effects.Err()
		effects.Close()
		if readErr != nil {
			return false, false, nativeError(ctx, readErr)
		}
	}
	return len(keys) != 0, remaining, nil
}

func (s *UserAnonymization) record(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, admission kernel.UserAnonymizeConsumerAdmission, status identity.LifecycleAcknowledgementStatus) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, nativeError(ctx, err)
	}
	now = now.UTC().Truncate(time.Microsecond)
	if admission.EventSchemaVersion != 1 {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: selection.ID,
		ContractVersion: selection.Contract.Version, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion, CheckpointVersion: 1, MutationVersion: 1,
		Status: status, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.config.CurrentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.config.CurrentKeyVersion {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO identity_api_keys.user_anonymize_acknowledgements(tenant_id,cascade_id,generation,consumer_id,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3::text::numeric,$4,$5,$6,$7)`, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), selection.ID, now, int64(s.config.CurrentKeyVersion), wire)
	if err != nil {
		return zero, nativeError(ctx, err)
	}
	if tag.RowsAffected() != 1 {
		return zero, identity.UnavailableError{}
	}
	if err := tx.Commit(ctx); err != nil || ctx.Err() != nil {
		return zero, ErrUserAnonymizationOutcomeUnknown
	}
	return ack, nil
}

// reader is a transaction or the pool.
type userAnonymizationReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// read authenticates this consumer's stored acknowledgement for the exact
// scope. pgx.ErrNoRows means none is recorded.
func (s *UserAnonymization) read(ctx context.Context, reader userAnonymizationReader, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, fingerprint []byte
	var occurred time.Time
	var keyVersion, contractVersion int64
	var event string
	var eventSchema int32
	err := reader.QueryRow(ctx, `SELECT a.acknowledgement,a.occurred_at,a.key_version,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM identity_api_keys.user_anonymize_acknowledgements a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND c.user_id=$4
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id=$6`, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID), strconv.FormatUint(selection.RetentionPolicyVersion, 10), selection.ID).Scan(
		&wire, &occurred, &keyVersion, &event, &eventSchema, &contractVersion, &fingerprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, pgx.ErrNoRows
	}
	if err != nil {
		return zero, nativeError(ctx, err)
	}
	if keyVersion <= 0 || keyVersion > math.MaxUint32 || eventSchema != 1 || contractVersion != int64(selection.Contract.Version) ||
		subtle.ConstantTimeCompare(fingerprint, selection.Contract.Fingerprint[:]) != 1 || occurred.IsZero() || occurred.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, s.keys[uint32(keyVersion)])
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	statusAllowed := r.Status == identity.LifecycleAcknowledgementNotApplicable || selection.ID == userAnonymizationConsumerID && r.Status == identity.LifecycleAcknowledgementApplied
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != selection.ID || r.ContractVersion != selection.Contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != event || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != 1 || r.MutationVersion != 1 || !statusAllowed || r.LimitationCode != "" ||
		r.EvidenceKeyVersion != uint32(keyVersion) || r.OccurredAtMicroseconds != occurred.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

// Status returns this consumer's authenticated acknowledgement for the exact
// scope; absence does not mean the scope is drained.
func (s *UserAnonymization) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || !validUserAnonymizationScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, apikey.ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.primary.config().MaximumDuration)
	defer cancel()
	return s.read(call, s.primary.pool.Raw(), scope, s.selection)
}

// ReadUserAnonymizeAPIKeyCompletion is the kernel's trusted same-primary
// completion source for identity/apikey. It reads inside the supplied
// transaction and never finishes it, and wraps
// kernel.ErrUserAnonymizeCompletionPending while nothing is recorded.
func (s *UserAnonymization) ReadUserAnonymizeAPIKeyCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.readCompletion(ctx, tx, scope, s.selection)
}

// ReadUserAnonymizeAPIKeyCacheCompletion is the kernel's trusted same-primary
// completion source for identity/apikey/valkey.
func (s *UserAnonymization) ReadUserAnonymizeAPIKeyCacheCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.readCompletion(ctx, tx, scope, s.cache)
}

func (s *UserAnonymization) readCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || tx == nil || !validUserAnonymizationScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, apikey.ErrInvalid
	}
	call, cancel := context.WithTimeout(ctx, s.primary.config().MaximumDuration)
	defer cancel()
	ack, err := s.read(call, tx, scope, selection)
	if errors.Is(err, pgx.ErrNoRows) {
		// Nothing recorded yet is the kernel's one retryable pending class.
		return identity.LifecycleAcknowledgementV1{}, fmt.Errorf("%w: API-key anonymization acknowledgement absent", kernel.ErrUserAnonymizeCompletionPending)
	}
	return ack, err
}
