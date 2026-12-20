package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// EmailAnonymizationRetirementConfig is trusted native owner selection. Keys
// and cooldown are the existing directory reuse policy, not new command IDs.
type EmailAnonymizationRetirementConfig struct {
	ConsumerContract       StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32][32]byte
	ReuseCooldown          time.Duration
}

// EmailAnonymizationRetirementDomain copies bounded immutable native policy.
// It lends no arbitrary SQL/Work or independent acknowledgement authority.
type EmailAnonymizationRetirementDomain struct {
	selection UserAnonymizeConsumerSelection
	policy    identifierMutationPolicy
}

// NewEmailAnonymizationRetirementDomain copies trusted contract and directory
// reuse policy without I/O. Construction grants no lifecycle authority.
func NewEmailAnonymizationRetirementDomain(c EmailAnonymizationRetirementConfig) (*EmailAnonymizationRetirementDomain, error) {
	if len(c.RetainedKeys) > 16 || c.ConsumerContract.Version == 0 || c.ConsumerContract.Fingerprint == ([32]byte{}) || c.RetentionPolicyVersion == 0 {
		return nil, invalidEmailAnonymization()
	}
	p := identifierMutationPolicy{currentKeyVersion: c.CurrentKeyVersion, keys: make(map[uint32][32]byte, len(c.RetainedKeys)), reuseCooldown: c.ReuseCooldown}
	for v, k := range c.RetainedKeys {
		p.keys[v] = k
	}
	if !p.valid() {
		return nil, invalidEmailAnonymization()
	}
	return &EmailAnonymizationRetirementDomain{selection: UserAnonymizeConsumerSelection{ID: "identity/email", Contract: c.ConsumerContract, RetentionPolicyVersion: c.RetentionPolicyVersion}, policy: p}, nil
}

// EmailAnonymizationRetirementIntent identifies original admission, not access.
type EmailAnonymizationRetirementIntent struct {
	Scope               UserAnonymizeCascadeScope
	CommandID           identity.CommandID
	ExpectedUserVersion uint64
	PrivacyEpoch        uint64
}

// EmailAnonymizationRetirementEffect is provisional until the caller commits
// its same-transaction email checkpoint. It contains no address or proof.
type EmailAnonymizationRetirementEffect struct {
	Count         uint32
	ContentDigest [32]byte
	Held          bool
	OccurredAt    time.Time
}

func invalidEmailAnonymization() error {
	return identity.InvalidInputError{Field: "email_anonymization"}
}

type emailAnonymizationRetiredEntry struct {
	IdentifierID        string   `json:"identifier_id"`
	RecordVersion       uint64   `json:"record_version"`
	VerificationVersion uint64   `json:"verification_version"`
	ValueDigest         [32]byte `json:"value_digest"`
}

// Retire locks the original native pending admission and retires its complete
// bounded email set (at most the native directory's 128 identifiers). It never
// impersonates active-account removal, applies a last-access rule to an already
// blocked account, or advances the frozen pending user's version. Its original
// admission already revoked identifier authority; ordinary writers deny pending
// users. Only email rows change. The caller owns commit/rollback and must commit
// its exact checkpoint with these effects; this method returns no completion.
// A finite caller deadline is required before any native transaction I/O.
func (d *EmailAnonymizationRetirementDomain) Retire(ctx context.Context, tx pgx.Tx, i EmailAnonymizationRetirementIntent) (EmailAnonymizationRetirementEffect, error) {
	var zero EmailAnonymizationRetirementEffect
	if d == nil || ctx == nil || nilQueryDependency(tx) || i.ExpectedUserVersion == 0 || i.PrivacyEpoch == 0 {
		return zero, invalidEmailAnonymization()
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, invalidEmailAnonymization()
	}
	admission, err := LockUserAnonymizeConsumerAdmission(ctx, tx, i.Scope, d.selection)
	if err != nil {
		return zero, err
	}
	if admission.CommandID != i.CommandID || admission.UserVersion != i.ExpectedUserVersion || admission.PrivacyEpoch != i.PrivacyEpoch {
		return zero, identity.ConflictError{}
	}
	if admission.Held {
		return EmailAnonymizationRetirementEffect{Held: true}, nil
	}
	return retireExactEmailSet(ctx, tx, d.policy, emailRetirementScope{tenant: i.Scope.TenantID, subject: i.Scope.UserID, command: i.CommandID})
}

// This private storage body is shared only after the closed native owners have
// independently locked their original pending admission and current hold.
// It exposes no public generic erase, transaction authority or acknowledgement.
type emailRetirementScope struct {
	tenant  identity.TenantID
	subject identity.UserID
	command identity.CommandID
}

func retireExactEmailSet(ctx context.Context, tx pgx.Tx, policy identifierMutationPolicy, scope emailRetirementScope) (EmailAnonymizationRetirementEffect, error) {
	var zero EmailAnonymizationRetirementEffect
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, readFailure(ctx, err)
	}
	until := now.Add(policy.reuseCooldown)
	if !postgresExactTime(now) || !postgresExactTime(until) {
		return zero, identity.UnavailableError{}
	}
	rows, err := tx.Query(ctx, `SELECT identifier_id,canonical_value,version::text,verification_version::text
 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='email' ORDER BY identifier_id LIMIT 129 FOR UPDATE`, string(scope.tenant), string(scope.subject))
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	entries := make([]emailAnonymizationRetiredEntry, 0)
	for rows.Next() {
		if len(entries) == 128 {
			rows.Close()
			return zero, identity.UnavailableError{}
		}
		var e emailAnonymizationRetiredEntry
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
		if err != nil || e.RecordVersion == 0 || e.VerificationVersion == 0 || len(canonical) == 0 || len(canonical) > 254 {
			rows.Close()
			return zero, identity.UnavailableError{}
		}
		e.ValueDigest = identifierReuseDigest(policy.keys[policy.currentKeyVersion], scope.tenant, identity.IdentifierEmail, canonical)
		entries = append(entries, e)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	for _, e := range entries {
		tag, err := tx.Exec(ctx, `INSERT INTO identity.identifier_retirements(tenant_id,user_id,identifier_id,kind,record_version,verification_version,removed,command_id,key_version,value_digest,retired_at,reuse_until)
 VALUES($1,$2,$3,'email',$4::text::numeric,$5::text::numeric,true,$6,$7,$8,$9,$10)`, string(scope.tenant), string(scope.subject), e.IdentifierID, strconv.FormatUint(e.RecordVersion, 10), strconv.FormatUint(e.VerificationVersion, 10), string(scope.command), policy.currentKeyVersion, e.ValueDigest[:], now, until)
		if err != nil {
			return zero, readFailure(ctx, err)
		}
		if tag.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
		tag, err = tx.Exec(ctx, `DELETE FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3 AND kind='email' AND version=$4::text::numeric AND verification_version=$5::text::numeric`, string(scope.tenant), string(scope.subject), e.IdentifierID, strconv.FormatUint(e.RecordVersion, 10), strconv.FormatUint(e.VerificationVersion, 10))
		if err != nil {
			return zero, readFailure(ctx, err)
		}
		if tag.RowsAffected() != 1 {
			return zero, identity.ConflictError{}
		}
	}
	content, err := json.Marshal(entries)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	return EmailAnonymizationRetirementEffect{Count: uint32(len(entries)), ContentDigest: sha256.Sum256(content), OccurredAt: now}, nil
}

func (EmailAnonymizationRetirementConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailAnonymizationRetirementConfig(redacted)"))
}

func (*EmailAnonymizationRetirementDomain) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailAnonymizationRetirementDomain(redacted)"))
}

func (EmailAnonymizationRetirementConfig) MarshalJSON() ([]byte, error) {
	return nil, invalidEmailAnonymization()
}
func (EmailAnonymizationRetirementConfig) MarshalText() ([]byte, error) {
	return nil, invalidEmailAnonymization()
}
func (EmailAnonymizationRetirementIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailAnonymizationRetirementIntent(redacted)"))
}
func (EmailAnonymizationRetirementEffect) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.EmailAnonymizationRetirementEffect(redacted)"))
}
