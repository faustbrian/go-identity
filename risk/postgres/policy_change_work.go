package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

type policyQueryWork interface {
	Query(context.Context, string, ...any) (*kernel.WorkRows, error)
}
type riskPolicyState struct {
	revision, generation, version uint64
	settings                      [32]byte
}

func parseRiskPolicyState(revision, generation, version string, digest []byte) (riskPolicyState, error) {
	var s riskPolicyState
	values := []*uint64{&s.revision, &s.generation, &s.version}
	for i, raw := range []string{revision, generation, version} {
		value, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || value == 0 {
			return riskPolicyState{}, risk.ErrEvidenceUnavailable
		}
		*values[i] = value
	}
	if len(digest) != 32 {
		return riskPolicyState{}, risk.ErrEvidenceUnavailable
	}
	copy(s.settings[:], digest)
	return s, nil
}

func (a *RiskPolicyChangeAuthority) profileArgs() []any {
	id, _ := base64.RawURLEncoding.DecodeString(string(a.config.RiskPolicyID))
	return []any{string(a.config.TenantID), id, a.config.PolicyID, strconv.FormatUint(a.config.PolicyVersion, 10), a.config.AuthorityNamespace, a.config.DigestKeyReference, int64(a.config.DigestKeyGeneration)}
}

func (a *RiskPolicyChangeAuthority) currentSQL(lock bool) string {
	query := `SELECT revision::text,generation::text,policy_version::text,settings_digest FROM ` + a.schema + `.risk_policies
WHERE tenant_id=$1 AND risk_policy_id=$2 AND authorization_policy_id=$3 AND authorization_policy_version=$4::text::numeric AND authority_namespace=$5 AND digest_key_reference=$6 AND digest_key_generation=$7`
	if lock {
		query += " FOR SHARE"
	}
	return query
}

func (a *RiskPolicyChangeAuthority) workState(ctx context.Context, w policyQueryWork) (riskPolicyState, error) {
	rows, err := w.Query(ctx, a.currentSQL(true), a.profileArgs()...)
	if err != nil {
		return riskPolicyState{}, err
	}
	defer rows.Close()
	var revision, generation, version string
	var digest []byte
	if !rows.Next() {
		if rows.Err() != nil {
			return riskPolicyState{}, rows.Err()
		}
		return riskPolicyState{}, risk.ErrEvidenceUnavailable
	}
	if err := rows.Scan(&revision, &generation, &version, &digest); err != nil {
		return riskPolicyState{}, err
	}
	if rows.Next() || rows.Err() != nil {
		return riskPolicyState{}, risk.ErrEvidenceUnavailable
	}
	return parseRiskPolicyState(revision, generation, version, digest)
}

func (a *RiskPolicyChangeAuthority) requireActor(ctx context.Context, w kernel.Work, b identity.CommandBinding, epoch uint64) error {
	err := authority.RequireAuthority(ctx, w, authority.AuthorityScope{TenantID: authorization.TenantID(b.TenantID), PolicyNamespace: a.config.AuthorityNamespace, SubjectID: authorization.SubjectID(b.ActorID)}, epoch, a.config.MaximumDuration)
	if errors.Is(err, authority.ErrAuthorityDenied) {
		return identity.ForbiddenError{}
	}
	return err
}

// ApplyFeature selects the actual immutable successor with an exact primary
// CAS and retained native effect through original Work. Required audit/outbox
// failure rolls both back. No private transaction, provider or key mutation runs.
func (a *RiskPolicyChangeAuthority) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	s, event, epoch, before, err := a.decode(c)
	if ctx == nil || err != nil || w.RequireFeatureCommand(ctx, a, c) != nil {
		return identity.FeatureReceipt{}, risk.ErrInvalidEvidenceExecution
	}
	b, reg, life, err := w.FeatureScope(a)
	if err != nil || b != s.Binding || reg != kernel.RiskPolicyChangeRegistration() || life.BeforeVersion != before || life.AfterVersion != before+1 || life.CanonicalEventID != event {
		return identity.FeatureReceipt{}, risk.ErrInvalidEvidenceExecution
	}
	if err := a.requireActor(ctx, w, b, epoch); err != nil {
		return identity.FeatureReceipt{}, err
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	eventID, _ := base64.RawURLEncoding.DecodeString(string(event))
	actor, _ := base64.RawURLEncoding.DecodeString(string(b.ActorID))
	current, next := a.config.Current.Binding(), a.config.Next.Binding()
	beforeSettings, settings := current.Digest(), next.Digest()
	args := append(a.profileArgs(), strconv.FormatUint(current.Version(), 10), strconv.FormatUint(next.Version(), 10), beforeSettings[:], settings[:],
		strconv.FormatUint(a.config.Generation, 10), strconv.FormatUint(a.config.Generation+1, 10), strconv.FormatUint(before, 10), strconv.FormatUint(before+1, 10), command, eventID, actor, strconv.FormatUint(epoch, 10))
	n, err := w.Exec(ctx, `UPDATE `+a.schema+`.risk_policies SET policy_version=$9::text::numeric,settings_digest=$11,generation=$13::text::numeric,revision=$15::text::numeric,last_command_id=$16,last_event_id=$17
WHERE tenant_id=$1 AND risk_policy_id=$2 AND authorization_policy_id=$3 AND authorization_policy_version=$4::text::numeric AND authority_namespace=$5 AND digest_key_reference=$6 AND digest_key_generation=$7
AND policy_version=$8::text::numeric AND settings_digest=$10 AND generation=$12::text::numeric AND revision=$14::text::numeric`, args[:17]...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	_, err = w.Exec(ctx, `INSERT INTO `+a.schema+`.risk_policy_changes(tenant_id,risk_policy_id,authorization_policy_id,authorization_policy_version,authority_namespace,digest_key_reference,digest_key_generation,
before_policy_version,policy_version,before_settings_digest,settings_digest,before_generation,after_generation,before_version,after_version,command_id,event_id,actor_id,actor_epoch)
VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7,$8::text::numeric,$9::text::numeric,$10,$11,$12::text::numeric,$13::text::numeric,$14::text::numeric,$15::text::numeric,$16,$17,$18,$19::text::numeric)`, args...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: before, AfterVersion: before + 1}, nil
}

// CheckFeatureCommit repeats the original service epoch and actual selected
// successor/effect checks after provisional participants, before publication.
func (a *RiskPolicyChangeAuthority) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	s, event, epoch, before, err := a.decode(c)
	if err != nil {
		return err
	}
	b, reg, life, err := w.FeatureScope(a)
	if err != nil || b != s.Binding || reg != kernel.RiskPolicyChangeRegistration() || life.CanonicalEventID != event {
		return risk.ErrInvalidEvidenceExecution
	}
	if err := a.requireActor(ctx, w, b, epoch); err != nil {
		return err
	}
	state, err := a.workState(ctx, w)
	if err != nil {
		return err
	}
	next := a.config.Next.Binding()
	if state.revision != before+1 || state.generation != a.config.Generation+1 || state.version != next.Version() || state.settings != next.Digest() {
		return identity.ConflictError{}
	}
	status, err := a.effect(ctx, w, b, life)
	if err != nil {
		return err
	}
	if status != kernel.RecoveryCommitted {
		return identity.ConflictError{}
	}
	return nil
}

func (a *RiskPolicyChangeAuthority) effect(ctx context.Context, w policyQueryWork, b identity.CommandBinding, life kernel.LifecyclePlan) (kernel.RecoveryStatus, error) {
	state, err := a.workState(ctx, w)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	args := append(a.profileArgs(), command)
	rows, err := w.Query(ctx, `SELECT before_policy_version::text,policy_version::text,before_settings_digest,settings_digest,before_generation::text,after_generation::text,before_version::text,after_version::text,event_id,actor_id,actor_epoch::text
FROM `+a.schema+`.risk_policy_changes WHERE tenant_id=$1 AND risk_policy_id=$2 AND authorization_policy_id=$3 AND authorization_policy_version=$4::text::numeric AND authority_namespace=$5 AND digest_key_reference=$6 AND digest_key_generation=$7 AND command_id=$8`, args...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return kernel.RecoveryUnknown, rows.Err()
		}
		return kernel.RecoveryNotCommitted, nil
	}
	var beforePolicy, policy, beforeGeneration, afterGeneration, before, after, epoch string
	var beforeSettings, settings, event, actor []byte
	if err := rows.Scan(&beforePolicy, &policy, &beforeSettings, &settings, &beforeGeneration, &afterGeneration, &before, &after, &event, &actor, &epoch); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
	}
	eventID, _ := base64.RawURLEncoding.DecodeString(string(life.CanonicalEventID))
	actorID, _ := base64.RawURLEncoding.DecodeString(string(b.ActorID))
	current, next := a.config.Current.Binding(), a.config.Next.Binding()
	currentDigest, nextDigest := current.Digest(), next.Digest()
	actorEpoch, epochErr := strconv.ParseUint(epoch, 10, 64)
	if state.revision >= life.AfterVersion && beforePolicy == strconv.FormatUint(current.Version(), 10) && policy == strconv.FormatUint(next.Version(), 10) &&
		bytes.Equal(beforeSettings, currentDigest[:]) && bytes.Equal(settings, nextDigest[:]) && beforeGeneration == strconv.FormatUint(a.config.Generation, 10) && afterGeneration == strconv.FormatUint(a.config.Generation+1, 10) &&
		before == strconv.FormatUint(life.BeforeVersion, 10) && after == strconv.FormatUint(life.AfterVersion, 10) && bytes.Equal(event, eventID) && bytes.Equal(actor, actorID) && epochErr == nil && actorEpoch > 0 {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
}

// RecoverParticipant proves only the retained original native effect. A later
// selection cannot turn this historical receipt into current policy permission.
func (a *RiskPolicyChangeAuthority) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, reg, life, err := w.FeatureScope(a)
	if ctx == nil || err != nil || !a.binding(b) || reg != kernel.RiskPolicyChangeRegistration() || life.BeforeVersion == 0 || life.BeforeVersion == ^uint64(0) || life.AfterVersion != life.BeforeVersion+1 {
		return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
	}
	return a.effect(ctx, w, b, life)
}
