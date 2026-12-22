package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// Descriptor selects this exact native participant on the existing profile.
func (*HIBPConfigurationChangeAuthority) Descriptor() kernel.ContributorDescriptor {
	return kernel.HIBPConfigurationChangeRegistration().Contributor
}

// FeatureOperations excludes generic configuration or reset dispatch.
func (*HIBPConfigurationChangeAuthority) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{identity.HIBPConfigurationChangeOperation()}
}

func (a *HIBPConfigurationChangeAuthority) profileArgs() []any {
	p := a.profile.profileArgs()
	return []any{p[0], p[1], p[3], p[4], p[5]}
}

// ValidateFeatureCommand binds original concrete intent, actual successor and
// required audit/canonical phase before native claim or state mutation.
func (a *HIBPConfigurationChangeAuthority) ValidateFeatureCommand(c identity.Command, p kernel.CommandPlan) error {
	s, event, _, before, err := a.decode(c)
	if err != nil || p.Feature == nil || *p.Feature != kernel.HIBPConfigurationChangeRegistration() || p.SubjectType != "hibp_configuration" ||
		p.Lifecycle == nil || p.Lifecycle.EventType != string(identity.LifecycleHIBPConfigurationChangedV1) || p.Lifecycle.EventIndex != 0 ||
		p.Lifecycle.BeforeVersion != before || p.Lifecycle.AfterVersion != before+1 || p.Lifecycle.CanonicalEventID != event || len(p.Audits) != 1 ||
		p.Capability != nil || p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation {
		return risk.ErrInvalidEvidenceExecution
	}
	audit := p.Audits[0]
	if audit.EventType != s.Operation.OperationID || audit.SchemaVersion != 1 || !audit.Required || audit.RequiredRecordCount != 1 || audit.RetentionClass != "protected" || audit.RetentionPolicyVersion == 0 {
		return risk.ErrInvalidEvidenceExecution
	}
	return nil
}

// ApplyFeature CASes the same provisioned profile and retains its exact native
// effect through original Work. Required audit/outbox failure rolls both back.
// No provider/cache access or independent transaction is performed.
func (a *HIBPConfigurationChangeAuthority) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	s, event, epoch, before, directory, err := a.decodeDirectory(c)
	if ctx == nil || err != nil || w.RequireFeatureCommand(ctx, a, c) != nil {
		return identity.FeatureReceipt{}, risk.ErrInvalidEvidenceExecution
	}
	b, reg, life, err := w.FeatureScope(a)
	if err != nil || b != s.Binding || reg != kernel.HIBPConfigurationChangeRegistration() || life.BeforeVersion != before || life.AfterVersion != before+1 || life.CanonicalEventID != event {
		return identity.FeatureReceipt{}, risk.ErrInvalidEvidenceExecution
	}
	if err := a.profile.requireActor(ctx, w, b, epoch); err != nil {
		return identity.FeatureReceipt{}, err
	}
	// Disabled, missing or advanced directory authority since Prepare refuses.
	if err := w.RequireActiveDirectoryAuthority(ctx, a, directory); err != nil {
		return identity.FeatureReceipt{}, err
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	eventID, _ := base64.RawURLEncoding.DecodeString(string(event))
	actor, _ := base64.RawURLEncoding.DecodeString(string(b.ActorID))
	current, next := a.config.Current.Digest(), a.config.Next.Digest()
	args := append(a.profileArgs(), a.config.Current.Version(), a.config.Next.Version(), current[:], next[:],
		strconv.FormatUint(a.config.ConfigurationGeneration, 10), strconv.FormatUint(a.config.ConfigurationGeneration+1, 10),
		strconv.FormatUint(before, 10), strconv.FormatUint(before+1, 10), command, eventID, actor, strconv.FormatUint(epoch, 10))
	n, err := w.Exec(ctx, `UPDATE `+a.profile.schema+`.hibp_cache_profiles SET configuration_version=$7,settings_digest=$9,configuration_generation=$11::text::numeric,revision=$13::text::numeric,last_command_id=$14,last_event_id=$15
WHERE tenant_id=$1 AND profile_id=$2 AND policy_id=$3 AND policy_version=$4::text::numeric AND authority_namespace=$5
AND configuration_version=$6 AND settings_digest=$8 AND configuration_generation=$10::text::numeric AND revision=$12::text::numeric`, args[:15]...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	// Retain the physical reset-era table as SQL ABI; its closed second effect
	// kind remains native domain evidence, never another command journal.
	_, err = w.Exec(ctx, `INSERT INTO `+a.profile.schema+`.hibp_cache_resets(tenant_id,profile_id,policy_id,policy_version,authority_namespace,before_configuration_version,configuration_version,before_settings_digest,settings_digest,before_configuration_generation,after_configuration_generation,before_version,after_version,command_id,event_id,actor_id,actor_epoch,command_operation)
VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7,$8,$9,$10::text::numeric,$11::text::numeric,$12::text::numeric,$13::text::numeric,$14,$15,$16,$17::text::numeric,'identity.risk.hibp-configuration-change')`, args...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: before, AfterVersion: before + 1}, nil
}

type hibpConfigurationState struct {
	revision, generation uint64
	version              string
	settings             [32]byte
	enrolled             bool
}

func parseHIBPConfigurationState(revision, generation, version string, digest []byte) (hibpConfigurationState, error) {
	r, err := strconv.ParseUint(revision, 10, 64)
	if err != nil || r == 0 {
		return hibpConfigurationState{}, risk.ErrEvidenceUnavailable
	}
	g, err := strconv.ParseUint(generation, 10, 64)
	if err != nil || g == 0 || !executorID(version) || len(version) > 64 || len(digest) != 0 && len(digest) != 32 {
		return hibpConfigurationState{}, risk.ErrEvidenceUnavailable
	}
	s := hibpConfigurationState{revision: r, generation: g, version: version, enrolled: len(digest) == 32}
	copy(s.settings[:], digest)
	return s, nil
}

func (a *HIBPConfigurationChangeAuthority) currentSQL(lock bool) string {
	query := `SELECT revision::text,configuration_generation::text,configuration_version,settings_digest FROM ` + a.profile.schema + `.hibp_cache_profiles WHERE tenant_id=$1 AND profile_id=$2 AND policy_id=$3 AND policy_version=$4::text::numeric AND authority_namespace=$5`
	if lock {
		query += ` FOR SHARE`
	}
	return query
}

func (a *HIBPConfigurationChangeAuthority) workState(ctx context.Context, w hibpResetQueryWork) (hibpConfigurationState, error) {
	rows, err := w.Query(ctx, a.currentSQL(true), a.profileArgs()...)
	if err != nil {
		return hibpConfigurationState{}, err
	}
	defer rows.Close()
	var revision, generation, version string
	var digest []byte
	if !rows.Next() {
		return hibpConfigurationState{}, risk.ErrEvidenceUnavailable
	}
	if err := rows.Scan(&revision, &generation, &version, &digest); err != nil {
		return hibpConfigurationState{}, err
	}
	if rows.Next() || rows.Err() != nil {
		return hibpConfigurationState{}, risk.ErrEvidenceUnavailable
	}
	return parseHIBPConfigurationState(revision, generation, version, digest)
}

// CheckFeatureCommit rechecks current actor and the actual new profile/effect
// after every provisional participant, before canonical publication commits.
func (a *HIBPConfigurationChangeAuthority) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	s, event, epoch, before, err := a.decode(c)
	if err != nil {
		return err
	}
	b, reg, _, err := w.FeatureScope(a)
	if err != nil || b != s.Binding || reg != kernel.HIBPConfigurationChangeRegistration() {
		return risk.ErrInvalidEvidenceExecution
	}
	if err := a.profile.requireActor(ctx, w, b, epoch); err != nil {
		return err
	}
	state, err := a.workState(ctx, w)
	if err != nil {
		return err
	}
	if !state.enrolled || state.revision != before+1 || state.generation != a.config.ConfigurationGeneration+1 || state.version != a.config.Next.Version() || state.settings != a.config.Next.Digest() {
		return identity.ConflictError{}
	}
	status, err := a.effect(ctx, w, b, kernel.LifecyclePlan{BeforeVersion: before, AfterVersion: before + 1, CanonicalEventID: event})
	if err != nil {
		return err
	}
	if status != kernel.RecoveryCommitted {
		return identity.ConflictError{}
	}
	return nil
}

func (a *HIBPConfigurationChangeAuthority) effect(ctx context.Context, w hibpResetQueryWork, b identity.CommandBinding, life kernel.LifecyclePlan) (kernel.RecoveryStatus, error) {
	// Separate snapshots after the profile row lock preserve original history
	// visibility if this read had to wait for the corresponding native commit.
	state, err := a.workState(ctx, w)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	args := append(a.profileArgs(), command)
	rows, err := w.Query(ctx, `SELECT before_configuration_version,configuration_version,before_settings_digest,settings_digest,before_configuration_generation::text,after_configuration_generation::text,before_version::text,after_version::text,event_id,actor_id,actor_epoch::text
FROM `+a.profile.schema+`.hibp_cache_resets WHERE tenant_id=$1 AND profile_id=$2 AND policy_id=$3 AND policy_version=$4::text::numeric AND authority_namespace=$5 AND command_id=$6 AND command_operation='identity.risk.hibp-configuration-change'`, args...)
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
	var beforeConfig, afterConfig, beforeGeneration, afterGeneration, before, after, epoch string
	var beforeSettings, afterSettings, event, actor []byte
	if err := rows.Scan(&beforeConfig, &afterConfig, &beforeSettings, &afterSettings, &beforeGeneration, &afterGeneration, &before, &after, &event, &actor, &epoch); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
	}
	eid, _ := base64.RawURLEncoding.DecodeString(string(life.CanonicalEventID))
	aid, _ := base64.RawURLEncoding.DecodeString(string(b.ActorID))
	current, next := a.config.Current.Digest(), a.config.Next.Digest()
	actorEpoch, epochErr := strconv.ParseUint(epoch, 10, 64)
	if state.revision >= life.AfterVersion && beforeConfig == a.config.Current.Version() && afterConfig == a.config.Next.Version() &&
		bytes.Equal(beforeSettings, current[:]) && bytes.Equal(afterSettings, next[:]) && beforeGeneration == strconv.FormatUint(a.config.ConfigurationGeneration, 10) && afterGeneration == strconv.FormatUint(a.config.ConfigurationGeneration+1, 10) &&
		before == strconv.FormatUint(life.BeforeVersion, 10) && after == strconv.FormatUint(life.AfterVersion, 10) && bytes.Equal(event, eid) && bytes.Equal(actor, aid) && epochErr == nil && actorEpoch > 0 {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
}

// RecoverParticipant proves the retained original native configuration effect,
// including after later transitions. It does not grant current Client custody.
func (a *HIBPConfigurationChangeAuthority) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, reg, life, err := w.FeatureScope(a)
	if ctx == nil || err != nil || !a.binding(b) || reg != kernel.HIBPConfigurationChangeRegistration() || life.BeforeVersion == 0 || life.BeforeVersion == ^uint64(0) || life.AfterVersion != life.BeforeVersion+1 {
		return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
	}
	return a.effect(ctx, w, b, life)
}
