package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"sort"

	"github.com/faustbrian/go-audit"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

const deletionAudit = "identity.api_key.deletion_revoke"
const deletionSubject = "api_key_deletion"

type deletionPhase struct {
	owner         *DeletionContributor
	request       apikey.DeletionKeyCommand
	actorVersion  uint64
	originalEvent string
	binding       identity.CommandBinding
	command       identity.Command
	coordinator   *kernel.Coordinator
	registry      *kernel.ContributorRegistry
	effect        *deletionEffect
}

var _ kernel.FeatureCommitContributor = (*deletionPhase)(nil)

func (*deletionPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/apikey/postgres", ContractID: "identity.apikey.deletion", Version: 1}
}
func (*deletionPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.APIKeyDeletionRevokeOperation()}
}

func (p *deletionPhase) plan() (kernel.CommandPlan, error) {
	b, op := p.binding, kernel.APIKeyDeletionRevokeOperation()
	life := kernel.LifecyclePlan{EventType: "api_key.user_deletion_revoked.v1", BeforeVersion: p.request.ExpectedCheckpointVersion, AfterVersion: p.request.ExpectedCheckpointVersion + 1}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: p.owner.primary.config().Clock.Now().UTC(), Action: deletionAudit, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: deletionSubject, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID, CausationID: string(b.CommandID)}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: decimal(b.PolicyVersion)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": deletionSubject, "aggregate.id": b.RecordID, "aggregate.before_version": decimal(life.BeforeVersion), "aggregate.after_version": decimal(life.AfterVersion), "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, deletionSubject, seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	plan := kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: deletionSubject, Lifecycle: &life, Audits: []kernel.AuditPlan{{EventType: deletionAudit, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", RetentionPolicyVersion: p.owner.config.RetentionPolicyVersion, BindingDigest: digest}}}
	return p.coordinator.PrepareCommandPlan(b, p.command, plan)
}

func (p *deletionPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.request.Validate() != nil || c != p.command || p.binding.ValidateFor(kernel.APIKeyDeletionRevokeOperation()) != nil || p.actorVersion == 0 || plan.Feature == nil || *plan.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: kernel.APIKeyDeletionRevokeOperation()}) || plan.SubjectType != deletionSubject || plan.Lifecycle == nil || *plan.Lifecycle != (kernel.LifecyclePlan{EventType: "api_key.user_deletion_revoked.v1", BeforeVersion: p.request.ExpectedCheckpointVersion, AfterVersion: p.request.ExpectedCheckpointVersion + 1}) || len(plan.Audits) != 1 || plan.Audits[0].EventType != deletionAudit || !plan.Audits[0].Required || plan.Audits[0].RequiredRecordCount != 1 || plan.RiskEvidence != nil || plan.CommandCounters != nil || plan.Capability != nil || plan.OTP != nil || plan.Delivery != nil {
		return apikey.ErrInvalid
	}
	x, ok := c.Feature()
	own, _ := p.command.Feature()
	if !ok || x.Binding != p.binding || x.Operation != kernel.APIKeyDeletionRevokeOperation() || !reflect.DeepEqual(x.Fields, own.Fields) {
		return apikey.ErrInvalid
	}
	return nil
}

func (p *deletionPhase) admit(ctx context.Context, w kernel.Work) error {
	if err := authority.RequireAuthority(ctx, w, p.owner.actorScope(), p.actorVersion, p.owner.primary.config().MaximumDuration); err != nil {
		return apikey.ErrDenied
	}
	x, err := w.RequireAPIKeyDeletionAdmission(ctx, p, p.owner.admission(p.request))
	if err != nil {
		return err
	}
	if x.Held || x.EventID != p.originalEvent {
		return identity.ConflictError{}
	}
	return nil
}

func (p *deletionPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if w.RequireFeatureCommand(ctx, p, c) != nil {
		return identity.FeatureReceipt{}, apikey.ErrInvalid
	}
	if err := p.admit(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	prior, exists, err := p.readProgress(ctx, w)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if exists && prior.Core.Complete {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	version := uint64(0)
	cursorConfiguration := ""
	cursorKey := apikey.KeyID("")
	if exists {
		version = prior.Core.Version
		cursorConfiguration = prior.Core.CursorConfiguration
		cursorKey = prior.Core.CursorKey
	}
	if version != p.request.ExpectedCheckpointVersion {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	// Ordinary native revocation locks configuration before key rows. Keep that
	// same order, including across configured modern/legacy profiles and users.
	profiles := []string{p.owner.primary.config().Configuration.Spec().ID}
	if legacy := p.owner.primary.config().LegacyConfiguration; legacy != (apikey.Configuration{}) {
		profiles = append(profiles, legacy.Spec().ID)
	}
	sort.Strings(profiles)
	retainedInstalled := make(map[string]bool)
	for _, id := range profiles {
		locked, err := w.Query(ctx, `SELECT configuration_digest,authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2 FOR UPDATE`, string(p.request.TenantID), id)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		var digest []byte
		var parent string
		if !locked.Next() {
			locked.Close()
			return identity.FeatureReceipt{}, apikey.ErrDenied
		}
		if err := locked.Scan(&digest, &parent); err != nil {
			locked.Close()
			return identity.FeatureReceipt{}, err
		}
		if locked.Next() || locked.Err() != nil {
			locked.Close()
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		locked.Close()
		profile, err := p.owner.primary.selectedConfiguration(id, 0)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		want, err := configurationDigest(profile)
		if err != nil || !bytes.Equal(digest, want[:]) {
			return identity.FeatureReceipt{}, apikey.ErrDenied
		}
		// Retained keys share this configuration ID; hold their installed
		// revision before any key row so each row decodes under its own profile.
		if p.owner.primary.retainsConfiguration(id) {
			version, err := positive(parent)
			if err != nil {
				return identity.FeatureReceipt{}, err
			}
			installed, err := p.owner.primary.requireInstalledRetainedTerminalAuthority(ctx, w, p.request.TenantID, version)
			if err != nil {
				return identity.FeatureReceipt{}, err
			}
			retainedInstalled[id] = installed
		}
	}
	rows, err := w.Query(ctx, `SELECT configuration_id,key_id,record FROM identity_api_keys.keys WHERE tenant_id=$1 AND user_id=$2 AND (configuration_id,key_id)>($3,$4) ORDER BY configuration_id,key_id LIMIT $5 FOR UPDATE`, string(p.request.TenantID), string(p.request.UserID), cursorConfiguration, string(cursorKey), int64(p.owner.config.BatchSize)+1)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	type entry struct {
		configuration string
		key           apikey.KeyID
		wire          []byte
	}
	entries := make([]entry, 0, int(p.owner.config.BatchSize)+1)
	for rows.Next() {
		var e entry
		var key string
		if err := rows.Scan(&e.configuration, &key, &e.wire); err != nil {
			rows.Close()
			return identity.FeatureReceipt{}, err
		}
		e.key = apikey.KeyID(key)
		entries = append(entries, e)
	}
	readErr := rows.Err()
	rows.Close()
	if readErr != nil {
		return identity.FeatureReceipt{}, readErr
	}
	complete := len(entries) <= int(p.owner.config.BatchSize)
	if !complete {
		entries = entries[:p.owner.config.BatchSize]
	}
	core := deletionCore{Schema: 1, Request: deletionWire(p.request), ActorID: p.owner.config.ActorID, Contract: p.owner.config.ConsumerContract, RetentionPolicyVersion: p.owner.config.RetentionPolicyVersion, EventID: p.originalEvent, Version: version + 1, CursorConfiguration: cursorConfiguration, CursorKey: cursorKey, Changes: []deletionChange{}, Complete: complete}
	if exists {
		core.Processed = prior.Core.Processed
		core.Revoked = prior.Core.Revoked
		ack, e := p.owner.authenticateEffect(prior, p.request, p.originalEvent)
		if e != nil {
			return identity.FeatureReceipt{}, e
		}
		core.PriorDigest = ack.Record().Digest
	}
	configurations := make(map[string]bool)
	for _, e := range entries {
		before, config, err := p.owner.primary.storedRecord(e.configuration, e.wire, retainedInstalled[e.configuration])
		if err != nil || before.ID != e.key {
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		after, changed, err := revokeDeletionRecord(before, config, p.request.TenantID, p.request.UserID)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		wire, err := encodeRecord(after, config)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if changed {
			n, err := w.Exec(ctx, `UPDATE identity_api_keys.keys SET record=$4 WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3 AND user_id=$5 AND record=$6`, string(p.request.TenantID), e.configuration, string(e.key), wire, string(p.request.UserID), e.wire)
			if err != nil {
				return identity.FeatureReceipt{}, err
			}
			if n != 1 {
				return identity.FeatureReceipt{}, identity.ConflictError{}
			}
			configurations[e.configuration] = true
			if core.Revoked == ^uint64(0) {
				return identity.FeatureReceipt{}, identity.UnavailableError{}
			}
			core.Revoked++
		}
		if core.Processed == ^uint64(0) {
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		core.Processed++
		core.CursorConfiguration, core.CursorKey = e.configuration, e.key
		core.Changes = append(core.Changes, deletionChange{ConfigurationID: e.configuration, KeyID: e.key, BeforeVersion: before.Version, AfterVersion: after.Version, BeforeDigest: sha256.Sum256(e.wire), AfterDigest: sha256.Sum256(wire)})
	}
	for configuration := range configurations {
		n, err := w.Exec(ctx, `UPDATE identity_api_keys.configurations SET authority_version=authority_version+1 WHERE tenant_id=$1 AND configuration_id=$2 AND authority_version<18446744073709551615::numeric`, string(p.request.TenantID), configuration)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if n != 1 {
			return identity.FeatureReceipt{}, identity.ConflictError{}
		}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	effect, err := p.owner.sealEffect(ctx, core, now)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	n, err := w.Exec(ctx, `INSERT INTO identity_api_keys.deletion_checkpoints(tenant_id,cascade_id,generation,user_id,version,state) VALUES($1,$2,$3::numeric,$4,$5::numeric,$6) ON CONFLICT(tenant_id,cascade_id,generation) DO UPDATE SET version=EXCLUDED.version,state=EXCLUDED.state WHERE identity_api_keys.deletion_checkpoints.user_id=EXCLUDED.user_id AND identity_api_keys.deletion_checkpoints.version=$7::numeric`, string(p.request.TenantID), string(p.request.CascadeID), decimal(p.request.Generation), string(p.request.UserID), decimal(core.Version), effect.Wire, decimal(version))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	p.effect = &effect
	if err := p.persistEffect(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: kernel.APIKeyDeletionRevokeOperation(), BeforeVersion: version, AfterVersion: version + 1}, nil
}

func (p *deletionPhase) readProgress(ctx context.Context, w kernel.Work) (deletionEffect, bool, error) {
	rows, err := w.Query(ctx, `SELECT version::text,state FROM identity_api_keys.deletion_checkpoints WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::numeric AND user_id=$4 FOR UPDATE`, string(p.request.TenantID), string(p.request.CascadeID), decimal(p.request.Generation), string(p.request.UserID))
	if err != nil {
		return deletionEffect{}, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return deletionEffect{}, false, rows.Err()
	}
	var version string
	var wire []byte
	if err := rows.Scan(&version, &wire); err != nil {
		return deletionEffect{}, false, err
	}
	if rows.Next() || rows.Err() != nil {
		return deletionEffect{}, false, identity.UnavailableError{}
	}
	effect, err := p.owner.readEffect(ctx, wire, p.request, p.originalEvent)
	if err != nil {
		return deletionEffect{}, false, err
	}
	if version != decimal(effect.Core.Version) {
		return deletionEffect{}, false, identity.ConflictError{}
	}
	return effect, true, nil
}

func (p *deletionPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if c != p.command || p.effect == nil {
		return apikey.ErrInvalid
	}
	if err := p.admit(ctx, w); err != nil {
		return err
	}
	x, exists, err := p.readProgress(ctx, w)
	if err != nil {
		return err
	}
	if !exists || !bytes.Equal(x.Wire, p.effect.Wire) {
		return identity.ConflictError{}
	}
	return nil
}

func (p *deletionPhase) persistEffect(ctx context.Context, w kernel.Work) error {
	b, fingerprint, generation, err := w.FeatureCommandIdentity(p)
	if err != nil || b != p.binding || generation == 0 || fingerprint == ([32]byte{}) || p.effect == nil {
		return apikey.ErrInvalid
	}
	bound, err := json.Marshal(storedBinding(b))
	if err != nil {
		return apikey.ErrInvalid
	}
	n, err := w.Exec(ctx, `INSERT INTO identity_api_keys.command_effects(command_id,tenant_id,key_id,binding,fingerprint,generation,record) VALUES($1,$2,$3,$4,$5,$6::numeric,$7)`, string(b.CommandID), string(b.TenantID), b.RecordID, bound, fingerprint[:], decimal(generation), p.effect.Wire)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *deletionPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, f, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || f.Operation != kernel.APIKeyDeletionRevokeOperation() || life.BeforeVersion != p.request.ExpectedCheckpointVersion || life.AfterVersion != p.request.ExpectedCheckpointVersion+1 {
		return kernel.RecoveryUnknown, apikey.ErrInvalid
	}
	rows, err := w.Query(ctx, `SELECT binding,record FROM identity_api_keys.command_effects WHERE command_id=$1 AND tenant_id=$2 AND key_id=$3`, string(b.CommandID), string(b.TenantID), b.RecordID)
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
	var bound, wire []byte
	if err := rows.Scan(&bound, &wire); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	want, _ := json.Marshal(storedBinding(b))
	effect, err := p.owner.readEffect(ctx, wire, p.request, p.originalEvent)
	if err != nil || !bytes.Equal(want, bound) || effect.Core.Request != deletionWire(p.request) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}

func (p *deletionPhase) result(ctx context.Context, receipt identity.CommandResult, executionErr error) (apikey.DeletionKeyResult, error) {
	out := apikey.DeletionKeyResult{State: apikey.DeletionKeysPending, Receipt: receipt}
	if receipt.Outcome == identity.CommitOutcomeUnknown || receipt.Outcome == identity.CommitOutcomeInProgress {
		out.State = apikey.DeletionKeysOutcomeUnknown
		return out, ErrDeletionOutcomeUnknown
	}
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, nativeError(ctx, executionErr)
	}
	var bound, wire []byte
	err := p.owner.primary.pool.Raw().QueryRow(ctx, `SELECT binding,record FROM identity_api_keys.command_effects WHERE command_id=$1 AND tenant_id=$2 AND key_id=$3`, string(p.binding.CommandID), string(p.binding.TenantID), p.binding.RecordID).Scan(&bound, &wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrRetryHorizonExpired
	}
	want, _ := json.Marshal(storedBinding(p.binding))
	if err != nil || !bytes.Equal(bound, want) {
		out.State = apikey.DeletionKeysOutcomeUnknown
		return out, ErrDeletionOutcomeUnknown
	}
	effect, err := p.owner.readEffect(ctx, wire, p.request, p.originalEvent)
	if err != nil || effect.Core.Request != deletionWire(p.request) {
		out.State = apikey.DeletionKeysOutcomeUnknown
		return out, ErrDeletionOutcomeUnknown
	}
	out.CheckpointVersion = effect.Core.Version
	for _, change := range effect.Core.Changes {
		if change.AfterVersion != change.BeforeVersion {
			out.Revoked++
		}
	}
	if effect.Core.Complete {
		ack, err := p.owner.authenticateEffect(effect, p.request, p.originalEvent)
		if err != nil {
			out.State = apikey.DeletionKeysOutcomeUnknown
			return out, ErrDeletionOutcomeUnknown
		}
		out.State = apikey.DeletionKeysApplied
		out.Acknowledgement = ack
	}
	return out, executionErr
}
