package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/faustbrian/go-audit"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-organization/postgres/credentialauthority"
	"github.com/jackc/pgx/v5"
)

const organizationArchiveAudit = "identity.api_key.organization_archive_revoke"
const organizationArchiveSubject = "api_key_organization_archive"
const organizationArchiveLifecycle = "api_key.organization_archive_revoked.v1"

func organizationArchiveOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/apikey", OperationID: "identity.apikey.organization-archive-revoke", SchemaID: "apikey-organization-archive-revoke-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

type organizationArchivePhase struct {
	owner        *OrganizationArchiveRevoker
	request      OrganizationArchiveRevocation
	actorVersion uint64
	epoch        credentialauthority.CredentialEpoch
	binding      identity.CommandBinding
	command      identity.Command
	coordinator  *kernel.Coordinator
	registry     *kernel.ContributorRegistry
	effect       []byte
}

var _ kernel.FeatureCommitContributor = (*organizationArchivePhase)(nil)

// organizationArchiveCore is the canonical nonsecret batch effect, stored as
// the checkpoint and as the original command effect for exact replay.
type organizationArchiveCore struct {
	Schema              uint16
	Request             OrganizationArchiveRevocation
	CredentialVersion   uint64
	Version             uint64
	CursorConfiguration string
	CursorKey           apikey.KeyID
	Processed, Revoked  uint64
	Batch               []apikey.KeyID
	Complete            bool
}

func (*organizationArchivePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/apikey/postgres", ContractID: "identity.apikey.organization-archive", Version: 1}
}
func (*organizationArchivePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{organizationArchiveOperation()}
}

func (p *organizationArchivePhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: organizationArchiveLifecycle, BeforeVersion: p.request.ExpectedCheckpointVersion, AfterVersion: p.request.ExpectedCheckpointVersion + 1}
}

func (p *organizationArchivePhase) plan() (kernel.CommandPlan, error) {
	b, op, life := p.binding, organizationArchiveOperation(), p.lifecycle()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: p.owner.primary.config().Clock.Now().UTC(), Action: organizationArchiveAudit, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: organizationArchiveSubject, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID, CausationID: string(b.CommandID)}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: decimal(b.PolicyVersion)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": organizationArchiveSubject, "aggregate.id": b.RecordID, "aggregate.before_version": decimal(life.BeforeVersion), "aggregate.after_version": decimal(life.AfterVersion), "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, organizationArchiveSubject, seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	plan := kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: organizationArchiveSubject, Lifecycle: &life, Audits: []kernel.AuditPlan{{EventType: organizationArchiveAudit, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", RetentionPolicyVersion: p.owner.config.RetentionPolicyVersion, BindingDigest: digest}}}
	return p.coordinator.PrepareCommandPlan(b, p.command, plan)
}

func (p *organizationArchivePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	op := organizationArchiveOperation()
	if p == nil || p.owner == nil || p.request.validate() != nil || c != p.command || p.binding.ValidateFor(op) != nil || p.actorVersion == 0 || plan.Feature == nil || *plan.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}) || plan.SubjectType != organizationArchiveSubject || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() || len(plan.Audits) != 1 || plan.Audits[0].EventType != organizationArchiveAudit || !plan.Audits[0].Required || plan.Audits[0].RequiredRecordCount != 1 || plan.RiskEvidence != nil || plan.CommandCounters != nil || plan.Capability != nil || plan.OTP != nil || plan.Delivery != nil {
		return apikey.ErrInvalid
	}
	x, ok := c.Feature()
	own, _ := p.command.Feature()
	if !ok || x.Binding != p.binding || x.Operation != op || !reflect.DeepEqual(x.Fields, own.Fields) {
		return apikey.ErrInvalid
	}
	return nil
}

// admit holds the actor epoch and, before any key row, the organization row
// at the observed credential epoch.
func (p *organizationArchivePhase) admit(ctx context.Context, w kernel.Work) error {
	if err := authority.RequireAuthority(ctx, w, p.owner.actorScope(), p.actorVersion, p.owner.primary.config().MaximumDuration); err != nil {
		return apikey.ErrDenied
	}
	if err := p.owner.epochs.RequireCredentialEpoch(ctx, w, p, p.epoch); err != nil {
		return apikey.ErrDenied
	}
	return nil
}

func (p *organizationArchivePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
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
	version := uint64(0)
	if exists {
		version = prior.Version
	}
	if version != p.request.ExpectedCheckpointVersion || exists && prior.Complete {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	primary := p.owner.primary
	profiles := []string{primary.config().Configuration.Spec().ID}
	if legacy := primary.config().LegacyConfiguration; legacy != (apikey.Configuration{}) {
		profiles = append(profiles, legacy.Spec().ID)
	}
	sort.Strings(profiles)
	// Keys reference their configuration row, so only present rows can hold
	// keys. Lock those, in ID order, before any key row.
	type locked struct {
		id, parent string
		digest     []byte
	}
	var present []locked
	for _, id := range profiles {
		rows, err := w.Query(ctx, `SELECT configuration_digest,authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2 FOR UPDATE`, string(p.request.TenantID), id)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		l := locked{id: id}
		found := rows.Next()
		if found {
			err = rows.Scan(&l.digest, &l.parent)
		}
		if err == nil && rows.Next() {
			err = identity.UnavailableError{}
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if found {
			present = append(present, l)
		}
	}
	retainedInstalled := make(map[string]bool)
	for _, l := range present {
		id, digest, parent := l.id, l.digest, l.parent
		profile, err := primary.selectedConfiguration(id, 0)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		want, err := configurationDigest(profile)
		if err != nil || !bytes.Equal(digest, want[:]) {
			return identity.FeatureReceipt{}, apikey.ErrDenied
		}
		if primary.retainsConfiguration(id) {
			epoch, err := positive(parent)
			if err != nil {
				return identity.FeatureReceipt{}, err
			}
			if retainedInstalled[id], err = primary.requireInstalledRetainedTerminalAuthority(ctx, w, p.request.TenantID, epoch); err != nil {
				return identity.FeatureReceipt{}, err
			}
		}
	}
	core := organizationArchiveCore{Schema: 1, Request: p.request, CredentialVersion: p.epoch.CredentialVersion, Version: version + 1, Batch: []apikey.KeyID{}}
	if exists {
		core.CursorConfiguration, core.CursorKey, core.Processed, core.Revoked = prior.CursorConfiguration, prior.CursorKey, prior.Processed, prior.Revoked
	}
	limit := int(p.owner.config.BatchSize)
	// Page only keys of a present configuration this revoker decodes: a key of
	// any other configuration (a leftover profile) stays denied by the epoch
	// and is never read, so it cannot poison a batch. Work.Query takes no
	// arrays, so the IN list carries one placeholder per configuration.
	args := []any{string(p.request.TenantID), string(p.request.OrganizationID), core.CursorConfiguration, string(core.CursorKey), int64(limit) + 1}
	placeholders := make([]string, 0, len(present))
	for _, l := range present {
		args = append(args, l.id)
		placeholders = append(placeholders, "$"+strconv.Itoa(len(args)))
	}
	if len(placeholders) == 0 {
		placeholders = append(placeholders, "NULL")
	}
	rows, err := w.Query(ctx, `SELECT configuration_id,key_id,record FROM identity_api_keys.keys WHERE tenant_id=$1 AND organization_id=$2 AND configuration_id IN (`+strings.Join(placeholders, ",")+`) AND (configuration_id,key_id)>($3,$4) ORDER BY configuration_id,key_id LIMIT $5 FOR UPDATE`, args...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	type entry struct {
		configuration string
		key           apikey.KeyID
		wire          []byte
	}
	entries := make([]entry, 0, limit+1)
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
	core.Complete = len(entries) <= limit
	if !core.Complete {
		entries = entries[:limit]
	}
	changed := make(map[string]bool)
	for _, e := range entries {
		before, config, err := primary.storedRecord(e.configuration, e.wire, retainedInstalled[e.configuration])
		if err != nil || before.ID != e.key {
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		after, revoked, err := retireOrganizationKey(before, config, p.request.TenantID, p.request.OrganizationID, p.epoch.CredentialVersion)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if revoked {
			wire, err := encodeRecord(after, config)
			if err != nil {
				return identity.FeatureReceipt{}, err
			}
			n, err := w.Exec(ctx, `UPDATE identity_api_keys.keys SET record=$5 WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3 AND organization_id=$4 AND record=$6`, string(p.request.TenantID), e.configuration, string(e.key), string(p.request.OrganizationID), wire, e.wire)
			if err != nil {
				return identity.FeatureReceipt{}, err
			}
			if n != 1 {
				return identity.FeatureReceipt{}, identity.ConflictError{}
			}
			changed[e.configuration] = true
			core.Revoked++
			core.Batch = append(core.Batch, e.key)
		}
		core.Processed++
		core.CursorConfiguration, core.CursorKey = e.configuration, e.key
	}
	for configuration := range changed {
		n, err := w.Exec(ctx, `UPDATE identity_api_keys.configurations SET authority_version=authority_version+1 WHERE tenant_id=$1 AND configuration_id=$2 AND authority_version<18446744073709551615::numeric`, string(p.request.TenantID), configuration)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if n != 1 {
			return identity.FeatureReceipt{}, identity.ConflictError{}
		}
	}
	wire, err := json.Marshal(core)
	if err != nil || len(wire) > maximumCommandEffectBytes {
		return identity.FeatureReceipt{}, apikey.ErrInvalid
	}
	n, err := w.Exec(ctx, `INSERT INTO identity_api_keys.organization_archive_checkpoints(tenant_id,organization_id,credential_version,version,state) VALUES($1,$2,$3::numeric,$4::numeric,$5) ON CONFLICT(tenant_id,organization_id,credential_version) DO UPDATE SET version=EXCLUDED.version,state=EXCLUDED.state WHERE identity_api_keys.organization_archive_checkpoints.version=$6::numeric`, string(p.request.TenantID), string(p.request.OrganizationID), decimal(p.epoch.CredentialVersion), decimal(core.Version), wire, decimal(version))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	p.effect = wire
	if err := p.persistEffect(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: organizationArchiveOperation(), BeforeVersion: version, AfterVersion: version + 1}, nil
}

func (p *organizationArchivePhase) readProgress(ctx context.Context, w kernel.Work) (organizationArchiveCore, bool, error) {
	rows, err := w.Query(ctx, `SELECT version::text,state FROM identity_api_keys.organization_archive_checkpoints WHERE tenant_id=$1 AND organization_id=$2 AND credential_version=$3::numeric FOR UPDATE`, string(p.request.TenantID), string(p.request.OrganizationID), decimal(p.epoch.CredentialVersion))
	if err != nil {
		return organizationArchiveCore{}, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return organizationArchiveCore{}, false, rows.Err()
	}
	var version string
	var wire []byte
	if err := rows.Scan(&version, &wire); err != nil {
		return organizationArchiveCore{}, false, err
	}
	if rows.Next() || rows.Err() != nil {
		return organizationArchiveCore{}, false, identity.UnavailableError{}
	}
	core, err := decodeOrganizationArchiveCore(wire)
	if err != nil || version != decimal(core.Version) || core.CredentialVersion != p.epoch.CredentialVersion || core.Request.TenantID != p.request.TenantID || core.Request.OrganizationID != p.request.OrganizationID {
		return organizationArchiveCore{}, false, identity.UnavailableError{}
	}
	return core, true, nil
}

func decodeOrganizationArchiveCore(wire []byte) (organizationArchiveCore, error) {
	var core organizationArchiveCore
	if len(wire) == 0 || len(wire) > maximumCommandEffectBytes || decodeCanonical(wire, &core) != nil || core.Schema != 1 || core.Version == 0 || core.CredentialVersion == 0 || core.Batch == nil {
		return organizationArchiveCore{}, identity.UnavailableError{}
	}
	return core, nil
}

func (p *organizationArchivePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if c != p.command || p.effect == nil {
		return apikey.ErrInvalid
	}
	if err := p.admit(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, `SELECT state FROM identity_api_keys.organization_archive_checkpoints WHERE tenant_id=$1 AND organization_id=$2 AND credential_version=$3::numeric FOR UPDATE`, string(p.request.TenantID), string(p.request.OrganizationID), decimal(p.epoch.CredentialVersion))
	var wire []byte
	if err := scanSourceAuthorityRow(rows, err, &wire); err != nil {
		return err
	}
	if !bytes.Equal(wire, p.effect) {
		return identity.ConflictError{}
	}
	return nil
}

func (p *organizationArchivePhase) persistEffect(ctx context.Context, w kernel.Work) error {
	b, fingerprint, generation, err := w.FeatureCommandIdentity(p)
	if err != nil || b != p.binding || generation == 0 || fingerprint == ([32]byte{}) || p.effect == nil {
		return apikey.ErrInvalid
	}
	bound, err := json.Marshal(storedBinding(b))
	if err != nil {
		return apikey.ErrInvalid
	}
	n, err := w.Exec(ctx, `INSERT INTO identity_api_keys.command_effects(command_id,tenant_id,key_id,binding,fingerprint,generation,record) VALUES($1,$2,$3,$4,$5,$6::numeric,$7)`, string(b.CommandID), string(b.TenantID), b.RecordID, bound, fingerprint[:], decimal(generation), p.effect)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *organizationArchivePhase) originalCore(ctx context.Context, query func(string, ...any) ([]byte, []byte, error)) (organizationArchiveCore, error) {
	bound, wire, err := query(`SELECT binding,record FROM identity_api_keys.command_effects WHERE command_id=$1 AND tenant_id=$2 AND key_id=$3`, string(p.binding.CommandID), string(p.binding.TenantID), p.binding.RecordID)
	if err != nil {
		return organizationArchiveCore{}, err
	}
	want, _ := json.Marshal(storedBinding(p.binding))
	core, err := decodeOrganizationArchiveCore(wire)
	if err != nil || !bytes.Equal(bound, want) || core.Request != p.request {
		return organizationArchiveCore{}, identity.UnavailableError{}
	}
	return core, nil
}

func (p *organizationArchivePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, f, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || f.Operation != organizationArchiveOperation() || life != p.lifecycle() {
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
	if _, err := p.originalCore(ctx, func(string, ...any) ([]byte, []byte, error) { return bound, wire, nil }); err != nil {
		return kernel.RecoveryUnknown, err
	}
	return kernel.RecoveryCommitted, nil
}

func (p *organizationArchivePhase) result(ctx context.Context, receipt identity.CommandResult, executionErr error) (OrganizationArchiveResult, error) {
	out := OrganizationArchiveResult{Receipt: receipt, State: OrganizationArchivePending}
	if receipt.Outcome == identity.CommitOutcomeUnknown || receipt.Outcome == identity.CommitOutcomeInProgress {
		out.State = OrganizationArchiveOutcomeUnknown
		return out, ErrOrganizationArchiveOutcomeUnknown
	}
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, nativeError(ctx, executionErr)
	}
	core, err := p.originalCore(ctx, func(sql string, args ...any) ([]byte, []byte, error) {
		var bound, wire []byte
		err := p.owner.primary.pool.Raw().QueryRow(ctx, sql, args...).Scan(&bound, &wire)
		return bound, wire, err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		// Effects commit with their batch, so a committed batch without one
		// was purged after its retry horizon.
		return OrganizationArchiveResult{Receipt: receipt}, ErrRetryHorizonExpired
	}
	if err != nil {
		out.State = OrganizationArchiveOutcomeUnknown
		return out, ErrOrganizationArchiveOutcomeUnknown
	}
	out.CheckpointVersion, out.CredentialVersion, out.Revoked = core.Version, core.CredentialVersion, uint64(len(core.Batch))
	if core.Complete {
		out.State = OrganizationArchiveComplete
	}
	return out, executionErr
}
