package postgres

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"reflect"
	"strconv"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

var _ kernel.FeatureCommitContributor = (*administrativeRevocationPhase)(nil)
var _ kernel.RequestKeyRecoveryContributor = (*administrativeRevocationPhase)(nil)

const administrativeRevocationAudit = "identity.api_key.delete"

func (p *administrativeRevocationPhase) plan() (kernel.CommandPlan, error) {
	b, op := p.binding, administrativeRevocationOperation()
	life := kernel.LifecyclePlan{EventType: "api_key.revoked.v1", BeforeVersion: p.request.ExpectedVersion, AfterVersion: p.request.ExpectedVersion + 1}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: p.started, Action: administrativeRevocationAudit, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "api_key", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "api_key", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, "api_key", seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	plan := kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: "api_key", Lifecycle: &life, Audits: []kernel.AuditPlan{{EventType: administrativeRevocationAudit, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", RetentionPolicyVersion: 1, BindingDigest: digest}}}
	return p.coordinator.PrepareCommandPlan(b, p.command, plan)
}

func (p *administrativeRevocationPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.service == nil {
		return apikey.ErrInvalid
	}
	op := administrativeRevocationOperation()
	life := kernel.LifecyclePlan{EventType: "api_key.revoked.v1", BeforeVersion: p.request.ExpectedVersion, AfterVersion: p.request.ExpectedVersion + 1}
	if c != p.command || p.request.Validate() != nil || p.binding.ValidateFor(op) != nil || p.binding.UserID != p.request.UserID || p.binding.RecordID != string(p.request.KeyID) || plan.Feature == nil || *plan.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}) || plan.SubjectType != "api_key" || plan.Lifecycle == nil || *plan.Lifecycle != life || len(plan.Audits) != 1 || plan.Audits[0].EventType != administrativeRevocationAudit || !plan.Audits[0].Required || plan.Audits[0].RequiredRecordCount != 1 || plan.Audits[0].RetentionClass != "protected" || plan.CommandCounters != nil || plan.RiskEvidence != nil || plan.Capability != nil || plan.OTP != nil || plan.Delivery != nil {
		return apikey.ErrInvalid
	}
	spec, ok := c.Feature()
	if !ok || spec.Binding != p.binding || spec.Operation != op || !reflect.DeepEqual(spec.Fields, p.fields) {
		return apikey.ErrInvalid
	}
	if p.before.ID != p.request.KeyID || p.before.Version != p.request.ExpectedVersion || p.after.Version != p.before.Version+1 || p.before.Owner.Spec().UserID != p.request.UserID || !p.before.Owner.SameIdentity(p.after.Owner) || p.after.Status != apikey.KeyRevoked || len(p.after.Grant) != 0 {
		return apikey.ErrInvalid
	}
	return nil
}

func (p *administrativeRevocationPhase) requireActor(ctx context.Context, w kernel.Work, c identity.Command) error {
	original := p.observed.Session
	actor, err := original.Bindings()
	if err != nil || identity.ActorID(actor.UserID) != p.binding.ActorID || actor.TenantID != p.binding.TenantID {
		return apikey.ErrDenied
	}
	bearer, ok := c.SessionToken()
	if !ok {
		return apikey.ErrDenied
	}
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		return apikey.ErrDenied
	}
	key, ok := p.service.config().LookupKeys[actor.Lookup.KeyVersion]
	if !ok {
		return apikey.ErrDenied
	}
	digest, err := token.Digest(key, string(actor.TenantID))
	if err != nil || digest.KeyVersion != actor.Lookup.KeyVersion || subtle.ConstantTimeCompare(digest.Sum[:], actor.Lookup.Sum[:]) != 1 {
		return apikey.ErrDenied
	}
	// This local lookup binding derives only the actual actor's original
	// expectations. The immutable command remains target-scoped; Work's explicit
	// Actor guards independently enforce that actor instead of borrowing the owner.
	actorBinding := p.binding
	actorBinding.UserID = actor.UserID
	directory, credential, policy, err := sessionpg.OriginalSessionAdmission(p.service.config().Profile, original, actorBinding)
	if err != nil {
		return apikey.ErrDenied
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
		return err
	}
	return sessionpg.RequireSession(ctx, w, p.service.config().Session, original)
}

func (p *administrativeRevocationPhase) admit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if c != p.command {
		return apikey.ErrDenied
	}
	if _, _, _, err := w.FeatureScope(p); err != nil {
		return err
	}
	if err := p.requireActor(ctx, w, c); err != nil {
		return err
	}
	// The native actor credential guard includes active actor status. Do not
	// require active target status: this operation must revoke suspended owners.
	rows, err := w.Query(ctx, `SELECT authority_version::text,configuration_digest,enabled FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2 FOR UPDATE`, string(p.binding.TenantID), p.authority.ConfigurationID)
	if err != nil {
		return err
	}
	var version string
	var actual []byte
	var enabled bool
	if !rows.Next() {
		rows.Close()
		return apikey.ErrDenied
	}
	if err := rows.Scan(&version, &actual, &enabled); err != nil {
		rows.Close()
		return err
	}
	if rows.Next() || rows.Err() != nil {
		rows.Close()
		return identity.UnavailableError{}
	}
	rows.Close()
	expected := p.authority.Version
	if p.applied {
		expected++
	}
	want, err := configurationDigest(p.service.authorityConfiguration(p.service.config().Configuration))
	if err != nil || !enabled || version != strconv.FormatUint(expected, 10) || !bytes.Equal(actual, want[:]) {
		return apikey.ErrDenied
	}
	if p.retained {
		if err := p.service.requireRetainedTerminalAuthority(ctx, w, p.binding.TenantID, expected); err != nil {
			return err
		}
	}
	keyRows, err := w.Query(ctx, `SELECT record FROM identity_api_keys.keys WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3 AND user_id=$4 FOR UPDATE`, string(p.binding.TenantID), p.authority.ConfigurationID, string(p.request.KeyID), string(p.request.UserID))
	if err != nil {
		return err
	}
	var record []byte
	if !keyRows.Next() {
		keyRows.Close()
		return apikey.ErrDenied
	}
	if err := keyRows.Scan(&record); err != nil {
		keyRows.Close()
		return err
	}
	if keyRows.Next() || keyRows.Err() != nil {
		keyRows.Close()
		return identity.UnavailableError{}
	}
	keyRows.Close()
	expectedWire := p.beforeWire
	if p.applied {
		expectedWire = p.afterWire
	}
	if !bytes.Equal(record, expectedWire) {
		return identity.ConflictError{}
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if p.observed.ValidateAt(at) != nil || at.Before(p.verified) || !at.Before(p.until) {
		return apikey.ErrDenied
	}
	return nil
}

func (p *administrativeRevocationPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.admit(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	n, err := w.Exec(ctx, `UPDATE identity_api_keys.keys SET record=$4 WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3 AND record=$5 AND user_id=$6`, string(p.binding.TenantID), p.authority.ConfigurationID, string(p.request.KeyID), p.afterWire, p.beforeWire, string(p.request.UserID))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	n, err = w.Exec(ctx, `UPDATE identity_api_keys.configurations SET authority_version=authority_version+1 WHERE tenant_id=$1 AND configuration_id=$2 AND authority_version=$3::numeric`, string(p.binding.TenantID), p.authority.ConfigurationID, strconv.FormatUint(p.authority.Version, 10))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	p.applied = true
	if err := p.persistEffect(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: administrativeRevocationOperation(), BeforeVersion: p.before.Version, AfterVersion: p.after.Version}, nil
}
func (p *administrativeRevocationPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.admit(ctx, w, c)
}

type administrativeRevocationEffect struct {
	Schema                      uint16
	UserID                      identity.UserID
	KeyID                       apikey.KeyID
	BeforeVersion, AfterVersion uint64
}

func (p *administrativeRevocationPhase) persistEffect(ctx context.Context, w kernel.Work) error {
	b, fingerprint, generation, err := w.FeatureCommandIdentity(p)
	if err != nil || b != p.binding || fingerprint == ([32]byte{}) || generation == 0 {
		return apikey.ErrInvalid
	}
	bound, err := json.Marshal(storedBinding(b))
	if err != nil {
		return apikey.ErrInvalid
	}
	wire, err := json.Marshal(administrativeRevocationEffect{1, p.request.UserID, p.request.KeyID, p.before.Version, p.after.Version})
	if err != nil {
		return apikey.ErrInvalid
	}
	n, err := w.Exec(ctx, `INSERT INTO identity_api_keys.command_effects(command_id,tenant_id,key_id,binding,fingerprint,generation,record) VALUES($1,$2,$3,$4,$5,$6::numeric,$7)`, string(b.CommandID), string(b.TenantID), b.RecordID, bound, fingerprint[:], strconv.FormatUint(generation, 10), wire)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *administrativeRevocationPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || b.ValidateFor(administrativeRevocationOperation()) != nil || feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: administrativeRevocationOperation()}) || life.EventType != "api_key.revoked.v1" || life.BeforeVersion != p.request.ExpectedVersion || life.AfterVersion != p.request.ExpectedVersion+1 {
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
	want, err := json.Marshal(storedBinding(b))
	var effect administrativeRevocationEffect
	if err != nil || !bytes.Equal(want, bound) || decodeCanonical(wire, &effect) != nil || effect != (administrativeRevocationEffect{1, b.UserID, apikey.KeyID(b.RecordID), life.BeforeVersion, life.AfterVersion}) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}
