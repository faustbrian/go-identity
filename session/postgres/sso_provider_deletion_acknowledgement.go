package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

const ssoProviderDeletionSessionConsumer = "identity/session"

// SSOProviderDeletionAcknowledgementOperation is the terminal checkpoint of
// the session consumer. It does not change the provider or other consumers.
func SSOProviderDeletionAcknowledgementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.session-ack",
		SchemaID: "sso-provider-deletion-session-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// SSOProviderDeletionAcknowledgementDescriptor pins the native SSO contributor
// that must lock and prove the original manifest and all required streams.
func SSOProviderDeletionAcknowledgementDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-session-ack", Version: 1}
}

// SSOProviderDeletionAcknowledgementTransition is the first and only terminal
// session checkpoint for this generation, not the provider's transition.
func SSOProviderDeletionAcknowledgementTransition() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "sso.provider_session_settlement.acknowledged.v1", BeforeVersion: 0, AfterVersion: 1}
}

// SSOProviderDeletionAcknowledgementScope binds the terminal session checkpoint
// to the provider, owning organization and exact cascade generation. It is not
// evidence by itself. Work supplies the tenant and actor.
type SSOProviderDeletionAcknowledgementScope struct {
	OrganizationID string
	ProviderID     string
	CascadeID      identity.CascadeID
	Generation     uint64
}

// Fields returns the exact immutable command scope. A successor's failed
// predecessor, if present, is a separate coordinator-owned command field.
func (s SSOProviderDeletionAcknowledgementScope) Fields() []identity.FeatureField {
	return []identity.FeatureField{
		{Name: "provider.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.OrganizationID}},
		{Name: "provider.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.ProviderID}},
		{Name: "provider.cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.CascadeID)}},
		{Name: "provider.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.Generation}},
	}
}

// SSOProviderDeletionAcknowledgementEvidence is supplied only by the pinned
// SSO Work contributor after its exact primary locks. IDPRevision is zero
// only when the immutable source manifest excludes IdP.
type SSOProviderDeletionAcknowledgementEvidence struct {
	EventID          string
	EventSchemaMajor uint16
	EventSchemaMinor uint16
	ContractVersion  uint32
	SPRevision       uint64
	IDPRevision      uint64
}

func (s SSOProviderDeletionAcknowledgementScope) cascadeBytes() ([]byte, error) {
	if !scopeID(s.OrganizationID) || !scopeID(s.ProviderID) || s.Generation == 0 {
		return nil, identity.InvalidInputError{Field: "provider_deletion_acknowledgement_scope"}
	}
	if _, err := identity.ParseCascadeID(string(s.CascadeID)); err != nil {
		return nil, identity.InvalidInputError{Field: "provider_deletion_acknowledgement_scope"}
	}
	return base64.RawURLEncoding.Strict().DecodeString(string(s.CascadeID))
}

func (s SSOProviderDeletionAcknowledgementScope) matchesWork(b identity.CommandBinding, f kernel.FeatureRegistration, t kernel.LifecyclePlan) bool {
	return f.Contributor == SSOProviderDeletionAcknowledgementDescriptor() &&
		f.Operation == SSOProviderDeletionAcknowledgementOperation() && t == SSOProviderDeletionAcknowledgementTransition() &&
		scopeID(string(b.TenantID)) && b.ActorKind == authorization.SubjectUser && b.UserID != "" &&
		b.ActorID == identity.ActorID(b.UserID) && b.RecordID == string(s.CascadeID)
}

func (s SSOProviderDeletionAcknowledgementScope) matchesCommand(c identity.Command, binding identity.CommandBinding) bool {
	spec, ok := c.Feature()
	return ok && spec.Binding == binding && spec.Operation == SSOProviderDeletionAcknowledgementOperation() && s.matchesFields(spec.Fields)
}

func (s SSOProviderDeletionAcknowledgementScope) matchesFields(fields []identity.FeatureField) bool {
	for _, expected := range s.Fields() {
		found := false
		for _, field := range fields {
			if field.Name == expected.Name && field.Value.Kind == expected.Value.Kind &&
				field.Value.Text == expected.Value.Text && field.Value.Uint64 == expected.Value.Uint64 {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (s SSOProviderDeletionAcknowledgementScope) matchesObservationWork(b identity.CommandBinding, feature kernel.FeatureRegistration,
	transition kernel.LifecyclePlan, spec identity.FeatureCommandSpec,
) bool {
	// The kernel's StageProviderDeletionSettlement binds the provider record,
	// unlike the existing cascade-bound checkpoint and successor readers.
	settlement := identity.FeatureOperation{
		Owner: "sso", OperationID: "identity.sso.provider-deletion.settle",
		SchemaID: "sso-provider-deletion-settlement-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential,
	}
	if feature.Operation.OperationID == settlement.OperationID {
		descriptor := kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-settlement", Version: 1}
		return feature.Operation == settlement && feature.Contributor == descriptor && spec.Operation == settlement &&
			spec.Binding == b && b.ValidateFor(settlement) == nil && b.RecordID == s.ProviderID && s.Generation == 1 &&
			transition.EventType == "enterprise_provider.deleted.v1" && transition.BeforeVersion > 0 &&
			settlement.ValidateRecordVersions(transition.BeforeVersion, transition.AfterVersion) == nil && s.matchesFields(spec.Fields)
	}
	return spec.Binding == b && feature.Operation.Owner == "sso" && feature.Contributor.Owner == "sso/postgres" &&
		b.RecordID == string(s.CascadeID) && s.matchesFields(spec.Fields)
}

// ApplySSOProviderDeletionAcknowledgement stages the session owner's terminal
// checkpoint and its canonical acknowledgement in one row in the caller's
// existing Work. The pinned SSO participant first proves the locked tombstone,
// original trigger, exact pending contract and every frozen stream. No current
// policy or absent source may replace that proof. A caller must not publish a
// provisional acknowledgement before the coordinator confirms the commit.
func (r *Repository) ApplySSOProviderDeletionAcknowledgement(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor,
	command identity.Command, scope SSOProviderDeletionAcknowledgementScope, proof SSOProviderDeletionAcknowledgementEvidence,
	version uint32, key identity.LifecycleAcknowledgementEvidenceKey,
) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	b, feature, transition, err := w.FeatureScope(owner)
	if r == nil || ctx == nil || err != nil || !scope.matchesWork(b, feature, transition) || !scope.matchesCommand(command, b) {
		return zero, identity.ForbiddenError{}
	}
	rawCascade, err := scope.cascadeBytes()
	if err != nil || proof.SPRevision == 0 || proof.SPRevision > math.MaxInt64 || proof.IDPRevision > math.MaxInt64 ||
		proof.EventSchemaMajor != 1 || proof.EventSchemaMinor != 0 || proof.ContractVersion == 0 {
		return zero, identity.ForbiddenError{}
	}
	rawCommand, err := providerDeletionIssuanceBytes(b.CommandID)
	if err != nil {
		return zero, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: ssoProviderDeletionSessionConsumer,
		ContractVersion: proof.ContractVersion, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: proof.EventID, EventSchemaMajor: proof.EventSchemaMajor, EventSchemaMinor: proof.EventSchemaMinor,
		CheckpointVersion: transition.AfterVersion, MutationVersion: transition.AfterVersion,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro(),
	}, key)
	if err != nil || version == 0 || ack.Record().EvidenceKeyVersion != version {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	const insert = `.sso_provider_deletion_acknowledgements
 (tenant_id,organization_id,provider_id,cascade_id,generation,command_id,sp_revision,idp_revision,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3,$4,$5::numeric,$6,$7,NULLIF($8::bigint,0),$9,$10,$11)
 ON CONFLICT (tenant_id,cascade_id,generation) DO NOTHING`
	n, err := w.Exec(ctx, "INSERT INTO "+r.schema+insert, string(b.TenantID), scope.OrganizationID, scope.ProviderID,
		rawCascade, strconv.FormatUint(scope.Generation, 10), rawCommand, int64(proof.SPRevision),
		int64(proof.IDPRevision), now, int64(version), wire)
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: feature.Operation, BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}, nil
}

// SSOProviderDeletionAcknowledgementReceipt is the read-back of one durable
// session transition. The checkpoint revisions are stored alongside the
// canonical acknowledgement; use the verifier and original manifest before
// consuming it. It is not authority to close the provider.
type SSOProviderDeletionAcknowledgementReceipt struct {
	Acknowledgement identity.LifecycleAcknowledgementV1
	CommandID       identity.CommandID
	SPRevision      uint64
	IDPRevision     uint64
}

const selectSSOProviderDeletionAcknowledgement = `.sso_provider_deletion_acknowledgements
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND cascade_id=$4 AND generation=$5::numeric`

type storedSSOProviderDeletionAcknowledgement struct {
	command, wire []byte
	sp, version   int64
	idp           *int64
	occurred      time.Time
}

func (r *Repository) ssoProviderDeletionAcknowledgementSelect() string {
	return "SELECT command_id,acknowledgement,sp_revision,idp_revision,occurred_at,key_version FROM " + r.schema + selectSSOProviderDeletionAcknowledgement
}

func (s *storedSSOProviderDeletionAcknowledgement) scan(row pgx.Row) error {
	return row.Scan(&s.command, &s.wire, &s.sp, &s.idp, &s.occurred, &s.version)
}

func (s storedSSOProviderDeletionAcknowledgement) verify(scope SSOProviderDeletionAcknowledgementScope,
	keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey,
) (SSOProviderDeletionAcknowledgementReceipt, error) {
	var zero SSOProviderDeletionAcknowledgementReceipt
	if len(s.command) != 16 || s.sp <= 0 || (s.idp != nil && *s.idp <= 0) || s.version <= 0 || s.version > math.MaxUint32 {
		return zero, identity.UnavailableError{}
	}
	command, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(s.command))
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	key, ok := keys[uint32(s.version)]
	if !ok {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(s.wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	record := ack.Record()
	if record.CascadeID != scope.CascadeID || record.Generation != scope.Generation || record.ConsumerID != ssoProviderDeletionSessionConsumer ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 1 || record.MutationVersion != 1 ||
		record.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || record.EventSchemaMajor != 1 || record.EventSchemaMinor != 0 ||
		record.OccurredAtMicroseconds != s.occurred.UnixMicro() || record.EvidenceKeyVersion != uint32(s.version) {
		return zero, identity.UnavailableError{}
	}
	read := SSOProviderDeletionAcknowledgementReceipt{Acknowledgement: ack, CommandID: command, SPRevision: uint64(s.sp)}
	if s.idp != nil {
		read.IDPRevision = uint64(*s.idp) // #nosec G115 -- the stored revisions are checked positive after the read.
	}
	return read, nil
}

// ObserveSSOProviderDeletionAcknowledgement reads signature-verified evidence
// from the session owner's primary; it does not check provider authorization.
// Only the provider owner may disclose the evidence after current scope and
// original manifest/trigger checks. Missing evidence is ErrRecordAbsent;
// a missing retained signing key or invalid persisted evidence is unavailable.
// Keys is a read-only snapshot supplied by the composition root.
func (r *Repository) ObserveSSOProviderDeletionAcknowledgement(ctx context.Context, tenant identity.TenantID,
	scope SSOProviderDeletionAcknowledgementScope, keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey,
) (SSOProviderDeletionAcknowledgementReceipt, error) {
	var zero SSOProviderDeletionAcknowledgementReceipt
	raw, err := scope.cascadeBytes()
	if r == nil || r.pool == nil || ctx == nil || err != nil || !scopeID(string(tenant)) {
		return zero, identity.InvalidInputError{Field: "provider_deletion_acknowledgement_scope"}
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	var stored storedSSOProviderDeletionAcknowledgement
	err = stored.scan(r.pool.Raw().QueryRow(ctx, r.ssoProviderDeletionAcknowledgementSelect(),
		string(tenant), scope.OrganizationID, scope.ProviderID, raw, strconv.FormatUint(scope.Generation, 10)))
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrRecordAbsent
	}
	if err != nil {
		return zero, readError(ctx, err)
	}
	return stored.verify(scope, keys)
}

// ObserveSSOProviderDeletionAcknowledgementInWork locks and verifies the session
// receipt inside the provider owner's existing protected Apply. It uses that
// exact invocation's tenant and command scope. It makes no provider-authority
// decisions and cannot change the session checkpoint. A missing receipt is
// ErrRecordAbsent, not an acknowledgement.
func (r *Repository) ObserveSSOProviderDeletionAcknowledgementInWork(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, scope SSOProviderDeletionAcknowledgementScope,
	keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey,
) (SSOProviderDeletionAcknowledgementReceipt, error) {
	var zero SSOProviderDeletionAcknowledgementReceipt
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	b, feature, transition, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	raw, invalid := scope.cascadeBytes()
	if r == nil || r.pool == nil || ctx == nil || err != nil || invalid != nil || !ok ||
		!scope.matchesObservationWork(b, feature, transition, spec) {
		return zero, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	stored, err := r.readSSOProviderDeletionAcknowledgementInWork(ctx, w.Query, b.TenantID, scope, raw)
	if err != nil {
		return zero, err
	}
	return stored.verify(scope, keys)
}

func (r *Repository) readSSOProviderDeletionAcknowledgementInWork(ctx context.Context,
	query func(context.Context, string, ...any) (*kernel.WorkRows, error), tenant identity.TenantID,
	scope SSOProviderDeletionAcknowledgementScope, raw []byte,
) (storedSSOProviderDeletionAcknowledgement, error) {
	var stored storedSSOProviderDeletionAcknowledgement
	rows, err := query(ctx, r.ssoProviderDeletionAcknowledgementSelect()+" FOR SHARE",
		string(tenant), scope.OrganizationID, scope.ProviderID, raw, strconv.FormatUint(scope.Generation, 10))
	if err != nil {
		return stored, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return stored, err
		}
		return stored, ErrRecordAbsent
	}
	if err := stored.scan(rows); err != nil {
		return storedSSOProviderDeletionAcknowledgement{}, err
	}
	if rows.Next() || rows.Err() != nil {
		return storedSSOProviderDeletionAcknowledgement{}, identity.UnavailableError{}
	}
	return stored, nil
}

// RecoverSSOProviderDeletionAcknowledgement runs under the coordinator's
// exact original claim and journal lock. An acknowledgement for another
// command, even in the same generation, does not prove this command committed.
func (r *Repository) RecoverSSOProviderDeletionAcknowledgement(ctx context.Context, w kernel.RecoveryWork,
	owner kernel.FeatureExecutionContributor, scope SSOProviderDeletionAcknowledgementScope,
	keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey,
) (kernel.RecoveryStatus, error) {
	b, feature, transition, err := w.FeatureScope(owner)
	raw, invalid := scope.cascadeBytes()
	if r == nil || ctx == nil || err != nil || invalid != nil || !scope.matchesWork(b, feature, transition) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	command, err := providerDeletionIssuanceBytes(b.CommandID)
	if err != nil {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	stored, err := r.readSSOProviderDeletionAcknowledgementInWork(ctx, w.Query, b.TenantID, scope, raw)
	if errors.Is(err, ErrRecordAbsent) {
		return kernel.RecoveryNotCommitted, nil
	}
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if !bytes.Equal(stored.command, command) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if _, err := stored.verify(scope, keys); err != nil {
		return kernel.RecoveryUnknown, err
	}
	return kernel.RecoveryCommitted, nil
}
