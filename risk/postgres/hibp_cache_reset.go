package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/jackc/pgx/v5"
)

// HIBPCacheResetAuthorityConfig selects one explicitly provisioned opaque HIBP
// profile and immutable policy/configuration binding. Traffic cannot provision
// or reconfigure it. Cache revision is distinct from provider PolicyVersion.
// Install the separate empty schema and genesis migration before selection.
type HIBPCacheResetAuthorityConfig struct {
	Schema, ConfigurationVersion, PolicyID, AuthorityNamespace string
	ProfileID                                                  identity.SubjectID
	TenantID                                                   identity.TenantID
	PolicyVersion                                              uint64
	MaximumDuration                                            time.Duration
}

// HIBPCacheResetAuthority borrows only existing serial-use Coordinator Work.
// It opens no transaction, invokes no provider and owns no cache or retry loop.
// Concurrent invocations require distinct Work; configuration stays immutable.
type HIBPCacheResetAuthority struct {
	config HIBPCacheResetAuthorityConfig
	schema string
}

// NewHIBPCacheResetAuthority validates explicit composition without IO.
func NewHIBPCacheResetAuthority(c HIBPCacheResetAuthorityConfig) (*HIBPCacheResetAuthority, error) {
	if !validSchema(c.Schema) || !executorID(c.PolicyID) || !executorID(c.AuthorityNamespace) ||
		!executorID(c.ConfigurationVersion) || len(c.ConfigurationVersion) > 64 || c.PolicyVersion == 0 ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, risk.ErrInvalidPolicy
	}
	for _, id := range []string{string(c.ProfileID), string(c.TenantID)} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return nil, risk.ErrInvalidPolicy
		}
	}
	return &HIBPCacheResetAuthority{config: c, schema: pgx.Identifier{c.Schema}.Sanitize()}, nil
}

// Descriptor identifies the exact native domain participant, not a local cache.
func (*HIBPCacheResetAuthority) Descriptor() kernel.ContributorDescriptor {
	return kernel.HIBPCacheResetRegistration().Contributor
}

// FeatureOperations declares only the exact provisioned-profile cache reset.
func (*HIBPCacheResetAuthority) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{identity.HIBPCacheResetOperation()}
}

func (a *HIBPCacheResetAuthority) binding(b identity.CommandBinding) bool {
	if a == nil || b.ValidateFor(identity.HIBPCacheResetOperation()) != nil || b.ActorKind != authorization.SubjectServiceAccount ||
		b.TenantID != a.config.TenantID || b.RecordID != string(a.config.ProfileID) || b.PolicyID != a.config.PolicyID ||
		b.PolicyVersion != a.config.PolicyVersion || b.CorrelationID != string(b.CommandID) {
		return false
	}
	_, err := identity.ParseSubjectID(string(b.ActorID))
	return err == nil
}

// PrepareReset retains one independently allocated canonical event identity
// with the exact expected profile revision and freshly read actor epoch. This is
// immutable intent only, not current-state admission or permission to clear cache.
func (a *HIBPCacheResetAuthority) PrepareReset(b identity.CommandBinding, expected, actorEpoch uint64, directory kernel.DirectoryAuthorityAdmission) (identity.Command, error) {
	if !a.binding(b) || expected == 0 || expected == ^uint64(0) || actorEpoch == 0 || !validHIBPDirectory(directory, b.TenantID) {
		return identity.Command{}, risk.ErrInvalidEvidenceExecution
	}
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		return identity.Command{}, err
	}
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: identity.HIBPCacheResetOperation(), Binding: b, Fields: append([]identity.FeatureField{
		textField("hibp.configuration", a.config.ConfigurationVersion), uintField("hibp.revision", expected),
		uintField("hibp.actor-epoch", actorEpoch), textField("hibp.event-id", string(event)),
	}, hibpDirectoryFields(directory)...)})
}

func (a *HIBPCacheResetAuthority) decode(c identity.Command) (identity.FeatureCommandSpec, identity.LifecycleEventID, uint64, uint64, error) {
	s, event, epoch, before, _, err := a.decodeDirectory(c)
	return s, event, epoch, before, err
}

func (a *HIBPCacheResetAuthority) decodeDirectory(c identity.Command) (identity.FeatureCommandSpec, identity.LifecycleEventID, uint64, uint64, kernel.DirectoryAuthorityAdmission, error) {
	var directory kernel.DirectoryAuthorityAdmission
	s, ok := c.Feature()
	if !ok || s.Operation != identity.HIBPCacheResetOperation() || !a.binding(s.Binding) || len(s.Fields) != 7 {
		return s, "", 0, 0, directory, risk.ErrInvalidEvidenceExecution
	}
	var event identity.LifecycleEventID
	var epoch, before uint64
	for _, f := range s.Fields {
		if handled, valid := decodeHIBPDirectoryField(f, &directory); handled {
			if !valid {
				return s, "", 0, 0, directory, risk.ErrInvalidEvidenceExecution
			}
			continue
		}
		switch f.Name {
		case "hibp.configuration":
			if f.Value.Kind != identity.FeatureText || f.Value.Text != a.config.ConfigurationVersion {
				return s, "", 0, 0, directory, risk.ErrInvalidEvidenceExecution
			}
		case "hibp.revision":
			if f.Value.Kind != identity.FeatureUint64 || f.Value.Uint64 == 0 || f.Value.Uint64 == ^uint64(0) {
				return s, "", 0, 0, directory, risk.ErrInvalidEvidenceExecution
			}
			before = f.Value.Uint64
		case "hibp.actor-epoch":
			if f.Value.Kind != identity.FeatureUint64 || f.Value.Uint64 == 0 {
				return s, "", 0, 0, directory, risk.ErrInvalidEvidenceExecution
			}
			epoch = f.Value.Uint64
		case "hibp.event-id":
			var err error
			event, err = identity.ParseLifecycleEventID(f.Value.Text)
			if f.Value.Kind != identity.FeatureText || err != nil || string(event) == string(s.Binding.CommandID) {
				return s, "", 0, 0, directory, risk.ErrInvalidEvidenceExecution
			}
		default:
			return s, "", 0, 0, directory, risk.ErrInvalidEvidenceExecution
		}
	}
	directory.Query.TenantID = s.Binding.TenantID
	if !validHIBPDirectory(directory, s.Binding.TenantID) {
		return s, "", 0, 0, directory, risk.ErrInvalidEvidenceExecution
	}
	return s, event, epoch, before, directory, nil
}

// ValidateFeatureCommand binds exact original native intent, successor and
// required audit/canonical outbox declaration before any claim or mutation.
func (a *HIBPCacheResetAuthority) ValidateFeatureCommand(c identity.Command, p kernel.CommandPlan) error {
	s, event, _, before, err := a.decode(c)
	if err != nil || p.Feature == nil || *p.Feature != kernel.HIBPCacheResetRegistration() || p.SubjectType != "hibp_configuration" ||
		p.Lifecycle == nil || p.Lifecycle.EventType != string(identity.LifecycleHIBPCacheResetV1) || p.Lifecycle.EventIndex != 0 ||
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

func (a *HIBPCacheResetAuthority) requireActor(ctx context.Context, w kernel.Work, b identity.CommandBinding, epoch uint64) error {
	err := authority.RequireAuthority(ctx, w, authority.AuthorityScope{TenantID: authorization.TenantID(b.TenantID), PolicyNamespace: a.config.AuthorityNamespace, SubjectID: authorization.SubjectID(b.ActorID)}, epoch, a.config.MaximumDuration)
	if errors.Is(err, authority.ErrAuthorityDenied) {
		return identity.ForbiddenError{}
	}
	return err
}

func (a *HIBPCacheResetAuthority) profileArgs() []any {
	id, _ := base64.RawURLEncoding.DecodeString(string(a.config.ProfileID))
	return []any{string(a.config.TenantID), id, a.config.ConfigurationVersion, a.config.PolicyID, strconv.FormatUint(a.config.PolicyVersion, 10), a.config.AuthorityNamespace}
}

// ApplyFeature CASes the actual provisioned profile and retains immutable native
// effect evidence in the same Work. Required audit/outbox failure rolls both
// back. No in-memory cache or external provider is touched inside the transaction.
func (a *HIBPCacheResetAuthority) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	s, event, epoch, before, directory, err := a.decodeDirectory(c)
	if ctx == nil || err != nil || w.RequireFeatureCommand(ctx, a, c) != nil {
		return identity.FeatureReceipt{}, risk.ErrInvalidEvidenceExecution
	}
	b, reg, life, err := w.FeatureScope(a)
	if err != nil || b != s.Binding || reg != kernel.HIBPCacheResetRegistration() || life.BeforeVersion != before || life.AfterVersion != before+1 || life.CanonicalEventID != event {
		return identity.FeatureReceipt{}, risk.ErrInvalidEvidenceExecution
	}
	if err := a.requireActor(ctx, w, b, epoch); err != nil {
		return identity.FeatureReceipt{}, err
	}
	// Disabled, missing or advanced directory authority since Prepare refuses.
	if err := w.RequireActiveDirectoryAuthority(ctx, a, directory); err != nil {
		return identity.FeatureReceipt{}, err
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	eventID, _ := base64.RawURLEncoding.DecodeString(string(event))
	actor, _ := base64.RawURLEncoding.DecodeString(string(b.ActorID))
	args := append(a.profileArgs(), strconv.FormatUint(before, 10), strconv.FormatUint(before+1, 10), command, eventID, actor, strconv.FormatUint(epoch, 10))
	n, err := w.Exec(ctx, `UPDATE `+a.schema+`.hibp_cache_profiles SET revision=$8::text::numeric,last_command_id=$9,last_event_id=$10 WHERE tenant_id=$1 AND profile_id=$2 AND configuration_version=$3 AND policy_id=$4 AND policy_version=$5::text::numeric AND authority_namespace=$6 AND revision=$7::text::numeric`, args[:10]...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	_, err = w.Exec(ctx, `INSERT INTO `+a.schema+`.hibp_cache_resets(tenant_id,profile_id,configuration_version,policy_id,policy_version,authority_namespace,before_version,after_version,command_id,event_id,actor_id,actor_epoch) VALUES($1,$2,$3,$4,$5::text::numeric,$6,$7::text::numeric,$8::text::numeric,$9,$10,$11,$12::text::numeric)`, args...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: before, AfterVersion: before + 1}, nil
}

// CheckFeatureCommit rechecks current actor and the exact native effect after
// every provisional participant; a declared reset alone cannot reach publication.
func (a *HIBPCacheResetAuthority) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	s, event, epoch, before, err := a.decode(c)
	if err != nil {
		return err
	}
	b, reg, _, err := w.FeatureScope(a)
	if err != nil || b != s.Binding || reg != kernel.HIBPCacheResetRegistration() {
		return risk.ErrInvalidEvidenceExecution
	}
	if err := a.requireActor(ctx, w, b, epoch); err != nil {
		return err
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

type hibpResetQueryWork interface {
	Query(context.Context, string, ...any) (*kernel.WorkRows, error)
}

func (a *HIBPCacheResetAuthority) effect(ctx context.Context, w hibpResetQueryWork, b identity.CommandBinding, life kernel.LifecyclePlan) (kernel.RecoveryStatus, error) {
	command, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	args := append(a.profileArgs(), command)
	// Lock the current profile first, then read immutable history in a separate
	// statement snapshot. A joined row-lock read could otherwise observe a newly
	// committed profile but miss its same-transaction history after lock waiting.
	rows, err := w.Query(ctx, `SELECT revision::text FROM `+a.schema+`.hibp_cache_profiles WHERE tenant_id=$1 AND profile_id=$2 AND configuration_version=$3 AND policy_id=$4 AND policy_version=$5::text::numeric AND authority_namespace=$6 FOR SHARE`, args[:6]...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	var current string
	matched := rows.Next() && rows.Scan(&current) == nil
	if rows.Next() || rows.Err() != nil {
		matched = false
	}
	rows.Close()
	version, err := strconv.ParseUint(current, 10, 64)
	if !matched || err != nil || version == 0 {
		return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
	}
	rows, err = w.Query(ctx, `SELECT before_version::text,after_version::text,event_id,actor_id FROM `+a.schema+`.hibp_cache_resets WHERE tenant_id=$1 AND profile_id=$2 AND configuration_version=$3 AND policy_id=$4 AND policy_version=$5::text::numeric AND authority_namespace=$6 AND command_id=$7`, args...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	var before, after *string
	var event, actor []byte
	if !rows.Next() {
		if rows.Err() != nil {
			return kernel.RecoveryUnknown, rows.Err()
		}
		return kernel.RecoveryNotCommitted, nil
	}
	matched = rows.Scan(&before, &after, &event, &actor) == nil
	if rows.Next() || rows.Err() != nil {
		matched = false
	}
	if !matched {
		return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
	}
	eid, _ := base64.RawURLEncoding.DecodeString(string(life.CanonicalEventID))
	aid, _ := base64.RawURLEncoding.DecodeString(string(b.ActorID))
	if before != nil && after != nil && *before == strconv.FormatUint(life.BeforeVersion, 10) && *after == strconv.FormatUint(life.AfterVersion, 10) && version >= life.AfterVersion && bytes.Equal(event, eid) && bytes.Equal(actor, aid) {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
}

// RecoverParticipant proves the retained actual domain effect, including after
// later resets. Native history is immutable and is not another workflow journal.
// Missing profile/corrupt or foreign history is unknown, never guessed success.
func (a *HIBPCacheResetAuthority) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, reg, life, err := w.FeatureScope(a)
	if ctx == nil || err != nil || !a.binding(b) || reg != kernel.HIBPCacheResetRegistration() || life.BeforeVersion == 0 || life.BeforeVersion == ^uint64(0) || life.AfterVersion != life.BeforeVersion+1 {
		return kernel.RecoveryUnknown, risk.ErrEvidenceUnavailable
	}
	return a.effect(ctx, w, b, life)
}
