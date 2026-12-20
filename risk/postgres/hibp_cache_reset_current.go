package postgres

import (
	"context"
	"encoding/base64"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// HIBPCacheResetSelection is an immutable observation returned only after the
// original committed command, current native profile and current service epoch
// agree. It is not a bearer grant or a transferable authorization mechanism.
// Consumers must ask CurrentReset again for each control request.
type HIBPCacheResetSelection struct {
	owner   *HIBPCacheResetExecutor
	command identity.CommandID
	event   identity.LifecycleEventID
	version uint64
}

// Valid reports whether this value was issued by a native owner. It does not
// refresh admission; a retained selection cannot authorize a later request.
func (s HIBPCacheResetSelection) Valid() bool {
	return s.owner != nil && s.version > 1 && s.command != "" && s.event != ""
}

// Version returns the observed committed cache revision, or zero when absent.
func (s HIBPCacheResetSelection) Version() uint64 { return s.version }

// CommandID returns the immutable original native command, never a new attempt.
func (s HIBPCacheResetSelection) CommandID() identity.CommandID { return s.command }

// EventID returns the independently allocated original canonical event.
func (s HIBPCacheResetSelection) EventID() identity.LifecycleEventID { return s.event }

// TenantID returns the provisioned tenant, or empty for a zero value.
func (s HIBPCacheResetSelection) TenantID() identity.TenantID {
	if s.owner == nil {
		return ""
	}
	return s.owner.authority.config.TenantID
}

// ProfileID returns the opaque provisioned configuration, not a provider locator.
func (s HIBPCacheResetSelection) ProfileID() identity.SubjectID {
	if s.owner == nil {
		return ""
	}
	return s.owner.authority.config.ProfileID
}

// ConfigurationVersion returns the immutable provider profile binding. It is
// distinct from cache revision and never renews provider freshness.
func (s HIBPCacheResetSelection) ConfigurationVersion() string {
	if s.owner == nil {
		return ""
	}
	return s.owner.authority.config.ConfigurationVersion
}

// ConfigurationBinding returns only immutable composition metadata. Neither it
// nor a historical receipt permits clearing a cache.
func (e *HIBPCacheResetExecutor) ConfigurationBinding() (identity.TenantID, identity.SubjectID, string) {
	if e == nil || e.authority == nil {
		return "", "", ""
	}
	a := e.authority.config
	return a.TenantID, a.ProfileID, a.ConfigurationVersion
}

// CurrentReset authenticates the original durable result under current query
// policy, then requires its exact native effect to remain the current profile
// revision and its service epoch to remain current. This is a bounded current
// observation, not a lease across subsequent database or cache operations.
// Stale, foreign, unavailable and noncommitted results return no selection.
func (e *HIBPCacheResetExecutor) CurrentReset(ctx context.Context, id identity.CommandID) (HIBPCacheResetSelection, error) {
	if ctx == nil || e == nil || e.coordinator == nil {
		return HIBPCacheResetSelection{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	result, err := e.Recover(ctx, id)
	if err != nil {
		return HIBPCacheResetSelection{}, err
	}
	b := e.binding(id)
	if result.Validate() != nil || result.Binding != b || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
		result.Feature.Operation != identity.HIBPCacheResetOperation() || result.Feature.BeforeVersion == 0 || result.Feature.BeforeVersion == ^uint64(0) || result.Feature.AfterVersion != result.Feature.BeforeVersion+1 {
		return HIBPCacheResetSelection{}, risk.ErrInvalidEvidenceExecution
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(id))
	actor, _ := base64.RawURLEncoding.DecodeString(string(b.ActorID))
	args := append(e.authority.profileArgs(), command, actor)
	var beforeText, afterText, epochText string
	var eventBytes []byte
	err = e.pool.Raw().QueryRow(ctx, `SELECT h.before_version::text,h.after_version::text,h.actor_epoch::text,h.event_id
FROM `+e.authority.schema+`.hibp_cache_profiles p JOIN `+e.authority.schema+`.hibp_cache_resets h
ON h.tenant_id=p.tenant_id AND h.profile_id=p.profile_id AND h.configuration_version=p.configuration_version AND h.policy_id=p.policy_id AND h.policy_version=p.policy_version AND h.authority_namespace=p.authority_namespace
WHERE p.tenant_id=$1 AND p.profile_id=$2 AND p.configuration_version=$3 AND p.policy_id=$4 AND p.policy_version=$5::text::numeric AND p.authority_namespace=$6
AND h.command_id=$7 AND h.actor_id=$8 AND p.revision=h.after_version AND p.last_command_id=h.command_id AND p.last_event_id=h.event_id`, args...).Scan(&beforeText, &afterText, &epochText, &eventBytes)
	if err != nil {
		return HIBPCacheResetSelection{}, risk.ErrEvidenceUnavailable
	}
	before, beforeErr := strconv.ParseUint(beforeText, 10, 64)
	after, afterErr := strconv.ParseUint(afterText, 10, 64)
	epoch, epochErr := strconv.ParseUint(epochText, 10, 64)
	event, eventErr := identity.ParseLifecycleEventID(base64.RawURLEncoding.EncodeToString(eventBytes))
	if beforeErr != nil || afterErr != nil || epochErr != nil || eventErr != nil || before != result.Feature.BeforeVersion || after != result.Feature.AfterVersion || epoch == 0 || string(event) == string(id) {
		return HIBPCacheResetSelection{}, risk.ErrInvalidEvidenceExecution
	}
	current, err := e.actor.Get(ctx, e.actorScope())
	if err != nil {
		return HIBPCacheResetSelection{}, err
	}
	if current.Version != epoch {
		return HIBPCacheResetSelection{}, identity.ForbiddenError{}
	}
	return HIBPCacheResetSelection{owner: e, command: id, event: event, version: after}, nil
}
