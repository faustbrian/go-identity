package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// SCIMStandalonePatchPreparationProvenance identifies the exact managed
// connection and original encryption profile. Derive these values from
// the registered native owner's immutable provisioning configuration, not
// request fields. The profile is a digest, not a credential or key.
type SCIMStandalonePatchPreparationProvenance struct {
	Scope   SCIMStandalonePatchPreparationScope
	Profile [32]byte
}

// SCIMStandalonePatchPreparationScope identifies a native managed connection
// within the tenant already bound by the protected request or cleanup command.
type SCIMStandalonePatchPreparationScope struct {
	OrganizationID identity.SubjectID
	ProviderID     string
	ConnectionID   identity.SubjectID
}

// Format keeps request provenance out of diagnostics.
func (SCIMStandalonePatchPreparationProvenance) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.SCIMStandalonePatchPreparationProvenance(redacted)"))
}

// MarshalJSON does not expose preparation provenance via implicit serialization.
func (SCIMStandalonePatchPreparationProvenance) MarshalJSON() ([]byte, error) {
	return nil, invalidRequestKey()
}

func (p SCIMStandalonePatchPreparationScope) valid() bool {
	if _, err := identity.ParseSubjectID(string(p.OrganizationID)); err != nil {
		return false
	}
	if _, err := identity.ParseSubjectID(string(p.ConnectionID)); err != nil {
		return false
	}
	return queryScopeText(p.ProviderID)
}

// ResolvePreparedSCIMStandalonePatch retains exact connection/profile custody
// atomically with the native managed standalone PATCH request mapping. Install
// SCIMStandalonePreparationProvenanceMigrationSource first. Legacy mappings
// may still replay through the original codec; this method never re-enrolls
// their unknown provenance. Newly recorded provenance is immutable and must
// match an exact retry. This does not grant execution or cleanup authority.
func (c *Coordinator) ResolvePreparedSCIMStandalonePatch(ctx context.Context, scope RequestKeyScope, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext, feature FeatureRegistration, owner RequestKeyPreparationContributor, provenance SCIMStandalonePatchPreparationProvenance) (RequestKeyPreparationBinding, []byte, error) {
	if c == nil || c.requestKeys == nil || !standaloneSCIMPatchNamespace(c.requestKeys.Namespace) ||
		!provenance.Scope.valid() || provenance.Profile == ([32]byte{}) || scope.ActorKind != authorization.SubjectServiceAccount ||
		scope.Method != "PATCH" || scope.RouteID != scimStandalonePatchRoute || feature != standaloneSCIMPatchRegistration() {
		return RequestKeyPreparationBinding{}, nil, invalidRequestKey()
	}
	return c.resolvePreparedRequestKey(ctx, scope, key, intent, caller, feature, owner, &provenance)
}

const readLockedSCIMStandalonePreparationProvenanceSQL = `SELECT COALESCE(scim_preparation_organization_id::text,''),
 COALESCE(scim_preparation_provider_id::text,''),COALESCE(scim_preparation_connection_id::text,''),
 scim_preparation_profile,COALESCE(scim_preparation_policy_version::text,'')
 FROM identity.request_key_mappings WHERE command_id=$1 AND namespace=$2 AND tenant_id=$3`

// ReadSCIMStandalonePatchPreparationWithProvenance reads the same locked
// terminal preparation as ReadSCIMStandalonePatchPreparation, plus its original
// profile when known. Install the provenance migration first. Scope must match
// the protected disposition command. A zero profile means a legacy mapping with
// unknown provenance; it is not proof of absent material. The native owner must
// still authenticate the ciphertext before erasure.
func (w Work) ReadSCIMStandalonePatchPreparationWithProvenance(ctx context.Context, owner FeatureExecutionContributor,
	command identity.Command, original identity.CommandID, keys RequestKeyConfig, actor identity.ActorID, scope SCIMStandalonePatchPreparationScope,
) (RequestKeyPreparationBinding, string, []byte, [32]byte, error) {
	var zero RequestKeyPreparationBinding
	var noProfile [32]byte
	binding, record, wire, err := w.ReadSCIMStandalonePatchPreparation(ctx, owner, command, original, keys, actor)
	if err != nil {
		return zero, "", nil, noProfile, err
	}
	if !matchesSCIMStandalonePreparationScope(command, scope) {
		clear(wire)
		return zero, "", nil, noProfile, w.fail(ctx, identity.ForbiddenError{})
	}
	profile, err := w.readLockedSCIMStandalonePreparationProvenance(ctx, binding, scope)
	if err != nil {
		clear(wire)
		return zero, "", nil, noProfile, err
	}
	return binding, record, wire, profile, nil
}

func matchesSCIMStandalonePreparationScope(command identity.Command, scope SCIMStandalonePatchPreparationScope) bool {
	spec, ok := command.Feature()
	return ok && scope.valid() &&
		matchesSCIMDeletionText(spec.Fields, "connection-deletion.organization", string(scope.OrganizationID)) &&
		matchesSCIMDeletionText(spec.Fields, "connection-deletion.provider", scope.ProviderID) &&
		matchesSCIMDeletionText(spec.Fields, "connection-deletion.connection", string(scope.ConnectionID))
}

func (w Work) readLockedSCIMStandalonePreparationProvenance(ctx context.Context, binding RequestKeyPreparationBinding, expected SCIMStandalonePatchPreparationScope) ([32]byte, error) {
	profile, version, err := w.readLockedSCIMStandalonePreparationMetadata(ctx, binding, expected)
	if err != nil {
		return [32]byte{}, err
	}
	if version != 0 && version != binding.PolicyVersion {
		return [32]byte{}, w.fail(ctx, identity.ForbiddenError{})
	}
	return profile, nil
}

func (w Work) readLockedSCIMStandalonePreparationMetadata(ctx context.Context, binding RequestKeyPreparationBinding, expected SCIMStandalonePatchPreparationScope) ([32]byte, uint64, error) {
	var zero [32]byte
	// The native terminal reader already holds this exact mapping lock. A
	// second indexed point read keeps its legacy schema contract unchanged.
	raw, _ := base64.RawURLEncoding.DecodeString(string(binding.Admission.CommandID))
	rows, err := w.Query(ctx, readLockedSCIMStandalonePreparationProvenanceSQL, raw, binding.Namespace, string(binding.Scope.TenantID))
	if err != nil {
		return zero, 0, err
	}
	defer rows.Close()
	var organization, provider, connection, policy string
	var profile []byte
	if !rows.Next() || rows.Scan(&organization, &provider, &connection, &profile, &policy) != nil || rows.Next() || rows.Err() != nil {
		return zero, 0, w.fail(ctx, identity.UnavailableError{})
	}
	if organization == "" && provider == "" && connection == "" && len(profile) == 0 && policy == "" {
		return zero, 0, nil
	}
	version, err := strconv.ParseUint(policy, 10, 64)
	if organization != string(expected.OrganizationID) || provider != expected.ProviderID || connection != string(expected.ConnectionID) ||
		len(profile) != 32 || [32]byte(profile) == zero || err != nil || version == 0 || policy != strconv.FormatUint(version, 10) {
		return zero, 0, w.fail(ctx, identity.ForbiddenError{})
	}
	return [32]byte(profile), version, nil
}
