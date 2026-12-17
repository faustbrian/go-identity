package reference

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	projectionvalkey "github.com/faustbrian/go-authorization/v4/valkey"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// OrganizationRoleProjectionConfiguration selects the native complete
// direct+provider role metadata projection for one deployment, tenant and
// organization. DeploymentID must identify the deployment's cache lifetime;
// do not reuse it for another deployment or restored cache namespace. The
// profile is fixed to organization.effective-role.direct-provider.v1, not a
// cached permission decision, team, paged or targeted read.
//
// ReferenceDependencies supplies the borrowed Valkey client and EnvelopeKeys.
// KeyReference names envelope custody; Timeout bounds each transport operation
// within the organization owner's maximum. Construction performs no I/O and
// copies this selection. The caller owns client isolation, credentials, key
// retention and closure after the graph drains. This does not select SSO cache
// acknowledgement or install its history.
type OrganizationRoleProjectionConfiguration struct {
	DeploymentID   string
	TenantID       identity.TenantID
	OrganizationID organization.ID
	KeyReference   string
	Timeout        time.Duration
}

func composeOrganizationRoleProjection(c StoreConfiguration, d ReferenceDependencies) (*organizationpg.ProviderRoleProjectionConfig, error) {
	if c.Organization == nil || c.Organization.RoleProjection == nil {
		return nil, nil
	}
	n := *c.Organization.RoleProjection
	invalid := identity.InvalidInputError{Field: "reference_organization_role_projection"}
	query := organization.CredentialAuthorityQuery{TenantID: n.TenantID, OrganizationID: n.OrganizationID}
	tenants := c.Velocity.Tenants
	if c.DurableAdmission != nil {
		tenants = c.DurableAdmission.Tenants
	}
	if !validDirectorySelector(n.DeploymentID) || query.Validate() != nil || !slices.Contains(tenants, string(n.TenantID)) ||
		c.Organization.Core.DynamicRoles.Version != 1 || n.KeyReference == "" || len(n.KeyReference) > 128 || strings.TrimSpace(n.KeyReference) != n.KeyReference ||
		n.Timeout <= 0 || n.Timeout > c.Organization.Core.MaximumDuration {
		return nil, invalid
	}
	// Frame every component independently; a deployment/ID concatenation could
	// otherwise bind distinct scopes to one native lifecycle acknowledgement.
	wire, err := json.Marshal([]string{"reference.organization.role-projection.v1", n.DeploymentID,
		string(n.TenantID), string(n.OrganizationID), "organization.effective-role.direct-provider.v1"})
	if err != nil {
		return nil, invalid
	}
	transport, err := projectionvalkey.NewScopedEpochProjection(d.OrganizationRoleProjectionClient, sha256.Sum256(wire), n.Timeout)
	if err != nil {
		return nil, invalid
	}
	crypto, err := envelope.NewService(d.EnvelopeKeys)
	if err != nil {
		return nil, invalid
	}
	return &organizationpg.ProviderRoleProjectionConfig{TenantID: n.TenantID, OrganizationID: n.OrganizationID,
		Store: transport, Envelope: crypto, KeyReference: n.KeyReference}, nil
}

// Format redacts projection scope and wrapping-key references.
func (OrganizationRoleProjectionConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OrganizationRoleProjectionConfiguration(redacted)")
}

// MarshalJSON prevents implicit deployment-custody export.
func (OrganizationRoleProjectionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText prevents implicit deployment-custody export.
func (OrganizationRoleProjectionConfiguration) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
