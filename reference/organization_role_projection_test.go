package reference

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	projectionvalkey "github.com/faustbrian/go-authorization/v4/valkey"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	native "github.com/valkey-io/valkey-go"
)

// Every client method panics if invoked: composition may borrow a transport,
// but must not connect, execute commands or close the caller's client.
type organizationProjectionNoIOClient struct{ native.Client }

func organizationProjectionSelection(t *testing.T) (StoreConfiguration, ReferenceDependencies) {
	t.Helper()
	keys, err := keyring.New(map[string][]byte{"role-key": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	c := StoreConfiguration{Organization: &OrganizationConfiguration{
		RoleProjection: &OrganizationRoleProjectionConfiguration{
			DeploymentID: "deployment-one", TenantID: "tenant-one", OrganizationID: "organization-one",
			KeyReference: "role-key", Timeout: 25 * time.Millisecond,
		},
	}}
	c.Organization.Core.DynamicRoles.Version = 1
	c.Organization.Core.MaximumDuration = time.Second
	c.Velocity.Tenants = []string{"tenant-one", "tenant-two"}
	return c, ReferenceDependencies{EnvelopeKeys: keys, OrganizationRoleProjectionClient: &organizationProjectionNoIOClient{}}
}

func TestOrganizationRoleProjectionBindsNativeImmutableScopeWithoutIO(t *testing.T) {
	c, d := organizationProjectionSelection(t)
	selected := *c.Organization.RoleProjection
	projection, err := composeOrganizationRoleProjection(c, d)
	if err != nil || projection == nil {
		t.Fatal("explicit native projection selection failed", err)
	}
	transport, ok := projection.Store.(*projectionvalkey.ScopedEpochProjection)
	if !ok {
		t.Fatal("composition substituted another projection transport")
	}
	digest, err := transport.LifecycleProjectionDigest()
	wire, _ := json.Marshal([]string{"reference.organization.role-projection.v1", selected.DeploymentID,
		string(selected.TenantID), string(selected.OrganizationID), "organization.effective-role.direct-provider.v1"})
	if err != nil || digest != sha256.Sum256(wire) {
		t.Fatal("native lifecycle digest omitted selected scope", err)
	}
	c.Organization.RoleProjection.DeploymentID = "another-deployment"
	c.Organization.RoleProjection.TenantID = "tenant-two"
	c.Organization.RoleProjection.OrganizationID = "another-organization"
	c.Organization.RoleProjection.KeyReference = "another-key"
	after, err := transport.LifecycleProjectionDigest()
	if err != nil || after != digest || projection.TenantID != selected.TenantID || projection.OrganizationID != selected.OrganizationID || projection.KeyReference != selected.KeyReference || projection.Envelope == nil {
		t.Fatal("caller mutation changed retained native scope or custody", err)
	}
}

func TestOrganizationRoleProjectionSeparatesEveryScopeDimension(t *testing.T) {
	seen := make(map[[32]byte]bool)
	for _, change := range []string{"original", "deployment", "tenant", "organization", "framed-left", "framed-right"} {
		t.Run(change, func(t *testing.T) {
			c, d := organizationProjectionSelection(t)
			n := c.Organization.RoleProjection
			switch change {
			case "deployment":
				n.DeploymentID = "deployment-two"
			case "tenant":
				n.TenantID = "tenant-two"
			case "organization":
				n.OrganizationID = "organization-two"
			case "framed-left":
				n.DeploymentID, n.OrganizationID = "a", "bc"
			case "framed-right":
				n.DeploymentID, n.OrganizationID = "ab", "c"
			}
			p, err := composeOrganizationRoleProjection(c, d)
			if err != nil {
				t.Fatal(err)
			}
			if p == nil {
				t.Fatal("composed no organization role projection")
			}
			digest, err := p.Store.(*projectionvalkey.ScopedEpochProjection).LifecycleProjectionDigest()
			if err != nil || digest == [32]byte{} || seen[digest] {
				t.Fatal("scope collision", err)
			}
			seen[digest] = true
		})
	}
}

func TestOrganizationRoleProjectionSelectionFailsClosed(t *testing.T) {
	for _, change := range []string{"deployment", "deployment-space", "tenant", "unselected-tenant", "organization", "key", "key-space", "timeout-zero", "timeout-beyond-owner", "client", "typed-nil-client", "keys", "dynamic-roles"} {
		t.Run(change, func(t *testing.T) {
			c, d := organizationProjectionSelection(t)
			n := c.Organization.RoleProjection
			switch change {
			case "deployment":
				n.DeploymentID = ""
			case "deployment-space":
				n.DeploymentID = "invalid deployment"
			case "tenant":
				n.TenantID = ""
			case "unselected-tenant":
				n.TenantID = "tenant-other"
			case "organization":
				n.OrganizationID = ""
			case "key":
				n.KeyReference = ""
			case "key-space":
				n.KeyReference = " role-key"
			case "timeout-zero":
				n.Timeout = 0
			case "timeout-beyond-owner":
				n.Timeout = 2 * time.Second
			case "client":
				d.OrganizationRoleProjectionClient = nil
			case "typed-nil-client":
				d.OrganizationRoleProjectionClient = (*organizationProjectionNoIOClient)(nil)
			case "keys":
				d.EnvelopeKeys = nil
			case "dynamic-roles":
				c.Organization.Core.DynamicRoles.Version = 0
			}
			projection, err := composeOrganizationRoleProjection(c, d)
			var invalid identity.InvalidInputError
			if projection != nil || !errors.As(err, &invalid) {
				t.Fatal("invalid selection exposed a projection", err)
			}
		})
	}
}

func TestOrganizationRoleProjectionIsOptInAndRedactsConfiguration(t *testing.T) {
	c, d := organizationProjectionSelection(t)
	selected := *c.Organization.RoleProjection
	c.Organization.RoleProjection = nil
	if p, err := composeOrganizationRoleProjection(c, d); p != nil || err != nil {
		t.Fatal("dependency alone selected projection", err)
	}
	c.Organization = nil
	if p, err := composeOrganizationRoleProjection(c, d); p != nil || err != nil {
		t.Fatal("absent organization selected projection", err)
	}
	if strings.Contains(fmt.Sprintf("%+v", selected), selected.DeploymentID) {
		t.Fatal("configuration formatting disclosed scope")
	}
	if _, err := selected.MarshalJSON(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("configuration JSON disclosed custody", err)
	}
	if _, err := selected.MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("configuration text disclosed custody", err)
	}
}
