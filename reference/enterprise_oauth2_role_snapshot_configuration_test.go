package reference

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestEnterpriseOAuth2RoleSnapshotRequiresExistingRoleOwnerAndNoJIT(t *testing.T) {
	c := StoreConfiguration{EnterpriseOAuth2: &EnterpriseOAuth2Configuration{}, Session: &SessionConfiguration{CSRFKeys: []session.CSRFKey{{}}},
		Organization: &OrganizationConfiguration{}, OTP: &OTPSendConfiguration{}}
	if err := validateEnterpriseOAuth2Selection(c); err != nil {
		t.Fatal("ordinary OAuth2 unexpectedly requires custom roles", err)
	}
	c.EnterpriseOAuth2.RoleSnapshot = &ssopg.StaticOAuth2RoleSnapshotMapping{}
	if err := validateEnterpriseOAuth2Selection(c); err == nil {
		t.Fatal("selected snapshot accepted a graph without its existing custom-role authority")
	}
	c.EnterpriseOAuth2.RoleSnapshot, c.EnterpriseOAuth2.RetainRoleSnapshotHistory = nil, true
	if err := validateEnterpriseOAuth2Selection(c); err == nil {
		t.Fatal("retained snapshot history lost effective provider-role reading")
	}
	c.Organization.Core.DynamicRoles.Version = 1
	if err := validateEnterpriseOAuth2Selection(c); err != nil {
		t.Fatal("retaining installed history requires runtime snapshot policy", err)
	}
	c.EnterpriseOAuth2.RoleSnapshot = &ssopg.StaticOAuth2RoleSnapshotMapping{}
	c.EnterpriseOAuth2.JIT = &EnterpriseOAuth2JITConfiguration{PolicyVersion: 1}
	c.Organization.Core.PolicyVersion, c.Organization.Core.MaximumMembers, c.Organization.Core.MaximumPerUser = 1, 100, 4
	if err := validateEnterpriseOAuth2Selection(c); err == nil {
		t.Fatal("snapshot writer and JIT selected the same provider profile")
	}
	c.EnterpriseOAuth2.RoleSnapshot = nil
	if err := validateEnterpriseOAuth2Selection(c); err != nil {
		t.Fatal("history retention selected runtime role synchronization alongside JIT", err)
	}
}

func TestEnterpriseOAuth2RoleSnapshotCompositionRetainsOriginalOwner(t *testing.T) {
	original := &ssopg.ProviderOAuth2LoginCompletionService{}
	if got, err := composeEnterpriseOAuth2RoleSnapshot(nil, original); err != nil || got != original {
		t.Fatal("unselected role snapshot replaced the original completion", err)
	}
	for _, owner := range []*ssopg.ProviderOAuth2LoginCompletionService{nil, original} {
		if got, err := composeEnterpriseOAuth2RoleSnapshot(&ssopg.StaticOAuth2RoleSnapshotMapping{}, owner); got != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("snapshot selection bypassed actual native graph construction", err)
		}
	}
}

func TestEnterpriseOAuth2RoleSnapshotCatalogPreservesSharedPrefixes(t *testing.T) {
	for _, variant := range []string{"oauth2", "oidc-role", "saml-role", "all-roles", "retained-only"} {
		t.Run(variant, func(t *testing.T) {
			f := &featureState{enterpriseOAuth2: &enterpriseOAuth2State{sessionSchema: "session_store"}}
			if variant == "oidc-role" || variant == "all-roles" {
				f.enterpriseOIDC = &enterpriseOIDCState{sessionSchema: "session_store", roleSync: true}
			}
			if variant == "saml-role" || variant == "all-roles" {
				f.enterpriseSAML = &enterpriseSAMLState{sessionSchema: "session_store", roleSync: true}
			}
			stores := StoreSet{state: &storeState{features: f}}
			catalog := func() []migrationHistory {
				prefix, err := stores.enterpriseOIDCMigrationCatalog(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				got, err := stores.enterpriseOAuth2MigrationCatalog(t.Context(), prefix)
				if err != nil {
					t.Fatal(err)
				}
				return got
			}
			before := catalog()
			f.enterpriseOAuth2.roleSnapshotHistory = true
			after := catalog()
			seen := map[string]int{}
			for _, history := range after {
				seen[history.namespace]++
			}
			for _, namespace := range []string{"identity_organization_provider_roles", "identity_enterprise_oidc", "identity_enterprise_oauth2_role_snapshot"} {
				if seen[namespace] != 1 {
					t.Fatal("missing or duplicate existing native history", namespace, seen[namespace])
				}
			}
			for _, old := range before {
				index := slices.IndexFunc(after, func(h migrationHistory) bool { return h.namespace == old.namespace })
				if index < 0 || len(after[index].history) < len(old.history) || !slices.Equal(old.history, after[index].history[:len(old.history)]) ||
					len(after[index].guards) < len(old.guards) || !reflect.DeepEqual(old.guards, after[index].guards[:len(old.guards)]) {
					t.Fatal("selected history rewrote an installed migration/guard prefix", old.namespace)
				}
			}
			provider := after[slices.IndexFunc(after, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oidc" })]
			roles := after[slices.IndexFunc(after, func(h migrationHistory) bool { return h.namespace == "identity_organization_provider_roles" })]
			if len(provider.history) != 7 || len(roles.history) != 2 {
				t.Fatal("selected snapshot duplicated or rewrote shared provider role/source history")
			}
			index := slices.IndexFunc(after, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oauth2_role_snapshot" })
			snapshot := after[index]
			expected, err := (organizationpg.ProviderRoleSnapshotMigrationSource{Version: 1, ValidationVersion: 2}).Load(t.Context())
			if err != nil || !slices.Equal(snapshot.history, expected) {
				t.Fatal("snapshot suffix differs from exact public organization owner", err)
			}
			for _, step := range snapshot.history {
				if step.TransactionMode() != migrations.TransactionModeDefault || snapshot.owners[step.Version()] != "organization/postgres" {
					t.Fatal("snapshot history changed ownership or expansion/validation transaction boundary")
				}
			}
		})
	}
}
