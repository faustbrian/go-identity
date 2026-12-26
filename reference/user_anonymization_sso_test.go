package reference

import (
	"context"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// User anonymization with an enterprise SSO feature must compose the sso
// worker, and the worker needs one.
func TestUserAnonymizationSSOCompleteness(t *testing.T) {
	keys := &UserAnonymizationSSOConfig{CurrentKeyVersion: 1}
	for name, test := range map[string]struct {
		config StoreConfiguration
		sso    *UserAnonymizationSSOConfig
		valid  bool
	}{
		"neither":                           {StoreConfiguration{}, nil, true},
		"sign-in with the worker":           {StoreConfiguration{EnterpriseOIDC: &EnterpriseOIDCConfiguration{}}, keys, true},
		"oauth2 sign-in without the worker": {StoreConfiguration{EnterpriseOAuth2: &EnterpriseOAuth2Configuration{}}, nil, false},
		"saml sign-in without the worker":   {StoreConfiguration{EnterpriseSAML: &EnterpriseSAMLConfiguration{}}, nil, false},
		"registry only with the worker":     {StoreConfiguration{SSOProviderInventory: &SSOProviderInventoryConfiguration{}}, keys, true},
		"directory sync without the worker": {StoreConfiguration{DirectorySync: &DirectorySyncConfiguration{}}, nil, false},
		"worker without enterprise SSO":     {StoreConfiguration{}, keys, false},
	} {
		test.config.UserAnonymization = &UserAnonymizationConfiguration{SSO: test.sso}
		err := validateUserAnonymizationSelection(test.config)
		// Only the sso completeness rule is under test; the rest of this
		// minimal graph may still be refused after it.
		var invalid identity.InvalidInputError
		refused := errors.As(err, &invalid) && invalid.Field == "reference_user_anonymization_sso"
		if refused == test.valid {
			t.Fatal(name, err)
		}
	}
}

// Enterprise sign-in selects the erasing worker; any other enterprise SSO
// feature selects not_applicable. The owner application is always composed.
func TestUserAnonymizationSSOVariant(t *testing.T) {
	if !(StoreConfiguration{EnterpriseSAML: &EnterpriseSAMLConfiguration{}}).enterpriseSSOSignInComposed() {
		t.Fatal("SAML sign-in did not select the erasing worker")
	}
	registry := StoreConfiguration{SSOProviderRegisterOIDC: &SSOProviderRegisterOIDCConfiguration{}}
	if registry.enterpriseSSOSignInComposed() || !registry.enterpriseSSOComposed() {
		t.Fatal("a registry-only graph must own the consumer without storing token sets")
	}
	if (StoreConfiguration{}).enterpriseSSOComposed() {
		t.Fatal("a graph without enterprise SSO owns the sso consumer")
	}
}

func TestUserAnonymizationSSOOwnerApplicationComposed(t *testing.T) {
	if (&userAnonymizationState{sso: &ssopg.SSOAnonymization{}}).ownerApplicationsComposed() {
		t.Fatal("sso erasure alone selected the owner chain")
	}
	if !(&userAnonymizationState{ssoApplication: &kernel.UserAnonymizeSSOApplication{}}).ownerApplicationsComposed() {
		t.Fatal("the sso owner application did not select the owner chain")
	}
}

// The sso anonymization history follows the kernel cascade it references,
// in its own namespace, only when the consumer is composed.
func TestSSOUserAnonymizationMigrationCatalog(t *testing.T) {
	base := []migrationHistory{{namespace: "identity"}}
	for _, state := range []*userAnonymizationState{nil, {}} {
		stores := StoreSet{state: &storeState{features: &featureState{userAnonymization: state}}}
		got, err := stores.ssoUserAnonymizationMigrationCatalog(context.Background(), base)
		if err != nil || len(got) != 1 {
			t.Fatal("an uncomposed consumer added history", err)
		}
	}
	stores := StoreSet{state: &storeState{features: &featureState{userAnonymization: &userAnonymizationState{sso: &ssopg.SSOAnonymization{}}}}}
	got, err := stores.ssoUserAnonymizationMigrationCatalog(context.Background(), base)
	if err != nil || len(got) != 2 {
		t.Fatal("the composed consumer did not add its history", err)
	}
	h := got[1]
	if h.namespace != userAnonymizationSSONamespace || len(h.history) != 1 || h.owners[1] != "sso/postgres" ||
		len(h.guards) != 1 || h.guards[0].schema != "identity" || h.guards[0].tables[0] != "sso_user_anonymize_acknowledgements" {
		t.Fatal("unexpected sso anonymization history", h.namespace, len(h.history), h.owners, h.guards)
	}
}

// The erasing consumer installs the standalone local disposition and token
// erasure in their own namespace ahead of the acknowledgement; neither step
// references provider deletion.
func TestSSOUserAnonymizationTokenErasureMigrationCatalog(t *testing.T) {
	base := []migrationHistory{{namespace: "identity"}}
	stores := StoreSet{state: &storeState{features: &featureState{userAnonymization: &userAnonymizationState{
		sso: &ssopg.SSOAnonymization{}, ssoErasesTokens: true,
	}}}}
	got, err := stores.ssoUserAnonymizationMigrationCatalog(context.Background(), base)
	if err != nil || len(got) != 3 || got[2].namespace != userAnonymizationSSONamespace {
		t.Fatal("the erasing consumer did not add the erasure ahead of its acknowledgement", err, len(got))
	}
	h := got[1]
	if h.namespace != userAnonymizationSSOTokenErasureNamespace || len(h.history) != 4 || len(h.guards) != 2 {
		t.Fatal("unexpected token erasure history", h.namespace, len(h.history), len(h.guards))
	}
	for i, step := range h.history {
		if step.Version() != migrations.Version(i+1) || h.owners[step.Version()] != "sso/postgres" {
			t.Fatal("unexpected token erasure step", i, step.Version(), h.owners[step.Version()])
		}
		if strings.Contains(step.UpSQL(), "provider_deletion_cascades") {
			t.Fatal("the token erasure history references provider deletion", step.Version())
		}
	}
	if g := h.guards; g[0].schema != "sso_providers" || g[0].functions[0] != "keep_oidc_local_token_disposition" ||
		g[1].columns[0] != "provider_login_token_sets.erasure_reason" {
		t.Fatal("unexpected token erasure guards", g)
	}
}
