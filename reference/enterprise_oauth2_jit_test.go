package reference

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestEnterpriseOAuth2JITRequiresExplicitGraphOwnedPolicy(t *testing.T) {
	c := StoreConfiguration{EnterpriseOAuth2: &EnterpriseOAuth2Configuration{}, Session: &SessionConfiguration{CSRFKeys: []session.CSRFKey{{}}},
		Organization: &OrganizationConfiguration{}, OTP: &OTPSendConfiguration{}}
	if err := validateEnterpriseOAuth2Selection(c); err != nil {
		t.Fatal("linked-only OAuth2 unexpectedly requires a JIT policy", err)
	}
	c.EnterpriseOAuth2.RetainJITHistory = true
	if err := validateEnterpriseOAuth2Selection(c); err != nil {
		t.Fatal("retaining installed history selected runtime JIT validation", err)
	}
	c.EnterpriseOAuth2.JIT = &EnterpriseOAuth2JITConfiguration{}
	if err := validateEnterpriseOAuth2Selection(c); err == nil {
		t.Fatal("first login accepted absent explicit JIT policy")
	}
	c.EnterpriseOAuth2.JIT.PolicyVersion = 1
	if err := validateEnterpriseOAuth2Selection(c); err == nil {
		t.Fatal("first login accepted absent organization membership admission")
	}
	c.Organization.Core.PolicyVersion, c.Organization.Core.MaximumMembers, c.Organization.Core.MaximumPerUser = 9, 100, 4
	if err := validateEnterpriseOAuth2Selection(c); err != nil {
		t.Fatal("explicit JIT and existing membership policy rejected", err)
	}
}

func TestEnterpriseOAuth2JITCompositionRetainsOriginalCompletionOwner(t *testing.T) {
	original := &ssopg.ProviderOAuth2LoginCompletionService{}
	got, err := composeEnterpriseOAuth2JIT(nil, original, organization.Config{}, ssopg.StaticOAuth2LoginProfile{})
	if got != original || err != nil {
		t.Fatal("unselected JIT replaced original linked-only completion", err)
	}
	for _, owner := range []*ssopg.ProviderOAuth2LoginCompletionService{nil, original} {
		got, err := composeEnterpriseOAuth2JIT(&EnterpriseOAuth2JITConfiguration{PolicyVersion: 1}, owner, organization.Config{}, ssopg.StaticOAuth2LoginProfile{})
		if got != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("JIT bypassed original native completion construction", err)
		}
	}
}

func TestEnterpriseOAuth2JITConfigurationIsRedacted(t *testing.T) {
	c := EnterpriseOAuth2JITConfiguration{Directory: kernel.SSOOAuth2JITDomainConfig{ComparisonProfile: "private-comparison-profile", RetainedIdentifierKeys: map[uint32][32]byte{1: {0xe7}}}}
	for _, output := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%#v", c)} {
		if strings.Contains(output, "private-comparison-profile") || strings.Contains(output, "231") {
			t.Fatal("JIT configuration leaked directory policy/key metadata")
		}
	}
	if data, err := json.Marshal(c); err == nil || len(data) != 0 {
		t.Fatal("JIT configuration was implicitly exported")
	}
	if data, err := c.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("JIT configuration was implicitly text-exported")
	}
}

func TestEnterpriseOAuth2JITCatalogReusesExactSharedInstalledHistories(t *testing.T) {
	base, err := (kernel.CredentialMigrationSource{Base: kernel.MigrationSource{}, Version: 1015}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"oauth2-only", "oidc-jit", "oidc-link", "populated-signup", "retained-only"} {
		t.Run(variant, func(t *testing.T) {
			f := &featureState{enterpriseOAuth2: &enterpriseOAuth2State{sessionSchema: "session_store"}}
			if variant == "oidc-jit" || variant == "oidc-link" {
				f.enterpriseOIDC = &enterpriseOIDCState{sessionSchema: "session_store", jit: variant == "oidc-jit", memberLink: variant == "oidc-link"}
			}
			stores := StoreSet{state: &storeState{features: f}}
			prefix := []migrationHistory{{history: base}}
			if variant == "populated-signup" {
				prefix, err = registrationKernelMigrationCatalog(t.Context(), prefix, "risk_store")
				if err != nil {
					t.Fatal(err)
				}
			}
			prefix, err = stores.enterpriseOIDCMigrationCatalog(t.Context(), prefix)
			if err != nil {
				t.Fatal(err)
			}
			ordinary, err := stores.enterpriseOAuth2MigrationCatalog(t.Context(), prefix)
			if err != nil {
				t.Fatal(err)
			}
			f.enterpriseOAuth2.jitHistory = true
			selected, err := stores.enterpriseOAuth2MigrationCatalog(t.Context(), prefix)
			if err != nil {
				t.Fatal("selected/retained OAuth2 JIT history unavailable", err)
			}
			seen := map[string]int{}
			for _, history := range selected {
				seen[history.namespace]++
			}
			for _, name := range []string{"identity_registration", "identity_username_kernel", "identity_enterprise_oidc_jit_directory", "identity_enterprise_oidc_jit_factors", "identity_enterprise_oauth2_jit_factors"} {
				if seen[name] != 1 {
					t.Fatal("shared prerequisite duplicated or missing", name, seen[name])
				}
			}
			for _, old := range ordinary {
				index := slices.IndexFunc(selected, func(h migrationHistory) bool { return h.namespace == old.namespace })
				if index < 0 || !reflect.DeepEqual(old, selected[index]) {
					t.Fatal("JIT rewrote existing installed history", old.namespace)
				}
			}
			shared, err := (mfapg.SSOOIDCJITFactorMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2, ValidationVersion: 3, IndexVersion: 4}).LoadOffline(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			expected, err := (mfapg.SSOOAuth2JITFactorMigrationSource{Base: fixedMigrationSource(shared), Version: 5, ValidationVersion: 6, IndexVersion: 7}).LoadOffline(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			index := slices.IndexFunc(selected, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oauth2_jit_factors" })
			history := selected[index]
			if len(history.history) != 3 || !slices.Equal(history.history, expected[len(shared):]) {
				t.Fatal("OAuth2 provenance suffix diverged from native offline source")
			}
			for _, step := range history.history {
				if history.owners[step.Version()] != "identity/mfa/postgres" || step.TransactionMode() != migrations.TransactionModeDefault {
					t.Fatal("OAuth2 provenance has wrong owner or unsafe runner mode")
				}
			}
		})
	}
}
