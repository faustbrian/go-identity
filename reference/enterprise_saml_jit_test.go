package reference

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestEnterpriseSAMLJITRequiresExplicitSPMembershipPolicy(t *testing.T) {
	c := StoreConfiguration{EnterpriseSAML: &EnterpriseSAMLConfiguration{}, Session: &SessionConfiguration{CSRFKeys: []session.CSRFKey{{}}}, Organization: &OrganizationConfiguration{}, OTP: &OTPSendConfiguration{}}
	c.EnterpriseSAML.Login.RequestKeys.Namespace = "saml-start"
	if err := validateEnterpriseSAMLSelection(c); err != nil {
		t.Fatal("ordinary linked-only SAML requires JIT", err)
	}
	c.EnterpriseSAML.RetainJITHistory = true
	if err := validateEnterpriseSAMLSelection(c); err != nil {
		t.Fatal("retaining installed history selected JIT runtime", err)
	}
	c.EnterpriseSAML.JIT = &EnterpriseSAMLJITConfiguration{}
	if err := validateEnterpriseSAMLSelection(c); err == nil {
		t.Fatal("JIT accepted missing version and membership authority")
	}
	c.EnterpriseSAML.JIT.PolicyVersion = 1
	c.Organization.Core.PolicyVersion, c.Organization.Core.MaximumMembers, c.Organization.Core.MaximumPerUser = 9, 100, 4
	if err := validateEnterpriseSAMLSelection(c); err != nil {
		t.Fatal("explicit ordinary SP policy rejected", err)
	}
	c.EnterpriseSAML.IDPInitiated = &EnterpriseSAMLIDPConfiguration{}
	if err := validateEnterpriseSAMLSelection(c); err == nil {
		t.Fatal("SP-only JIT accepted unsolicited SAML composition")
	}
	c.EnterpriseSAML.IDPInitiated = nil
	c.Organization.Core.DynamicRoles.Version = 1
	c.EnterpriseSAML.RoleSync = &ssopg.StaticSAMLRoleMapping{}
	if err := validateEnterpriseSAMLSelection(c); err == nil {
		t.Fatal("ordinary-member first login accepted repeat-role sync")
	}
}

func TestEnterpriseSAMLJITPreservesOriginalCompletionOwner(t *testing.T) {
	original := &ssopg.ProviderSAMLLoginCompletionService{}
	got, err := composeEnterpriseSAMLJIT(nil, original, organization.Config{}, ssopg.StaticSAMLLoginProfile{}, 0)
	if got != original || err != nil {
		t.Fatal("unselected JIT replaced linked-only completion", err)
	}
	for _, owner := range []*ssopg.ProviderSAMLLoginCompletionService{nil, original} {
		got, err := composeEnterpriseSAMLJIT(&EnterpriseSAMLJITConfiguration{PolicyVersion: 1}, owner, organization.Config{}, ssopg.StaticSAMLLoginProfile{}, 0)
		if got != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("JIT bypassed original native construction", err)
		}
	}
}

func TestEnterpriseSAMLJITRedactsDirectoryCustody(t *testing.T) {
	c := EnterpriseSAMLJITConfiguration{Directory: kernel.SSOSAMLJITDomainConfig{ComparisonProfile: "private-directory-profile", RetainedIdentifierKeys: map[uint32][32]byte{1: {0xe7}}}}
	for _, output := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%#v", c)} {
		if strings.Contains(output, "private-directory-profile") || strings.Contains(output, "231") {
			t.Fatal("JIT configuration leaked directory custody")
		}
	}
	if data, err := json.Marshal(c); err == nil || len(data) != 0 {
		t.Fatal("implicit directory export accepted")
	}
	if data, err := c.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("implicit directory text export accepted")
	}
}

func TestEnterpriseSAMLJITHistoryRetainsSharedPrefixesAndNativeSuccessor(t *testing.T) {
	base, err := (kernel.CredentialMigrationSource{Base: kernel.MigrationSource{}, Version: 1015}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, oauth2 := range []bool{false, true} {
		state := &featureState{enterpriseSAML: &enterpriseSAMLState{jitHistory: true}}
		stores := StoreSet{state: &storeState{features: state}}
		prefix := []migrationHistory{{history: base}}
		if oauth2 {
			state.enterpriseOAuth2 = &enterpriseOAuth2State{jitHistory: true}
			prefix, err = stores.enterpriseOAuth2JITMigrationCatalog(t.Context(), prefix)
			if err != nil {
				t.Fatal(err)
			}
		}
		selected, err := stores.enterpriseSAMLJITMigrationCatalog(t.Context(), prefix)
		if err != nil {
			t.Fatal(err)
		}
		for _, old := range prefix {
			index := slices.IndexFunc(selected, func(h migrationHistory) bool { return h.namespace == old.namespace })
			if index < 0 || !reflect.DeepEqual(old, selected[index]) {
				t.Fatal("SAML rewrote installed history", old.namespace)
			}
		}
		seen := map[string]int{}
		for _, h := range selected {
			seen[h.namespace]++
			guards := readinessCatalogGuards(stores.state, h)
			for _, g := range guards {
				for _, name := range g.constraints {
					if strings.Contains(name, "initialization_provenance_v") && name != "factor_authorities.factor_authorities_initialization_provenance_v3" {
						t.Fatal("SAML readiness requires removed predecessor", name)
					}
				}
			}
		}
		for _, name := range []string{"identity_enterprise_oidc_jit_factors", "identity_enterprise_oauth2_jit_factors", "identity_enterprise_saml_jit_factors"} {
			if seen[name] != 1 {
				t.Fatal("missing or duplicated shared history", name, seen[name])
			}
		}
		index := slices.IndexFunc(selected, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_saml_jit_factors" })
		if len(selected[index].history) != 3 {
			t.Fatal("SAML native expansion/validation/index suffix missing")
		}
		state.enterpriseSAML.jitHistory = false
		ordinary, err := stores.enterpriseSAMLJITMigrationCatalog(t.Context(), prefix)
		if err != nil || !reflect.DeepEqual(ordinary, prefix) {
			t.Fatal("unselected history changed linked-only catalog", err)
		}
	}
}
