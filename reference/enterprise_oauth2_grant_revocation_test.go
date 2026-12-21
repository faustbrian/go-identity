package reference

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestEnterpriseOAuth2GrantRevocationConstructionIsOptIn(t *testing.T) {
	if got, err := composeEnterpriseOAuth2GrantRevocation(nil, nil, session.ServiceConfig{}, ssopg.StaticOAuth2LoginProfile{}); got != nil || err != nil {
		t.Fatal("ordinary OAuth2 composition selected revocation", err)
	}
	if got, err := composeEnterpriseOAuth2GrantRevocation(&EnterpriseOAuth2GrantRevocationConfiguration{}, nil, session.ServiceConfig{}, ssopg.StaticOAuth2LoginProfile{}); got != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("explicit empty revocation configuration silently selected default-off", err)
	}
	for _, owner := range []*ssopg.ProviderOAuth2LoginCompletionService{nil, {}} {
		selected := &EnterpriseOAuth2GrantRevocationConfiguration{EndpointURL: "https://idp.example.test/revoke"}
		if got, err := composeEnterpriseOAuth2GrantRevocation(selected, owner, session.ServiceConfig{}, ssopg.StaticOAuth2LoginProfile{}); got != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("revocation bypassed its actual original completion owner", err)
		}
	}
}

func TestEnterpriseOAuth2GrantRevocationConfigurationIsRedacted(t *testing.T) {
	c := EnterpriseOAuth2GrantRevocationConfiguration{EndpointURL: "https://private-idp.example.test/revoke"}
	for _, output := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%#v", c)} {
		if strings.Contains(output, "private-idp") {
			t.Fatal("revocation configuration disclosed its deployment endpoint")
		}
	}
	if got, err := json.Marshal(c); err == nil || len(got) != 0 {
		t.Fatal("revocation configuration was implicitly exported")
	}
}

func TestEnterpriseOAuth2GrantRevocationHandleRequiresSelectedGraph(t *testing.T) {
	native := &ssopg.ProviderGrantRevocationService{}
	for name, state := range map[string]*storeState{
		"zero":          nil,
		"ordinary":      {features: &featureState{composed: true}},
		"login only":    {features: &featureState{composed: true, enterpriseOAuth2: &enterpriseOAuth2State{}}},
		"refresh only":  {features: &featureState{composed: true, enterpriseOAuth2: &enterpriseOAuth2State{grantRefresh: &ssopg.ProviderGrantRefreshService{}}}},
		"retained only": {features: &featureState{composed: true, enterpriseOAuth2: &enterpriseOAuth2State{grantRevocationHistory: true}}},
		"not composed":  {features: &featureState{enterpriseOAuth2: &enterpriseOAuth2State{grantRevocation: native}}},
	} {
		t.Run(name, func(t *testing.T) {
			handle, err := (FeatureSet{state: state}).EnterpriseOAuth2GrantRevocation()
			if handle != nil || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("unselected graph exposed revocation", err)
			}
		})
	}
	state := &storeState{features: &featureState{composed: true,
		enterpriseOAuth2: &enterpriseOAuth2State{grantRevocation: native, grantRevocationHistory: true}}}
	handle, err := (FeatureSet{state: state}).EnterpriseOAuth2GrantRevocation()
	if err != nil || handle == nil || handle.state != state {
		t.Fatal("selected handle lost its graph lifetime", err)
	}
	state.closed = true
	if got, err := (FeatureSet{state: state}).EnterpriseOAuth2GrantRevocation(); got != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("closed graph exposed the retained native owner", err)
	}
}

func TestEnterpriseOAuth2GrantRevocationCatalogReusesInstalledFence(t *testing.T) {
	stores := StoreSet{state: &storeState{features: &featureState{enterpriseOAuth2: &enterpriseOAuth2State{sessionSchema: "session_store"}}}}
	ordinary, err := stores.enterpriseOAuth2MigrationCatalog(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	stores.state.features.enterpriseOAuth2.grantRefreshHistory = true
	refresh, err := stores.enterpriseOAuth2MigrationCatalog(t.Context(), nil)
	if err != nil || len(refresh) != len(ordinary)+1 {
		t.Fatal("existing refresh history unavailable", err)
	}
	fenceSource, err := (ssopg.ProviderGrantFenceMigrationSource{Version: 1}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	receiptSource, err := (ssopg.ProviderGrantRevocationReceiptMigrationSource{Version: 1}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for name, selection := range map[string]struct{ refresh, revoke bool }{
		"ordinary":        {},
		"refresh only":    {refresh: true},
		"revocation only": {revoke: true},
		"co-selected":     {refresh: true, revoke: true},
	} {
		t.Run(name, func(t *testing.T) {
			n := stores.state.features.enterpriseOAuth2
			n.grantRefreshHistory, n.grantRevocationHistory = selection.refresh, selection.revoke
			catalog, err := stores.enterpriseOAuth2MigrationCatalog(t.Context(), nil)
			if err != nil || len(catalog) < len(ordinary) || !reflect.DeepEqual(catalog[:len(ordinary)], ordinary) {
				t.Fatal("revocation changed the installed OAuth2 protocol/session prefix", err)
			}
			shared := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oauth2_grant_refresh" })
			if selection.refresh || selection.revoke {
				if shared < 0 || catalog[shared].history[0].Checksum() != fenceSource[0].Checksum() || catalog[shared].history[0].Version() != 1 {
					t.Fatal("revocation did not reuse the original installed fence version")
				}
				if selection.refresh {
					if !reflect.DeepEqual(catalog[:len(refresh)], refresh) {
						t.Fatal("co-selection rewrote installed refresh versions, checksums or guards")
					}
				} else if len(catalog[shared].history) != 1 {
					t.Fatal("revocation-only selected the refresh writer's schema suffix")
				}
			} else if shared >= 0 {
				t.Fatal("default graph selected the shared grant fence")
			}
			revoke := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oauth2_grant_revocation" })
			if selection.revoke {
				if revoke <= shared || len(catalog[revoke].history) != 1 || catalog[revoke].history[0].Checksum() != receiptSource[0].Checksum() || catalog[revoke].owners[1] != "sso/postgres" {
					t.Fatal("revocation receipts lost their native source or required fence predecessor")
				}
			} else if revoke >= 0 {
				t.Fatal("unselected revocation exposed its receipt history")
			}
			fences := 0
			for _, history := range catalog {
				for _, step := range history.history {
					if step.Name() == "sso_provider_grant_fences" {
						fences++
					}
				}
			}
			wantFences := 0
			if selection.refresh || selection.revoke {
				wantFences = 1
			}
			if fences != wantFences {
				t.Fatal("grant consumers installed competing fence owners")
			}
		})
	}
}
