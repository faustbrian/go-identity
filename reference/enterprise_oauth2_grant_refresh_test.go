package reference

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestEnterpriseOAuth2GrantRefreshConstructionIsOptIn(t *testing.T) {
	if got, err := composeEnterpriseOAuth2GrantRefresh(false, nil, session.ServiceConfig{}, ssopg.StaticOAuth2LoginProfile{}); got != nil || err != nil {
		t.Fatal("default login composition selected native grant refresh", err)
	}
	if got, err := composeEnterpriseOAuth2GrantRefresh(true, nil, session.ServiceConfig{}, ssopg.StaticOAuth2LoginProfile{}); got != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("refresh selection accepted an absent native completion owner", err)
	}
	if got, err := composeEnterpriseOAuth2GrantRefresh(true, &ssopg.ProviderOAuth2LoginCompletionService{}, session.ServiceConfig{}, ssopg.StaticOAuth2LoginProfile{}); got != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("refresh selection bypassed native completion construction", err)
	}
}

func TestEnterpriseOAuth2GrantRefreshHandleRequiresSelectedGraph(t *testing.T) {
	native := &ssopg.ProviderGrantRefreshService{}
	selected := func() *storeState {
		return &storeState{features: &featureState{composed: true,
			enterpriseOAuth2: &enterpriseOAuth2State{grantRefresh: native, grantRefreshHistory: true}}}
	}
	for name, state := range map[string]*storeState{
		"zero":                  nil,
		"no features":           {},
		"ordinary graph":        {features: &featureState{composed: true}},
		"login only":            {features: &featureState{composed: true, enterpriseOAuth2: &enterpriseOAuth2State{}}},
		"retained history only": {features: &featureState{composed: true, enterpriseOAuth2: &enterpriseOAuth2State{grantRefreshHistory: true}}},
		"not composed":          {features: &featureState{enterpriseOAuth2: &enterpriseOAuth2State{grantRefresh: native}}},
	} {
		t.Run(name, func(t *testing.T) {
			handle, err := (FeatureSet{state: state}).EnterpriseOAuth2GrantRefresh()
			if handle != nil || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("unselected or incomplete graph exposed grant refresh", err)
			}
		})
	}
	state := selected()
	handle, err := (FeatureSet{state: state}).EnterpriseOAuth2GrantRefresh()
	if err != nil || handle == nil || handle.state != state {
		t.Fatal("selected handle lost its original graph lifetime", err)
	}
	state.closed = true
	if got, err := (FeatureSet{state: state}).EnterpriseOAuth2GrantRefresh(); got != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("closed graph exposed the retained native owner", err)
	}
}

func TestEnterpriseOAuth2GrantRefreshCatalogPreservesNativeHistory(t *testing.T) {
	stores := StoreSet{state: &storeState{features: &featureState{
		enterpriseOAuth2: &enterpriseOAuth2State{sessionSchema: "session_store"},
	}}}
	ordinary, err := stores.enterpriseOAuth2MigrationCatalog(t.Context(), nil)
	if err != nil || len(ordinary) != 2 {
		t.Fatal("ordinary OAuth2 migration history changed", err)
	}
	for _, writer := range []bool{false, true} {
		stores.state.features.enterpriseOAuth2.grantRefreshHistory = true
		if writer {
			stores.state.features.enterpriseOAuth2.grantRefresh = &ssopg.ProviderGrantRefreshService{}
		}
		selected, err := stores.enterpriseOAuth2MigrationCatalog(t.Context(), nil)
		if err != nil || len(selected) != len(ordinary)+1 {
			t.Fatal("selected or retained refresh history was dropped", err)
		}
		if !reflect.DeepEqual(selected[:len(ordinary)], ordinary) {
			t.Fatal("refresh selection rewrote the installed OAuth2 prefix")
		}
		history := selected[len(ordinary)]
		if history.namespace != "identity_enterprise_oauth2_grant_refresh" || len(history.history) != 4 {
			t.Fatal("refresh did not select one bounded native migration history")
		}
		var expected []migrations.Migration
		for _, source := range []migrations.Source{
			ssopg.ProviderGrantFenceMigrationSource{Version: 1},
			ssopg.ProviderGrantRefreshMigrationSource{Version: 2, ValidationVersion: 3, ReceiptVersion: 4},
		} {
			steps, err := source.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			expected = append(expected, steps...)
		}
		for i, step := range history.history {
			if step.Version() != expected[i].Version() || step.Checksum() != expected[i].Checksum() || history.owners[step.Version()] != "sso/postgres" {
				t.Fatal("refresh composition diverged from native migration ownership")
			}
		}
	}
}

func TestEnterpriseOAuth2GrantRefreshReusesCanonicalErasure(t *testing.T) {
	base, err := (kernel.CredentialMigrationSource{Base: kernel.MigrationSource{}, Version: 1015}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	stores := StoreSet{state: &storeState{features: &featureState{
		enterpriseOAuth2: &enterpriseOAuth2State{sessionSchema: "session_store"},
	}}}
	stores.state.config.Schema = "risk_store"
	ordinary, err := stores.socialOAuthMigrationCatalog(t.Context(), []migrationHistory{{history: base}})
	if err != nil {
		t.Fatal(err)
	}
	for name, selection := range map[string]struct{ refresh, saml bool }{
		"refresh only": {refresh: true},
		"SAML only":    {saml: true},
		"co-selected":  {refresh: true, saml: true},
	} {
		t.Run(name, func(t *testing.T) {
			stores.state.features.enterpriseOAuth2 = nil
			if selection.refresh {
				stores.state.features.enterpriseOAuth2 = &enterpriseOAuth2State{sessionSchema: "session_store", grantRefreshHistory: true}
			}
			stores.state.features.enterpriseSAML = nil
			if selection.saml {
				stores.state.features.enterpriseSAML = &enterpriseSAMLState{sessionSchema: "session_store"}
			}
			selected, err := stores.socialOAuthMigrationCatalog(t.Context(), []migrationHistory{{history: base}})
			if err != nil {
				t.Fatal("canonical refresh erasure history could not be composed", err)
			}
			kernelIndex := slices.IndexFunc(selected, func(h migrationHistory) bool { return h.namespace == "identity_social_kernel" })
			ordinaryIndex := slices.IndexFunc(ordinary, func(h migrationHistory) bool { return h.namespace == "identity_social_kernel" })
			if kernelIndex < 0 || ordinaryIndex < 0 {
				t.Fatal("refresh abandoned the installed identity account history")
			}
			original := ordinary[ordinaryIndex].history
			history := selected[kernelIndex].history
			if len(history) <= len(original) || !reflect.DeepEqual(history[:len(original)], original) {
				t.Fatal("refresh rewrote the canonical identity account prefix")
			}
			expected, err := (kernel.SSOEnterpriseGrantRefreshPreparationErasureMigrationSource{Base: fixedMigrationSource(original), Version: 2411}).Load(t.Context())
			if err != nil || history[len(original)].Checksum() != expected[len(original)].Checksum() {
				t.Fatal("refresh did not reuse native erasure version 2411", err)
			}
			count := 0
			for _, step := range history {
				if step.Version() == 2411 {
					count++
				}
			}
			if count != 1 {
				t.Fatal("co-selected SAML duplicated canonical refresh erasure")
			}
		})
	}
}

func TestEnterpriseOAuth2GrantRefreshPreservesEverySAMLKernelPrefix(t *testing.T) {
	base, err := (kernel.CredentialMigrationSource{Base: kernel.MigrationSource{}, Version: 1015}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for name, saml := range map[string]*enterpriseSAMLState{
		"SP":           {sessionSchema: "session_store"},
		"IdP":          {sessionSchema: "session_store", idpStorage: true},
		"logout relay": {sessionSchema: "session_store", logoutStart: &enterpriseSAMLLogoutStartState{relayState: true}},
	} {
		t.Run(name, func(t *testing.T) {
			stores := StoreSet{state: &storeState{features: &featureState{enterpriseSAML: saml}}}
			stores.state.config.Schema = "risk_store"
			original, err := stores.socialOAuthMigrationCatalog(t.Context(), []migrationHistory{{history: base}})
			if err != nil {
				t.Fatal(err)
			}
			stores.state.features.enterpriseOAuth2 = &enterpriseOAuth2State{sessionSchema: "session_store", grantRefreshHistory: true}
			selected, err := stores.socialOAuthMigrationCatalog(t.Context(), []migrationHistory{{history: base}})
			if err != nil || !reflect.DeepEqual(original, selected) {
				t.Fatal("refresh changed an already-selected SAML migration prefix", err)
			}
		})
	}
}
