//go:build integration

package reference_test

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// Reuse existing task-owned PostgreSQL and loopback issuer configuration,
// returning before any user, provider, callback or grant operation executes.
func TestReferencePostgresEnterpriseOAuth2GrantRevocationComposition(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOAuth2: true,
		enterpriseOAuth2RevokeComposition: true,
	})
}

func proveReferenceEnterpriseOAuth2GrantRevocationComposition(t *testing.T, ctx context.Context, c reference.StoreConfiguration,
	deps reference.ReferenceDependencies, worker deliverypg.WorkerConfig, provider *referenceEnterpriseIssuer,
) {
	t.Helper()
	if c.EnterpriseOAuth2 == nil || provider == nil || !provider.oauth2 || c.DurableAdmission == nil || c.Organization == nil || c.Organization.Invitations == nil {
		t.Fatal("revocation composition requires the existing original OAuth2 fixture")
	}
	invitationWorker := worker
	invitationWorker.ProviderConfigVersion = c.Organization.Invitations.ProviderVersion
	t.Run("explicit empty endpoint", func(t *testing.T) {
		configuration := c
		native := *c.EnterpriseOAuth2
		native.GrantRevocation = &reference.EnterpriseOAuth2GrantRevocationConfiguration{}
		configuration.EnterpriseOAuth2 = &native
		stores, err := reference.ComposeStores(configuration, deps)
		if err == nil {
			_ = stores.Close(ctx)
			t.Fatal("actual original graph silently ignored explicit empty revocation configuration")
		}
	})
	var ordinary, refresh, revoke []reference.SchemaArtifact
	for _, profile := range []struct {
		name                                             string
		refresh, revoke, retainRefresh, retainRevocation bool
	}{
		{name: "ordinary"},
		{name: "refresh only", refresh: true},
		{name: "revocation only", revoke: true},
		{name: "co-selected", refresh: true, revoke: true},
		{name: "retained revocation only", retainRevocation: true},
		{name: "retained both", retainRefresh: true, retainRevocation: true},
		{name: "revocation with installed refresh history", revoke: true, retainRefresh: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			configuration := c
			native := *c.EnterpriseOAuth2
			native.GrantRefresh, native.RetainGrantRefreshHistory = profile.refresh, profile.retainRefresh
			native.GrantRevocation, native.RetainGrantRevocationHistory = nil, profile.retainRevocation
			if profile.revoke {
				native.GrantRevocation = &reference.EnterpriseOAuth2GrantRevocationConfiguration{EndpointURL: provider.server.URL + "/revoke"}
			}
			configuration.EnterpriseOAuth2 = &native
			stores, err := reference.ComposeStores(configuration, deps)
			if err != nil {
				t.Fatal("actual original native owner did not compose", err)
			}
			t.Cleanup(func() {
				cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
				defer stop()
				if err := stores.Close(cleanup); err != nil {
					t.Error(err)
				}
			})
			providers, err := reference.ComposeProviders(stores)
			if err != nil {
				t.Fatal(err)
			}
			workers, err := reference.ComposeWorkers(stores, providers, worker, invitationWorker)
			if err != nil {
				t.Fatal(err)
			}
			features, err := reference.ComposeFeatures(stores, providers, workers)
			if err != nil {
				t.Fatal(err)
			}
			handle, err := features.EnterpriseOAuth2GrantRevocation()
			if profile.revoke {
				if err != nil || handle == nil {
					t.Fatal("selected actual owner did not expose a guarded revocation handle", err)
				}
			} else if handle != nil || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("ordinary, refresh or retained-only graph exposed revocation", err)
			}
			refreshHandle, refreshErr := features.EnterpriseOAuth2GrantRefresh()
			if profile.refresh {
				if refreshErr != nil || refreshHandle == nil {
					t.Fatal("revocation changed selected refresh availability", refreshErr)
				}
			} else if refreshHandle != nil || !errors.As(refreshErr, new(identity.UnavailableError)) {
				t.Fatal("revocation or retained history implicitly selected refresh", refreshErr)
			}
			catalog, err := stores.ReferenceSchemaGenerate(ctx, reference.ReferenceSchemaGenerateRequest{
				Modules: []reference.ModuleID{"sso/postgres"}, TargetVersions: []reference.ModuleVersion{{Module: "sso/postgres", Version: 6}},
			})
			if err != nil {
				t.Fatal("actual consumer could not export its native migration catalog", err)
			}
			if ordinary != nil && (len(catalog.Artifacts) < len(ordinary) || !reflect.DeepEqual(catalog.Artifacts[:len(ordinary)], ordinary)) {
				t.Fatal("revocation changed the installed protocol/vault migration prefix")
			}
			if profile.name == "ordinary" {
				ordinary = catalog.Artifacts
			}
			refreshHistory := profile.refresh || profile.retainRefresh
			revokeHistory := profile.revoke || profile.retainRevocation
			if refreshHistory && len(refresh) != 0 && (len(catalog.Artifacts) < len(refresh) || !reflect.DeepEqual(catalog.Artifacts[:len(refresh)], refresh)) {
				t.Fatal("co-selection changed the published refresh history")
			}
			if profile.name == "refresh only" {
				refresh = catalog.Artifacts
			}
			proveReferenceEnterpriseOAuth2GrantRevocationSources(t, ctx, catalog.Artifacts[len(ordinary):], refreshHistory, revokeHistory)
			if profile.name == "revocation only" {
				revoke = catalog.Artifacts
			}
			if profile.name == "retained revocation only" && !reflect.DeepEqual(catalog.Artifacts, revoke) {
				t.Fatal("disabling revocation abandoned its original retained native history")
			}
			if err := stores.Close(ctx); err != nil {
				t.Fatal(err)
			}
			if got, err := features.EnterpriseOAuth2GrantRevocation(); got != nil || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("closed actual graph exposed revocation", err)
			}
		})
	}
	if provider.posts.Load() != 0 {
		t.Fatal("composition invoked the synthetic provider exchange")
	}
}

func proveReferenceEnterpriseOAuth2GrantRevocationSources(t *testing.T, ctx context.Context, got []reference.SchemaArtifact, refresh, revoke bool) {
	t.Helper()
	var sources []migrations.Source
	if refresh || revoke {
		sources = append(sources, ssopg.ProviderGrantFenceMigrationSource{Version: 1})
	}
	if refresh {
		sources = append(sources, ssopg.ProviderGrantRefreshMigrationSource{Version: 2, ValidationVersion: 3, ReceiptVersion: 4})
	}
	if revoke {
		sources = append(sources, ssopg.ProviderGrantRevocationReceiptMigrationSource{Version: 1})
	}
	var expected []migrations.Migration
	for _, source := range sources {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		expected = append(expected, steps...)
	}
	if len(got) != len(expected) {
		t.Fatal("actual consumer selected duplicated or unrelated grant histories")
	}
	for i, artifact := range got {
		step := expected[i]
		id := strconv.FormatUint(uint64(step.Version()), 10) + "_" + step.Name()
		if artifact.MigrationID != id || artifact.SQL != step.UpSQL() || artifact.SourceDigest == ([32]byte{}) {
			t.Fatal("consumer changed native source bytes, identity or ordering")
		}
	}
}
