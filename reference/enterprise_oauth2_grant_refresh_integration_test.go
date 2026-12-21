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
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// Reuse the normal real-primary and local synthetic issuer configuration,
// stopping before any signup, provider registration, callback or exchange.
func TestReferencePostgresEnterpriseOAuth2GrantRefreshComposition(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOAuth2: true,
		enterpriseOAuth2RefreshComposition: true,
	})
}

func proveReferenceEnterpriseOAuth2GrantRefreshComposition(t *testing.T, ctx context.Context, c reference.StoreConfiguration,
	deps reference.ReferenceDependencies, worker deliverypg.WorkerConfig, provider *referenceEnterpriseIssuer,
) {
	t.Helper()
	if c.EnterpriseOAuth2 == nil || provider == nil || !provider.oauth2 || c.DurableAdmission == nil || c.Organization == nil || c.Organization.Invitations == nil {
		t.Fatal("composition proof requires the original native OAuth2 fixture and task-owned primary")
	}
	invitationWorker := worker
	invitationWorker.ProviderConfigVersion = c.Organization.Invitations.ProviderVersion
	var ordinary, selected []reference.SchemaArtifact
	for _, profile := range []struct {
		name             string
		selected, retain bool
	}{
		{name: "ordinary"},
		{name: "selected", selected: true},
		{name: "retained only", retain: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			configuration := c
			native := *c.EnterpriseOAuth2
			native.GrantRefresh, native.RetainGrantRefreshHistory = profile.selected, profile.retain
			configuration.EnterpriseOAuth2 = &native
			stores, err := reference.ComposeStores(configuration, deps)
			if err != nil {
				t.Fatal("actual native OAuth2 graph construction failed", err)
			}
			t.Cleanup(func() {
				cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
				defer stop()
				if err := stores.Close(cleanup); err != nil {
					t.Error("owned composition cleanup failed", err)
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
			handle, err := features.EnterpriseOAuth2GrantRefresh()
			if profile.selected {
				if err != nil || handle == nil {
					t.Fatal("actual selected native completion did not expose its guarded refresh handle", err)
				}
			} else if handle != nil || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("ordinary or retained-only graph exposed refresh", err)
			}

			erasureVersion := uint64(2410)
			if profile.selected || profile.retain {
				erasureVersion = 2411
			}
			catalog, err := stores.ReferenceSchemaGenerate(ctx, reference.ReferenceSchemaGenerateRequest{
				Modules: []reference.ModuleID{"sso/postgres", "identity/postgres"},
				TargetVersions: []reference.ModuleVersion{
					{Module: "sso/postgres", Version: 6}, {Module: "identity/postgres", Version: erasureVersion},
				},
			})
			if err != nil {
				t.Fatal("actual selected graph did not export its exact native migration catalog", err)
			}
			var grants []reference.SchemaArtifact
			erasures := 0
			for _, artifact := range catalog.Artifacts {
				if artifact.Module == "sso/postgres" {
					grants = append(grants, artifact)
				}
				if artifact.Module == "identity/postgres" && artifact.MigrationID == "2411_identity_sso_enterprise_grant_refresh_preparation_erasure" {
					erasures++
					expected, err := (kernel.SSOEnterpriseGrantRefreshPreparationErasureMigrationSource{Base: kernel.MigrationSource{}, Version: 2411}).Load(ctx)
					if err != nil || artifact.SQL != expected[len(expected)-1].UpSQL() {
						t.Fatal("actual graph changed the existing native refresh-erasure source", err)
					}
				}
			}
			if profile.selected || profile.retain {
				if erasures != 1 || len(grants) != len(ordinary)+4 || !reflect.DeepEqual(grants[:len(ordinary)], ordinary) {
					t.Fatal("actual selected graph changed the ordinary prefix or omitted canonical refresh history")
				}
				proveReferenceEnterpriseOAuth2GrantRefreshSources(t, ctx, grants[len(ordinary):])
				if profile.retain && !reflect.DeepEqual(grants, selected) {
					t.Fatal("disabling refresh abandoned the selected native migration history")
				}
			} else if erasures != 0 {
				t.Fatal("ordinary graph unexpectedly selected refresh erasure")
			}
			if profile.name == "ordinary" {
				ordinary = grants
			}
			if profile.selected {
				selected = grants
			}
			if err := stores.Close(ctx); err != nil {
				t.Fatal(err)
			}
			if handle, err := features.EnterpriseOAuth2GrantRefresh(); handle != nil || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("closed actual graph exposed a retained refresh owner", err)
			}
		})
	}
	if provider.posts.Load() != 0 {
		t.Fatal("composition or catalog inspection invoked the synthetic provider exchange")
	}
}

func proveReferenceEnterpriseOAuth2GrantRefreshSources(t *testing.T, ctx context.Context, got []reference.SchemaArtifact) {
	t.Helper()
	var expected []migrations.Migration
	for _, source := range []migrations.Source{
		ssopg.ProviderGrantFenceMigrationSource{Version: 1},
		ssopg.ProviderGrantRefreshMigrationSource{Version: 2, ValidationVersion: 3, ReceiptVersion: 4},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		expected = append(expected, steps...)
	}
	for i, artifact := range got {
		step := expected[i]
		id := strconv.FormatUint(uint64(step.Version()), 10) + "_" + step.Name()
		if artifact.MigrationID != id || artifact.SQL != step.UpSQL() || artifact.SourceDigest == ([32]byte{}) || artifact.SourceDigest != got[0].SourceDigest {
			t.Fatal("actual consumer catalog diverged from its exact native refresh source")
		}
	}
}
