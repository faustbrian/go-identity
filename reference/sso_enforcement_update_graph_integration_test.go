//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresSSOEnforcementUpdateHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		enforcementAdminAdmission: true, enforcementActivation: true, ssoEnforcementUpdateHTTPS: true,
	}, true)
}

func (f *referenceEnforcementAdminFixture) proveHTTPSUpdate(t *testing.T, ctx context.Context, live liveStores, config reference.StoreConfiguration, deps reference.ReferenceDependencies,
	serverConfig reference.ReferenceConfig, workers []deliverypg.WorkerConfig, originalClient *http.Client, originalBase string, cookies []*http.Cookie, csrf string,
) {
	t.Helper()
	const path = "/v1/sso/enforcement/update"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, originalBase+path, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := originalClient.Do(request)
	if err != nil {
		t.Fatal("baseline server did not respond for the unselected route", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatal("baseline server exposed enforcement update without selection", res.StatusCode)
	}

	var now time.Time
	if err := live.pool.Raw().QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal("read primary enforcement fixture clock", err)
	}
	until := now.Add(time.Minute)
	issuer := config.PasswordSignup.Issuer
	issuer.Audience = "identity.sso.break-glass"
	config.SSOEnforcementUpdate = &reference.SSOEnforcementUpdateConfiguration{
		TenantID: otpTenant, OrganizationID: string(f.organization), PolicyID: "reference-enforcement-https", KeyReference: "issue-envelope",
		Authorization: f.policy(t, "org:sso-enforce", until), BreakGlassAuthorization: &referenceBreakGlassAuthorization{owner: f.policy(t, "org:sso-break-glass", until)},
		RecoveryIssuer: issuer, ReasonCommitmentKey: [32]byte{0xd2}, MaximumTOTPAge: 5 * time.Minute,
	}
	api := httptest.NewUnstartedServer(nil)
	t.Cleanup(api.Close)
	origin := "https://" + api.Listener.Addr().String()
	config.HTTPSSOEnforcementUpdate = &reference.HTTPSSOEnforcementUpdateConfiguration{
		Origins: []identityhttp.Origin{identityhttp.Origin(origin)}, AdminNamespace: "reference-enforcement-https",
		AdminKey: [32]byte{0xdb}, Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
			t.Error("healthy enforcement journey unexpectedly exhausted its administrative quota")
			return ctx.Err()
		},
	}
	stores, err := reference.ComposeStores(config, deps)
	if err != nil {
		var invalid identity.InvalidInputError
		if errors.As(err, &invalid) {
			t.Fatal("compose enforcement HTTPS stores:", invalid.Field)
		}
		t.Fatal("compose enforcement HTTPS stores", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stores.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal("compose enforcement HTTPS providers", err)
	}
	workerSet, err := reference.ComposeWorkers(stores, providers, workers...)
	if err != nil {
		t.Fatal("compose enforcement HTTPS workers", err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workerSet)
	if err != nil {
		t.Fatal("compose enforcement HTTPS features", err)
	}
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"rate-limit/postgres"})
	apply.CommandID = enterpriseCommand(t)
	apply.IdempotencyKey = enterpriseKey(t, "enforcement-https-rate-history")
	if result, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply enforcement browser administrative-rate history", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize real enforcement HTTPS graph", err)
	}
	server, err := reference.NewServer(serverConfig, deps, features)
	if err != nil {
		t.Fatal("compose selected enforcement HTTPS routes", err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("enforcement HTTPS graph is not ready", ready.Failures)
	}
	api.Config.Handler = server.Handler()
	api.StartTLS()
	client := api.Client()
	client.Timeout = 5 * time.Second
	live.config = config
	// The composed router's provider window is left at its default. With two
	// enabled providers in the organization, the former window of one would
	// refuse every route with a conflict; the default routes.
	var enabled int
	if err := live.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND enabled`,
		otpTenant, string(f.organization)).Scan(&enabled); err != nil || enabled != 2 || config.SSOEnforcementUpdate.MaximumProviders != 0 {
		t.Fatal("the composed enforcement graph does not route with two providers on the default window", enabled, err)
	}
	proveReferenceSSOEnforcementUpdateHTTPS(t, ctx, live, client, api.URL, origin, cookies, csrf, f.organization, f.activation.provider, f.activation.domain)
}
