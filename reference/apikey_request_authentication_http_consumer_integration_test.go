//go:build integration

package reference_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	apikeyhttp "github.com/faustbrian/go-identity/http/apikey"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

type referenceRequestAuthenticationVerifier struct {
	apikey.AtomicVerifier
	calls atomic.Int64
}

func (v *referenceRequestAuthenticationVerifier) VerifyAndConsume(ctx context.Context, r apikey.AtomicVerificationRequest) (apikey.AtomicVerificationResult, error) {
	v.calls.Add(1)
	return v.AtomicVerifier.VerifyAndConsume(ctx, r)
}

// The genuine signup hook selects an API-key graph only after the browser
// baseline exists. This fixture owns no product route or replacement authority;
// the TLS host borrows the public extractor and the graph's native key owner.
func proveReferenceAPIKeyRequestAuthenticationHTTP(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, origin string, user identity.UserID) {
	t.Helper()
	configureReferenceAPIKey(t, &c, origin)
	native := *c.APIKey
	spec := native.Configuration.Spec()
	spec.Quota = apikey.QuotaTokenBucket
	spec.TokenBucket = apikey.TokenBucketPolicy{Capacity: 2, RefillAmount: 1, RefillInterval: time.Hour}
	var err error
	native.Configuration, err = apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	c.APIKey = &native
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin = &signin, nil
	c.HTTPAPIKey = nil
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity", "identity/apikey/postgres"})
	request.CommandID = "migration_apikey_request_0001"
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("apply-api-key-request-original"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := stores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("request-authentication native API-key migration", err)
	}
	// Quota storage is an explicit native fixture prerequisite, not a change to
	// Reference's production migration configuration or an implicit table write.
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("identity_api_key_quotas")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(apikeypg.QuotaMigrationSource{Version: 7101}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runner.Up(ctx); err != nil || len(out.Records()) != 1 {
		t.Fatal("explicit native quota migration", err)
	}
	if out, err := runner.Up(ctx); err != nil || len(out.Records()) != 0 {
		t.Fatal("native quota migration replay changed installed history", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("finite-quota Reference graph initialization", err)
	}
	caller := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	owner, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-request-authentication-key"))
	if err != nil {
		t.Fatal(err)
	}
	issued, err := owner.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: key, Name: "Reference HTTP request", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("genuine Reference API-key issuance", err)
	}
	record, ok := issued.Record()
	if !ok || record.Owner.Spec().Kind != apikey.OwnerUser || record.Owner.Spec().UserID != user {
		t.Fatal("issued key lost its genuine registered owner")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal("original issued key unavailable to HTTPS consumer")
	}
	primary := &referenceRequestAuthenticationVerifier{AtomicVerifier: owner}
	extractor, err := apikeyhttp.NewRequestAuthenticator(apikeyhttp.RequestAuthenticatorConfig{
		Authentication: apikey.AuthenticatorConfig{
			Enabled: true, Header: "x-api-key", CompetingHeaders: []string{"x-other-key"},
			Configuration: native.Configuration, Verifier: primary, Clock: clock.System{}, DebitAmount: 1,
		},
		CompetingQueryParameters: []string{"api_key"},
	})
	if err != nil {
		t.Fatal("public HTTP extractor and Reference native composition", err)
	}
	selection := apikeyhttp.RequestAuthenticationSelection{
		Allowed: true, AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)),
		TenantID: otpTenant, Candidate: record.ID, RequiredPermissions: []string{"invoice.read"},
	}
	type observation struct {
		out                 apikey.RequestAuthenticationResult
		err                 error
		checks, occurrences int
	}
	observed := make(chan observation, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestContext, endRequest := context.WithTimeout(r.Context(), 5*time.Second)
		defer endRequest()
		r = r.WithContext(requestContext)
		var result observation
		for name, values := range r.Header {
			if strings.EqualFold(name, "x-api-key") {
				result.occurrences += len(values)
			}
		}
		result.out, result.err = extractor.Authenticate(r, selection)
		status := http.StatusUnauthorized
		if result.err == nil && result.out.Selected {
			status = http.StatusNoContent
			for range 3 {
				subject, authorizeErr := result.out.Principal.Authorize(otpTenant, []string{"invoice.read"}, time.Now())
				if authorizeErr != nil || subject.Kind != authorization.SubjectUser || subject.ID != authorization.SubjectID(user) {
					result.err = apikey.ErrDenied
					status = http.StatusForbidden
					break
				}
				result.checks++
			}
		}
		endRequest()
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		observed <- result
	}))
	server.Config.ReadHeaderTimeout = 2 * time.Second
	server.Config.WriteTimeout = 7 * time.Second
	t.Cleanup(server.Close)
	server.StartTLS()
	client := server.Client()
	client.Timeout = 8 * time.Second
	call := func(t *testing.T, edit func(*http.Request)) (int, observation) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/?limit=20", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header["X-API-Key"] = []string{wire}
		if edit != nil {
			edit(r)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("real HTTPS request-authentication fixture unavailable")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 1025))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) != 0 || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Cookies()) != 0 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("request-authentication response exposed state or emitted a cookie")
		}
		select {
		case result := <-observed:
			return response.StatusCode, result
		case <-ctx.Done():
			t.Fatal("HTTPS consumer observation exceeded the fixture deadline")
			return 0, observation{}
		}
	}
	type effects struct{ sessions, issuances, keyCommands int }
	observeEffects := func() effects {
		t.Helper()
		var out effects
		err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id=$3)`,
			otpTenant, string(user), string(record.ID)).Scan(&out.sessions, &out.issuances, &out.keyCommands)
		if err != nil {
			t.Fatal("Reference request effect observation", err)
		}
		return out
	}
	observeBucket := func() (string, time.Time) {
		t.Helper()
		var balance string
		var observedAt time.Time
		err := f.pool.Raw().QueryRow(ctx, `SELECT balance::text,observed_at FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`,
			otpTenant, spec.ID, string(record.ID)).Scan(&balance, &observedAt)
		if err != nil {
			t.Fatal("Reference request quota observation", err)
		}
		return balance, observedAt
	}
	before := observeEffects()
	if before.sessions == 0 || before.issuances == 0 {
		t.Fatal("HTTP request consumer lacks genuine registration and session preconditions")
	}
	status, accepted := call(t, nil)
	if status != http.StatusNoContent || accepted.err != nil || accepted.checks != 3 || accepted.occurrences != 1 || !accepted.out.Selected || accepted.out.Verification.Validate() != nil || accepted.out.Verification.AttemptID != selection.AttemptID || accepted.out.Verification.State != apikey.VerificationAttemptDebited || accepted.out.Verification.Result == nil || accepted.out.Verification.Result.Record.ID != record.ID || accepted.out.Verification.Quota == nil || accepted.out.Verification.Quota.Remaining != 1 || primary.calls.Load() != 1 {
		t.Fatal("one real HTTP request and downstream checks did not preserve exactly one native debit", accepted.err)
	}
	if _, err := accepted.out.Principal.Authorize(otpTenant, nil, time.Now()); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("HTTP request completion left reusable authority")
	}
	after := observeEffects()
	if after.sessions != before.sessions || after.issuances != before.issuances || after.keyCommands != before.keyCommands+1 {
		t.Fatal("HTTP request minted a session, issuance or multiple verification attempts")
	}
	balance, quotaObserved := observeBucket()
	if balance != "3600000000" {
		t.Fatal("HTTP request consumed other than one of two finite native tokens")
	}
	cases := []struct {
		name        string
		occurrences int
		selected    bool
		edit        func(*http.Request)
	}{
		{"duplicate-occurrences", 2, true, func(r *http.Request) { r.Header["X-API-Key"] = []string{wire, wire} }},
		{"case-alias", 2, true, func(r *http.Request) { r.Header["x-api-key"] = []string{wire} }},
		{"comma-collapsed", 1, true, func(r *http.Request) { r.Header["X-API-Key"] = []string{wire + "," + wire} }},
		{"competing-authenticated-bearer", 1, true, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+caller.Bearer.Token()) }},
		{"competing-cookie-channel", 1, true, func(r *http.Request) { r.Header.Set("Cookie", "preference=dark") }},
		{"competing-configured-header", 1, true, func(r *http.Request) { r.Header.Set("X-Other-Key", wire) }},
		{"competing-query", 1, true, func(r *http.Request) { r.URL.RawQuery = "api_key=" + url.QueryEscape(wire) }},
		{"bearer-without-selected-header", 0, false, func(r *http.Request) {
			delete(r.Header, "X-API-Key")
			r.Header.Set("Authorization", "Bearer "+caller.Bearer.Token())
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, rejected := call(t, tc.edit)
			if status != http.StatusUnauthorized || rejected.occurrences != tc.occurrences || rejected.out.Selected != tc.selected || rejected.checks != 0 || rejected.out.Verification.Result != nil || primary.calls.Load() != 1 {
				t.Fatal("ambiguous/absent selected header authenticated, fell back or repeated native verification")
			}
			if tc.selected && rejected.err == nil || !tc.selected && rejected.err != nil {
				t.Fatal("HTTP extractor lost selected-denial versus absent-header decline semantics")
			}
			if _, err := rejected.out.Principal.Authorize(otpTenant, nil, time.Now()); !errors.Is(err, apikey.ErrDenied) {
				t.Fatal("rejected HTTP credential carried usable authority")
			}
			unchanged := observeEffects()
			unchangedBalance, unchangedObserved := observeBucket()
			if unchanged != after || unchangedBalance != balance || !unchangedObserved.Equal(quotaObserved) {
				t.Fatal("HTTP pre-lookup rejection changed a native command, quota or session record")
			}
		})
	}
}
