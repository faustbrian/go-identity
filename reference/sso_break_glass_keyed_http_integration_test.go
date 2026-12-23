//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferenceNativeKeyedBreakGlassIssueHTTPSFromRealPasswordTOTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		enforcementAdminAdmission: true, breakGlassIssue: true, ssoBreakGlassIssueHTTPS: true,
	}, true)
}

type referenceHTTPSBreakGlassPolicy struct {
	owner, recipient identity.UserID
}

func (p referenceHTTPSBreakGlassPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := dc.Request
	outcome := authorization.Deny
	if dc.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectUser &&
		r.Subject.ID == authorization.SubjectID(p.owner) && r.Action == "identity.sso.break-glass.issue" {
		if r.Resource.Type == "identity.request-admission" && r.Resource.ID == "identity.sso.break-glass.issue" ||
			r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.recipient) {
			outcome = authorization.Allow
		}
	}
	return authorization.Decision{Outcome: outcome, Revision: 9}, nil
}

func (fixture *referenceEnforcementAdminFixture) proveKeyedBreakGlassHTTPS(t *testing.T, ctx context.Context, stores liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, serverConfig reference.ReferenceConfig, workers []deliverypg.WorkerConfig,
	nativeConfig ssopg.BreakGlassIssueConfig, browser ssopg.EnforcementAdminRequest,
) {
	t.Helper()
	keys, err := kernel.NewRequestKeyConfig("reference-break-glass-https", [32]byte{0xae}, kernel.CommandQueryPolicy{
		Clock: nativeConfig.Session.Validation.Clock, PolicyVersion: 9,
		Authorization: referenceHTTPSBreakGlassPolicy{owner: fixture.owner, recipient: fixture.breakGlass.recipient},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The selected graph retains the qualified password/TOTP-only profile;
	// it reads the original session instead of creating replacement authority.
	passwordSignin := *c.PasswordSignin
	passwordSignin.Native.SigninPolicy = ssopg.EnforcementSigninPolicy{}
	c.PasswordSignin = &passwordSignin
	otp := *c.OTP
	otp.Signin = nil
	c.OTP, c.HTTPEmailSignin = &otp, nil
	issuer := c.PasswordSignup.Issuer
	issuer.Audience = "identity.sso.break-glass"
	c.SSOBreakGlassIssue = &reference.SSOBreakGlassIssueConfiguration{
		TenantID: otpTenant, OrganizationID: string(fixture.organization),
		PolicyID: nativeConfig.PolicyID, KeyReference: nativeConfig.KeyReference,
		Authorization: nativeConfig.Authorization, RecoveryIssuer: issuer,
		ReasonCommitmentKey: nativeConfig.ReasonCommitmentKey, MaximumTOTPAge: nativeConfig.MaximumTOTPAge,
		RequestKeys: keys,
	}
	api := httptest.NewUnstartedServer(nil)
	t.Cleanup(api.Close)
	origin := "https://" + api.Listener.Addr().String()
	compose := func(configuration reference.StoreConfiguration) http.Handler {
		t.Helper()
		graph, err := reference.ComposeStores(configuration, deps)
		if err != nil {
			var invalid identity.InvalidInputError
			if errors.As(err, &invalid) {
				t.Fatal("compose selected keyed issue stores:", invalid.Field)
			}
			t.Fatal("compose selected keyed issue stores", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := graph.Close(cleanup); err != nil {
				t.Error("close selected keyed issue graph", err)
			}
		})
		providers, err := reference.ComposeProviders(graph)
		if err != nil {
			t.Fatal("compose selected keyed issue providers", err)
		}
		workerSet, err := reference.ComposeWorkers(graph, providers, workers...)
		if err != nil {
			t.Fatal("compose selected keyed issue workers", err)
		}
		features, err := reference.ComposeFeatures(graph, providers, workerSet)
		if err != nil {
			t.Fatal("compose selected keyed issue features", err)
		}
		modules := []reference.ModuleID{"identity/postgres"}
		historyKey := "keyed-break-glass-native-history"
		if configuration.HTTPSSOBreakGlassIssue != nil {
			modules = append(modules, "rate-limit/postgres")
			historyKey = "keyed-break-glass-https-history"
		}
		apply := applyRequest(t, ctx, graph, modules)
		apply.CommandID = enterpriseCommand(t)
		apply.IdempotencyKey = enterpriseKey(t, historyKey)
		if result, err := graph.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
			t.Fatal("apply selected keyed issue and administrative-rate histories", err)
		}
		var expiryInstalled bool
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='identity'
 AND table_name='identity_command_id_claims' AND column_name='request_key_expiry_fingerprint')
 AND to_regprocedure('identity.request_key_expiry_immutable()') IS NOT NULL`).Scan(&expiryInstalled); err != nil || !expiryInstalled {
			t.Fatal("selected native graph did not install its real request-key expiry history", err)
		}
		if configuration.HTTPSSOBreakGlassIssue != nil {
			var atomicInstalled bool
			if err := stores.pool.Raw().QueryRow(ctx, `SELECT to_regclass('public.rate_limit_atomic_commands') IS NOT NULL`).Scan(&atomicInstalled); err != nil || !atomicInstalled {
				t.Fatal("selected HTTP graph did not install its shared atomic-rate history", err)
			}
		}
		if err := features.Initialize(ctx); err != nil {
			t.Fatal("initialize selected keyed issue graph", err)
		}
		server, err := reference.NewServer(serverConfig, deps, features)
		if err != nil {
			t.Fatal("compose selected keyed issue server", err)
		}
		if ready := server.Readiness(ctx); !ready.Ready {
			t.Fatal("selected keyed issue graph is not ready", ready.Failures)
		}
		return server.Handler()
	}
	off := compose(c)
	c.HTTPSSOBreakGlassIssue = &reference.HTTPSSOBreakGlassIssueConfiguration{
		Origins: []identityhttp.Origin{identityhttp.Origin(origin)}, AdminNamespace: "reference-break-glass-admin", AdminKey: [32]byte{0xaf},
		Denied: func(context.Context, organizationhttp.AdminRateEvent) error {
			t.Error("bounded HTTPS witness exhausted shared admin quota")
			return nil
		},
	}
	for _, name := range []string{"missing native", "wrong audience", "missing request keys", "unguarded password profile"} {
		t.Run(name, func(t *testing.T) {
			invalid := c
			native := *c.SSOBreakGlassIssue
			invalid.SSOBreakGlassIssue = &native
			switch name {
			case "missing native":
				invalid.SSOBreakGlassIssue = nil
			case "wrong audience":
				native.RecoveryIssuer.Audience = "identity.unrelated"
			case "missing request keys":
				native.RequestKeys = kernel.RequestKeyConfig{}
			case "unguarded password profile":
				signin := *c.PasswordSignin
				signin.Native.SigninPolicy = nil
				invalid.PasswordSignin = &signin
			}
			graph, err := reference.ComposeStores(invalid, deps)
			if err == nil {
				_ = graph.Close(ctx)
				t.Fatal("incomplete keyed issuance selection admitted")
			}
			var input identity.InvalidInputError
			if !errors.As(err, &input) || input.Field != "reference_sso_break_glass_issue" {
				t.Fatal("keyed selection failed outside its configuration boundary", err)
			}
		})
	}
	on := compose(c)
	// Both handlers are actual Reference graphs; only explicit HTTP selection
	// differs. The switch is test custody, not a local route or native adapter.
	var selected atomic.Value
	selected.Store(off)
	api.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		selected.Load().(http.Handler).ServeHTTP(w, r)
	})
	api.Config.ReadHeaderTimeout, api.Config.ReadTimeout, api.Config.WriteTimeout = time.Second, 5*time.Second, 6*time.Second
	api.StartTLS()
	client := api.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cookie, err := browser.Cookie.Reveal()
	if err != nil {
		t.Fatal("original browser cookie unavailable")
	}
	csrf, err := browser.CSRF.Reveal()
	if err != nil {
		t.Fatal("original stored synchronizer unavailable")
	}
	attrs, err := fixture.configuration.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	type responseProjection struct {
		CommandID     string    `json:"commandID"`
		CommitOutcome string    `json:"commitOutcome"`
		AuditID       string    `json:"auditID"`
		ExpiresAt     time.Time `json:"expiresAt"`
		Capability    string    `json:"capability"`
	}
	requestKey := "reference-original-https-break-glass"
	invoke := func(body map[string]any, synchronizer string) (int, responseProjection, map[string]json.RawMessage) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/v1/sso/break-glass/issue", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("Idempotency-Key", requestKey)
		r.Header.Set("X-CSRF-Token", synchronizer)
		r.AddCookie(&http.Cookie{Name: attrs.Name, Value: cookie})
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("actual keyed HTTPS request failed", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		defer clear(data)
		if readErr != nil || closeErr != nil || response.TLS == nil || len(data) > 4096 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("Location") != "" {
			t.Fatal("keyed HTTPS response violated bounded no-store credential custody")
		}
		for _, secret := range []string{cookie, csrf, body["reason"].(string)} {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("keyed response disclosed browser or protected request input")
			}
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(data, &fields) != nil {
			t.Fatal("keyed HTTPS response was not a JSON object")
		}
		var result responseProjection
		if response.StatusCode == http.StatusOK {
			decoder := json.NewDecoder(bytes.NewReader(data))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&result) != nil {
				t.Fatal("keyed response exceeded closed success projection")
			}
		} else if len(fields) != 1 || fields["error"] == nil {
			t.Fatal("keyed rejection disclosed receipt or credential fields")
		}
		return response.StatusCode, result, fields
	}
	readEffects := func() [7]int {
		t.Helper()
		var p [7]int
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.break-glass.issue'),
 (SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose='identity.sso.break-glass.consume'),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.issue_break_glass' AND outcome=1 AND subject_id=$2),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.break-glass.consume'),
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=$1 AND namespace='reference-break-glass-https'),
 (SELECT coalesce(sum(version),0) FROM session_store.sessions WHERE tenant_id=$1)`, otpTenant, string(fixture.organization)).Scan(&p[0], &p[1], &p[2], &p[3], &p[4], &p[5], &p[6]); err != nil {
			t.Fatal("read keyed HTTPS native effects", err)
		}
		return p
	}
	body := map[string]any{"organizationID": fixture.organization, "policyVersion": uint64(7), "recipient": fixture.breakGlass.recipient, "reason": "Synthetic mounted keyed recovery exercise"}
	baseline := readEffects()
	if status, _, _ := invoke(body, csrf); status != http.StatusNotFound || readEffects() != baseline {
		t.Fatal("flag-off mount issued or reached native owner", status)
	}
	selected.Store(on)
	wrong, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	wrongWire, err := wrong.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	// The published HTTP adapter enforces Origin and synchronizer structure;
	// its actual native owner authenticates the stored synchronizer before
	// request-key mapping or issuance. Reaching that owner is not disclosure.
	if status, _, _ := invoke(body, wrongWire); status != http.StatusForbidden || readEffects() != baseline {
		t.Fatal("wrong stored synchronizer disclosed or issued", status)
	}
	status, fresh, freshFields := invoke(body, csrf)
	if status != http.StatusOK || fresh.CommitOutcome != "committed" || fresh.CommandID == "" || fresh.AuditID == "" || fresh.Capability == "" || fresh.ExpiresAt.IsZero() || len(freshFields) != 5 {
		t.Fatal("fresh opt-in HTTPS failed exact native disclosure", status)
	}
	command, err := identity.ParseCommandID(fresh.CommandID)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(fresh.Capability, fixture.configuration.PasswordSignup.Issuer.Crypto.Limits)
	if err != nil {
		t.Fatal("fresh HTTPS did not return opaque native proof")
	}
	fresh.Capability = ""
	clear(freshFields["capability"])
	delete(freshFields, "capability")
	defer func() {
		if err := proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }); err != nil {
			t.Error("release native HTTPS proof custody", err)
		}
	}()
	grant, originID, plan, err := nativeConfig.Issuer.ReadSSOBreakGlassOrigin(ctx, stores.pool, proof, otpTenant, string(fixture.organization), 7)
	if err != nil || originID != command || grant.Payload().CorrelationID != string(command) || plan.ProofFingerprint != grant.EnvelopeDigest() || !plan.ExpiresAt.Equal(fresh.ExpiresAt) {
		t.Fatal("fresh HTTPS proof lacked exact persisted authoritative origin", err)
	}
	want := baseline
	want[0]++
	want[1]++
	want[2]++
	want[5]++
	if readEffects() != want {
		t.Fatal("fresh HTTPS did not create exactly one native issuance and audit")
	}
	for range 2 {
		status, repeated, fields := invoke(body, csrf)
		if status != http.StatusOK || repeated.CommandID != fresh.CommandID || repeated.AuditID != fresh.AuditID || repeated.CommitOutcome != "committed" || repeated.Capability != "" || !repeated.ExpiresAt.IsZero() || len(fields) != 3 || fields["capability"] != nil || fields["expiresAt"] != nil || readEffects() != want {
			t.Fatal("HTTPS committed retry rerendered credential or changed original metadata/effects", status)
		}
	}
	changed := map[string]any{"organizationID": fixture.organization, "policyVersion": uint64(7), "recipient": fixture.breakGlass.recipient, "reason": body["reason"].(string) + " changed"}
	if status, _, _ := invoke(changed, csrf); status != http.StatusConflict || readEffects() != want {
		t.Fatal("HTTPS changed intent acquired disclosure or effects", status)
	}
	id, err := base64.RawURLEncoding.DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	var auditCount, outbox int
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.record_id=$2 AND r.action='identity.sso.issue_break_glass' AND r.outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, id, fresh.AuditID).Scan(&auditCount, &outbox); err != nil || auditCount != 1 || outbox != 0 {
		t.Fatal("HTTPS original lost stable native audit or acquired outbox effects", err)
	}

	// Bounded expiry over HTTPS: an out-of-bound expiry consumes no key, a
	// shortened grant signs exactly its expiry, an exact retry replays, the
	// same key with another expiry conflicts, and a committed shortened grant
	// retried after its own expiry still replays.
	dbNow := func() time.Time {
		t.Helper()
		var at time.Time
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at.UTC().Truncate(time.Second)
	}
	withExpiry := func(at time.Time) map[string]any {
		b := map[string]any{"organizationID": fixture.organization, "policyVersion": uint64(7), "recipient": fixture.breakGlass.recipient,
			"reason": "Synthetic bounded keyed recovery exercise"}
		b["expiresAt"] = at.Format(time.RFC3339)
		return b
	}
	before := readEffects()
	requestKey = "reference-bounded-https-out-of-bound"
	if status, _, _ := invoke(withExpiry(dbNow().Add(20*time.Minute)), csrf); status != http.StatusBadRequest || readEffects() != before {
		t.Fatal("out-of-bound HTTPS expiry was not refused before the key", status)
	}
	requestKey = "reference-bounded-https-shortened"
	shortened := withExpiry(dbNow().Add(10 * time.Minute))
	status, granted, _ := invoke(shortened, csrf)
	if status != http.StatusOK || granted.Capability == "" || granted.ExpiresAt.Format(time.RFC3339) != shortened["expiresAt"] {
		t.Fatal("shortened HTTPS grant did not disclose its requested expiry", status)
	}
	signed, err := capability.Verify(ctx, granted.Capability, fixture.configuration.PasswordSignup.Issuer.Crypto.Resolver,
		capability.VerifyOptions{Issuer: fixture.configuration.PasswordSignup.Issuer.Crypto.Issuer, Now: time.Now().UTC(), Limits: fixture.configuration.PasswordSignup.Issuer.Crypto.Limits})
	if err != nil || !signed.Payload().ExpiresAt.Equal(granted.ExpiresAt) {
		t.Fatal("signed HTTPS grant expiry differs from the disclosed expiry", err)
	}
	if status, replay, _ := invoke(shortened, csrf); status != http.StatusOK || replay.CommandID != granted.CommandID || replay.Capability != "" {
		t.Fatal("exact HTTPS retry with the same expiry did not replay without a credential", status)
	}
	if status, _, _ := invoke(withExpiry(dbNow().Add(11*time.Minute)), csrf); status != http.StatusConflict {
		t.Fatal("the same HTTPS key with another expiry did not conflict", status)
	}
	requestKey = "reference-bounded-https-brief"
	brief := withExpiry(dbNow().Add(8 * time.Second))
	status, briefGrant, _ := invoke(brief, csrf)
	if status != http.StatusOK || briefGrant.Capability == "" {
		t.Fatal("brief HTTPS grant did not commit", status)
	}
	expiry, err := time.Parse(time.RFC3339, brief["expiresAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(expiry) + 1500*time.Millisecond)
	if status, late, _ := invoke(brief, csrf); status != http.StatusOK || late.CommandID != briefGrant.CommandID || late.Capability != "" {
		t.Fatal("exact HTTPS retry after the shortened grant expired did not replay its original receipt", status)
	}
}
