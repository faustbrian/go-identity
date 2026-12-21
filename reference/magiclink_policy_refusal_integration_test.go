//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	magichttp "github.com/faustbrian/go-identity/http/magiclink"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	magicpg "github.com/faustbrian/go-identity/magiclink/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

func TestReferencePostgresMagicLinkPolicyRefusalHTTPS(t *testing.T) {
	t.Run("ordinary-signup", func(t *testing.T) {
		proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true}, false, true, false, false, true)
	})
	t.Run("retained-signup-and-current-risk", func(t *testing.T) {
		fixture := &referenceMagicLinkPolicyRefusalFixture{}
		proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, magicLinkPolicyRefusal: fixture}, false, true, false, false, true)
		if !fixture.signup || !fixture.risk {
			t.Fatal("selected actual Reference refusal profile was skipped")
		}
	})
}

type referenceMagicLinkPolicyRefusalContextKey struct{}

type referenceMagicLinkPolicyRefusalFixture struct {
	configuration reference.StoreConfiguration
	dependencies  reference.ReferenceDependencies
	handler       atomic.Pointer[http.Handler]
	recompose     func(reference.StoreConfiguration) reference.FeatureSet
	signup, risk  bool
}

func referenceMagicLinkPolicyRefusal(ctx context.Context) *referenceMagicLinkPolicyRefusalFixture {
	fixture, _ := ctx.Value(referenceMagicLinkPolicyRefusalContextKey{}).(*referenceMagicLinkPolicyRefusalFixture)
	return fixture
}

func (fixture *referenceMagicLinkPolicyRefusalFixture) bind(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, serverConfig reference.ReferenceConfig, workers []deliverypg.WorkerConfig, initial http.Handler) http.Handler {
	t.Helper()
	if c.MagicLink == nil || c.MagicLink.Request.Signup == nil || c.MagicLink.Consume == nil || c.DurableAdmission == nil || c.MagicLink.TOTP != nil {
		t.Fatal("selected refusal fixture lacks its actual signup/current-risk owners")
	}
	fixture.configuration, fixture.dependencies = c, deps
	fixture.handler.Store(&initial)
	fixture.recompose = func(next reference.StoreConfiguration) reference.FeatureSet {
		server, features := startProvisionedEnterprise(t, ctx, next, deps, serverConfig, workers, nil)
		handler := server.Handler()
		fixture.handler.Store(&handler)
		return features
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*fixture.handler.Load()).ServeHTTP(w, r)
	})
}

type magicLinkPolicyEffects struct {
	sessions, accounts, uses, commands, committed      int
	originalState, originalGeneration, originalAttempt string
	originalTupleVersion                               string
}

func magicLinkRefusalEffects(t *testing.T, ctx context.Context, f liveStores, origin identity.CommandID) magicLinkPolicyEffects {
	t.Helper()
	command, err := base64.RawURLEncoding.DecodeString(string(origin))
	if err != nil {
		t.Fatal("original request command identity unavailable")
	}
	var out magicLinkPolicyEffects
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),(SELECT count(*) FROM identity.users),(SELECT uses FROM capability_identity_one_use WHERE origin_command_id=$1),(SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.commands WHERE state='committed'),j.state,j.generation::text,j.attempt::text,j.xmin::text FROM identity.commands j WHERE j.command_id=$2 AND j.tenant_id=$3 AND j.purpose='identity.magic-link.request'`, string(origin), command, otpTenant).Scan(&out.sessions, &out.accounts, &out.uses, &out.commands, &out.committed, &out.originalState, &out.originalGeneration, &out.originalAttempt, &out.originalTupleVersion); err != nil {
		t.Fatal("cannot observe protected original MagicLink effects", err)
	}
	return out
}

func assertMagicLinkPolicyRefusal(t *testing.T, response *http.Response, payload []byte, code string) magichttp.ConsumeResponse {
	t.Helper()
	var out magichttp.ConsumeResponse
	decodeErr := json.Unmarshal(payload, &out)
	status := http.StatusForbidden
	if code == "invalid_request" {
		status = http.StatusBadRequest
	}
	if response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.StatusCode != status || decodeErr != nil || out.Error != code || out.CommitOutcome == "committed" || out.SignedIn || out.SessionID != "" || out.ChallengeRequired {
		t.Fatal("callback lost its credential-free HTTPS refusal", "got", response.StatusCode, out.Error, "want", status, code, "decode", decodeErr)
	}
	if len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("X-MFA-Token") != "" || response.Header.Get("Location") != "" || response.Header.Get("Retry-After") != "" {
		t.Fatal("policy refusal returned credential, redirect or retry authority")
	}
	return out
}

func (fixture *referenceMagicLinkPolicyRefusalFixture) prove(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, invoke func(string, any, []*http.Cookie, string) (*http.Response, []byte), receiveLink func() string, flow sessionhttp.PreAuthResponse, browser []*http.Cookie, originalRequest map[string]string, token string, origin identity.CommandID) {
	t.Helper()
	c := fixture.configuration
	current := *c.MagicLink
	current.OriginalRequests = []magicpg.RequestConfig{current.Request}
	current.Request.ConfigurationID += "-signup-disabled"
	current.Request.Signup, current.Request.Possession = nil, nil
	c.MagicLink = &current
	fixture.recompose(c)
	before := magicLinkRefusalEffects(t, ctx, f, origin)
	if before.uses != 0 {
		t.Fatal("delivery consumed its original prospective link")
	}
	callback := originalRequest["callbackURL"]
	consume := func(selectedCallback string, cookies []*http.Cookie, code string) {
		t.Helper()
		id, _ := identity.NewCommandID()
		response, payload := invoke("/v1/magic-link/consume", map[string]string{"commandID": string(id), "preAuthID": string(flow.FlowID), "callbackURL": selectedCallback, "token": token}, cookies, "")
		t.Log("historical callback", code, "status", response.StatusCode)
		assertMagicLinkPolicyRefusal(t, response, payload, code)
		if magicLinkRefusalEffects(t, ctx, f, origin) != before {
			t.Fatal("historical refusal changed capability/account/session/command effects")
		}
	}
	consume(callback, browser, "signup_disabled")
	consume(callback, browser, "signup_disabled")
	// The existing HTTP decoder requires its exact configured callback before
	// native source admission (TestConsumeTransportDenialsNeverEnterOwner).
	consume(callback+"/foreign", browser, "invalid_request")
	fixture.signup = true

	// This fresh signin is issued by the current signup-disabled graph. The old
	// request configuration supplies no risk or session authority for this link.
	response, payload := invoke("/v1/session/preauth-issue", map[string]any{"method": "magic-link"}, nil, "")
	var freshFlow sessionhttp.PreAuthResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &freshFlow) != nil || !freshFlow.Issued || freshFlow.FlowID == flow.FlowID {
		t.Fatal("fresh current original browser was not issued")
	}
	freshBrowser := response.Cookies()
	// A valid different original browser must not disclose the retained policy.
	before = magicLinkRefusalEffects(t, ctx, f, origin)
	consume(callback, freshBrowser, "denied")
	id, _ := identity.NewCommandID()
	request := map[string]string{"commandID": string(id), "preAuthID": string(freshFlow.FlowID), "email": "registered@example.invalid", "intent": "signin-only", "callbackURL": callback}
	response, payload = invoke("/v1/magic-link/request", request, freshBrowser, "reference-current-risk-original")
	var ack magichttp.RequestResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &ack) != nil || !ack.Accepted || ack.CommitOutcome != "committed" {
		t.Fatal("current signup-disabled graph could not issue signin", response.StatusCode, ack.Error)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("current original encrypted delivery", err)
	}
	link := receiveLink()
	prefix := current.Request.Delivery.Endpoint + "#token="
	if !strings.HasPrefix(link, prefix) {
		t.Fatal("current original link lost its issuer/landing scope")
	}
	freshToken := strings.TrimPrefix(link, prefix)
	fixture.chargeCurrentRisk(t, ctx)
	freshBefore := magicLinkRefusalEffects(t, ctx, f, ack.CommandID)
	command, _ := identity.NewCommandID()
	response, payload = invoke("/v1/magic-link/consume", map[string]string{"commandID": string(command), "preAuthID": string(freshFlow.FlowID), "callbackURL": callback, "token": freshToken}, freshBrowser, "")
	refused := assertMagicLinkPolicyRefusal(t, response, payload, "risk_denied")
	if refused.CommitOutcome != "unknown" {
		t.Fatal("pre-generation risk refusal fabricated a terminal receipt", refused.CommitOutcome)
	}
	// The existing Kernel commits one pending profile2 journal reservation
	// before external admission. Its denial has no start/output/terminal receipt
	// (feature_preparation_integration_test: external failure never marks generation).
	want := freshBefore
	want.commands++
	after := magicLinkRefusalEffects(t, ctx, f, ack.CommandID)
	t.Logf("current risk effects got=%+v want=%+v", after, want)
	if freshBefore.uses != 0 || after != want {
		t.Fatal("current risk refusal changed protected effects or another journal", "got", after, "want", want)
	}
	assertMagicLinkRiskReservation(t, ctx, f, command)
	var audits int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE action='identity.risk.decide' AND correlation_id=$1`, string(command)).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("current restrictive decision lacks its real protected audit", err)
	}
	fixture.risk = true
}

func assertMagicLinkRiskReservation(t *testing.T, ctx context.Context, f liveStores, command identity.CommandID) {
	t.Helper()
	id, err := base64.RawURLEncoding.DecodeString(string(command))
	if err != nil {
		t.Fatal("current risk command identity unavailable")
	}
	type reservation struct {
		scoped, notGenerated, notTerminal bool
		state, generation, attempt        string
		profile                           int16
	}
	var got reservation
	// This profile uses Preparation/AdmissionPreparationMigrationSource only.
	// preparation_declaration belongs to the separately selected protected-
	// counter extension (Reference featureMigrationConfig.load: magicTOTP).
	if err := f.pool.Raw().QueryRow(ctx, `SELECT tenant_id=$2 AND purpose='identity.magic-link.consume',state,generation::text,attempt::text,COALESCE(preparation_profile,0),preparation_started_generation IS NULL AND preparation_ciphertext_generation IS NULL AND preparation_ciphertext IS NULL AND command_plan IS NULL,result_version IS NULL AND result IS NULL AND terminal_class IS NULL FROM identity.commands WHERE command_id=$1`, id, otpTenant).Scan(&got.scoped, &got.state, &got.generation, &got.attempt, &got.profile, &got.notGenerated, &got.notTerminal); err != nil {
		t.Fatal("current risk attempt journal unavailable", err)
	}
	want := reservation{scoped: true, notGenerated: true, notTerminal: true, state: "pending", generation: "1", attempt: "1", profile: 2}
	t.Logf("current risk reservation got=%+v want=%+v", got, want)
	if got != want {
		t.Fatal("current risk attempt retained success, duplicate or generated custody", "got", got, "want", want)
	}
}

func (fixture *referenceMagicLinkPolicyRefusalFixture) chargeCurrentRisk(t *testing.T, ctx context.Context) {
	t.Helper()
	n := fixture.configuration.DurableAdmission
	// This is another handle to the exact graph-owned physical namespace, using
	// its unchanged policy, keys and replay custody. Only the public counter
	// owner records earlier attempts; no SQL or fabricated result sets pressure.
	store, err := riskpg.NewDurableCounterStore(riskpg.DurableCounterConfig{Pool: fixture.dependencies.PostgreSQL, Schema: n.Schema, Namespace: n.Namespace, Policy: n.Policy, Keys: n.Keys, ReplayKey: n.ReplayKey, Tenants: n.Tenants, MaximumRecords: n.MaximumRecords, Timeout: n.Timeout})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: n.Policy, Keys: n.Keys, Store: store, Clock: time.Now, Timeout: n.Timeout})
	if err != nil {
		t.Fatal(err)
	}
	admission, err := n.Policy.Admit("identity.magic-link.consume")
	if err != nil || admission.Profile.Limit > 10 {
		t.Fatal("selected counter pressure must remain bounded by the existing ten-attempt profile", err)
	}
	for range admission.Profile.Limit {
		id, _ := identity.NewCommandID()
		command, err := counters.Prepare(risk.Context{Tenant: otpTenant, Operation: "identity.magic-link.consume", Attempt: string(id)}, risk.Subject{Network: "127.0.0.1", Device: "earlier-current-attempt", IdentifierDigest: strings.Repeat("a", 64)}, admission.Profile.Phase)
		if err != nil {
			t.Fatal(err)
		}
		result, err := counters.Mutate(ctx, command)
		if err != nil || result.Outcome != risk.CounterCommitted || result.Signal.State != risk.SignalClean {
			t.Fatal("earlier actual counter mutation did not commit cleanly", err)
		}
	}
}
