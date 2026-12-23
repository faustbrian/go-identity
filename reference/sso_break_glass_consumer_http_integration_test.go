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
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferenceOriginalBreakGlassConsumeHTTPSFromRealPasswordTOTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		enforcementAdminAdmission: true, breakGlassIssue: true, ssoBreakGlassIssueHTTPS: true,
		ssoBreakGlassConsumeReference: true, ssoBreakGlassConsumeHTTPS: true,
	}, true)
}

type referenceHTTPSBreakGlassConsumePolicy struct {
	referenceBreakGlassConsumePolicy
}

func (p *referenceHTTPSBreakGlassConsumePolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	decision, err := p.referenceBreakGlassConsumePolicy.Decide(ctx, dc)
	if err != nil {
		return decision, err
	}
	r := dc.Request
	if dc.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == authorization.SubjectID(p.actor) && r.Action == "identity.sso.break-glass.consume" && r.Resource.Type == "identity.request-admission" && r.Resource.ID == "identity.sso.break-glass.consume" {
		decision.Outcome = authorization.Allow
	}
	return decision, nil
}

func (fixture *referenceEnforcementAdminFixture) proveReferenceBreakGlassConsumeHTTPS(t *testing.T, ctx context.Context, stores liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, serverConfig reference.ReferenceConfig, workers []deliverypg.WorkerConfig,
	issueConfig ssopg.BreakGlassIssueConfig, authentication ssopg.EnforcementAdminRequest,
) {
	t.Helper()
	// Retain the real deployment's canonical preauth origin and all ordinary
	// owners. The local TLS listener serves its trusted Host as a virtual host.
	native := *c.SSOBreakGlassConsume
	native.Origin = c.OTP.PreAuth.Origin
	policy := &referenceHTTPSBreakGlassConsumePolicy{referenceBreakGlassConsumePolicy{actor: native.ActorID, recipient: fixture.breakGlass.recipient}}
	native.Authorization = policy
	c.SSOBreakGlassConsume = &native
	origin, err := url.Parse(native.Origin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" {
		t.Fatal("fixture has no real trusted preauth deployment")
	}
	keys, err := kernel.NewRequestKeyConfig("reference-original-break-glass-http", [32]byte{244}, kernel.CommandQueryPolicy{Clock: c.Session.Native.Execution.Clock, PolicyVersion: 9, Authorization: policy})
	if err != nil {
		t.Fatal(err)
	}
	compose := func(configuration reference.StoreConfiguration) (reference.StoreSet, reference.FeatureSet, *reference.Server) {
		t.Helper()
		graph, err := reference.ComposeStores(configuration, deps)
		if err != nil {
			t.Fatal("compose original recovery HTTPS stores", err)
		}
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if err := graph.Close(cleanup); err != nil {
				t.Error("close recovery HTTPS stores", err)
			}
		})
		providers, err := reference.ComposeProviders(graph)
		if err != nil {
			t.Fatal(err)
		}
		workerSet, err := reference.ComposeWorkers(graph, providers, workers...)
		if err != nil {
			t.Fatal(err)
		}
		features, err := reference.ComposeFeatures(graph, providers, workerSet)
		if err != nil {
			t.Fatal(err)
		}
		modules := []reference.ModuleID{"identity/postgres"}
		historyKey := "original-recovery-native-history"
		if configuration.HTTPSSOBreakGlassConsume != nil {
			modules = append(modules, "rate-limit/postgres")
			historyKey = "original-recovery-https-history"
		}
		apply := applyRequest(t, ctx, graph, modules)
		apply.CommandID = enterpriseCommand(t)
		apply.IdempotencyKey = enterpriseKey(t, historyKey)
		if result, err := graph.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
			variant := "native-only"
			if configuration.HTTPSSOBreakGlassConsume != nil {
				variant = "https-selected"
			}
			var migrationErr reference.MigrationError
			var conflict identity.ConflictError
			typed := errors.As(err, &migrationErr)
			t.Fatalf("apply original recovery HTTPS histories: variant=%s result=%v typed=%t failure=%v cause=%T conflict=%t", variant, result.Result.State(), typed, migrationErr.State(), errors.Unwrap(err), errors.As(err, &conflict))
		}
		if err := features.Initialize(ctx); err != nil {
			t.Fatal("initialize original recovery HTTPS graph", err)
		}
		server, err := reference.NewServer(serverConfig, deps, features)
		if err != nil {
			t.Fatal("compose original recovery HTTPS server", err)
		}
		return graph, features, server
	}
	_, _, off := compose(c)
	c.HTTPSSOBreakGlassConsume = &reference.HTTPSSOBreakGlassConsumeConfiguration{
		RequestKeys: keys, KeyReference: issueConfig.KeyReference,
		AdminNamespace: "reference-original-recovery-admin", AdminKey: [32]byte{245},
		Denied: func(context.Context, organizationhttp.AdminRateEvent) error {
			t.Error("bounded recovery HTTPS witness exhausted shared admin quota")
			return nil
		},
	}
	graph, features, server := compose(c)
	var selected atomic.Value
	selected.Store(off.Handler())
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { selected.Load().(http.Handler).ServeHTTP(w, r) }))
	api.Config.ReadHeaderTimeout, api.Config.ReadTimeout, api.Config.WriteTimeout = time.Second, 5*time.Second, 6*time.Second
	api.StartTLS()
	t.Cleanup(api.Close)
	client := api.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(path string, body []byte, cookies ...*http.Cookie) (int, []byte, []*http.Cookie) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = origin.Host
		r.Header.Set("Origin", native.Origin)
		r.Header.Set("Content-Type", "application/json")
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("request original recovery HTTPS", err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, 8193))
		if err != nil || len(data) > 8192 {
			t.Fatal("unbounded recovery HTTPS response", err)
		}
		return response.StatusCode, data, response.Cookies()
	}
	// A real native grant is issued under the existing current MFA owner. Its
	// text is carried only in bounded request bodies, never headers or logs.
	issue, err := ssopg.NewBreakGlassIssueService(stores.pool, issueConfig)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issue.BreakGlassIssue(ctx, ssopg.BreakGlassIssueRequest{Authentication: authentication, CommandID: commandIDForReference(t), PolicyVersion: 7, Recipient: fixture.breakGlass.recipient, Reason: "Synthetic original recovery HTTPS exercise"})
	if err != nil {
		t.Fatal("issue original HTTPS recovery grant under current MFA actor", err)
	}
	var proof []byte
	var grant capability.Grant
	if err := issued.Reveal(ctx, func(ctx context.Context, raw []byte) error {
		var err error
		grant, err = capability.Verify(ctx, string(raw), native.RecoveryIssuer.Crypto.Resolver, capability.VerifyOptions{Issuer: native.RecoveryIssuer.Crypto.Issuer, Now: time.Now().UTC(), Limits: native.RecoveryIssuer.Crypto.Limits})
		if err == nil {
			proof = bytes.Clone(raw)
		}
		return err
	}); err != nil {
		t.Fatal("receive genuine original HTTPS recovery grant", err)
	}
	defer clear(proof)
	payload := grant.Payload()
	beginBody, err := json.Marshal(map[string]any{"method": "sso-recovery", "organizationID": fixture.organization, "policyVersion": uint64(7), "proof": string(proof)})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(beginBody)
	// Native-only selection cannot bootstrap through the canonical route.
	if status, _, cookies := request("/v1/session/preauth-issue", beginBody); status == http.StatusOK || len(cookies) != 0 {
		t.Fatal("native-only graph exposed SSO recovery bootstrap")
	}
	selected.Store(server.Handler())
	ordinaryStatus, _, ordinaryCookies := request("/v1/session/preauth-issue", []byte("{}"))
	ordinaryPolicy, err := c.OTP.PreAuth.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	ordinaryFlow := false
	for _, cookie := range ordinaryCookies {
		if cookie.Name == ordinaryPolicy.Name && cookie.Value != "" {
			ordinaryFlow = true
		}
		if cookie.Name == "__Host-identity_sso_recovery_flow" {
			t.Fatal("ordinary preauth inherited recovery cookie custody")
		}
	}
	if ordinaryStatus != http.StatusOK || !ordinaryFlow {
		t.Fatal("selecting recovery replaced ordinary preauth behavior", ordinaryStatus)
	}
	status, body, flowCookies := request("/v1/session/preauth-issue", beginBody)
	var begun struct {
		Issued              bool                          `json:"issued"`
		CommandID           identity.CommandID            `json:"commandID"`
		FlowID              identity.PreAuthTransactionID `json:"flowID"`
		IssuedAt, ExpiresAt time.Time
		CommitOutcome       string `json:"commitOutcome"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &begun) != nil || !begun.Issued || begun.CommandID == "" || begun.FlowID == "" || begun.CommitOutcome != "committed" || begun.ExpiresAt.Sub(begun.IssuedAt) != 5*time.Minute || len(flowCookies) != 1 {
		t.Fatal("real HTTPS did not begin genuine isolated recovery flow", status)
	}
	flowCookie := flowCookies[0]
	if flowCookie.Name != "__Host-identity_sso_recovery_flow" || flowCookie.Value == "" || !flowCookie.Secure || !flowCookie.HttpOnly || flowCookie.SameSite != http.SameSiteStrictMode || flowCookie.Path != "/" || flowCookie.Domain != "" || flowCookie.MaxAge < 1 || flowCookie.MaxAge > 300 || flowCookie.Expires.After(begun.ExpiresAt) {
		t.Fatal("HTTPS recovery bootstrap changed native strict-cookie policy")
	}
	repository := c.Session.Native.Execution.Repository
	flow, err := sessionpg.ReadSSORecoveryPreAuth(ctx, stores.pool.Raw(), repository, otpTenant, begun.FlowID)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := flow.SSORecoveryBindings()
	if err != nil || bound.Scope.OrganizationID != string(fixture.organization) || bound.Scope.RecipientID != fixture.breakGlass.recipient || bound.Scope.CapabilityID != payload.ID || bound.Scope.PolicyVersion != 7 || bound.Transaction.Binding.Intent.Origin != native.Origin || !bound.Transaction.Binding.ExpiresAt.Equal(begun.ExpiresAt) {
		t.Fatal("HTTPS initiation lost original grant-bound native scope", err)
	}
	snapshot := func() string {
		t.Helper()
		var result string
		for _, table := range []pgx.Identifier{{repository.Schema, "sessions"}, {"identity_password", "credentials"}, {"sso_providers", "enforcement_policies"}} {
			var rows string
			if err := stores.pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(row_data ORDER BY row_data::text),'[]'::jsonb)::text FROM (SELECT to_jsonb(t) AS row_data FROM `+table.Sanitize()+` t) snapshot`).Scan(&rows); err != nil {
				t.Fatal(err)
			}
			result += rows
		}
		return result
	}
	unchanged := snapshot()
	consumeBody, err := json.Marshal(map[string]any{"organizationID": fixture.organization, "policyVersion": uint64(7), "capability": string(proof), "preAuthID": begun.FlowID})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(consumeBody)
	if status, _, cookies := request("/v1/sso/break-glass/consume", consumeBody); status == http.StatusOK || len(cookies) != 0 {
		t.Fatal("HTTPS redeemed original grant without its scoped cookie")
	}
	// A never-issued grant: the real token with one signature byte changed.
	forged := []byte(string(proof))
	if forged[len(forged)-5] == 'A' {
		forged[len(forged)-5] = 'B'
	} else {
		forged[len(forged)-5] = 'A'
	}
	unknownBody, err := json.Marshal(map[string]any{"organizationID": fixture.organization, "policyVersion": uint64(7), "capability": string(forged), "preAuthID": begun.FlowID})
	clear(forged)
	if err != nil {
		t.Fatal(err)
	}
	unknownStatus, unknownReply, unknownCookies := request("/v1/sso/break-glass/consume", unknownBody, flowCookie)
	clear(unknownBody)
	if unknownStatus == http.StatusOK || len(unknownCookies) != 0 {
		t.Fatal("HTTPS redeemed a never-issued grant")
	}
	status, body, credentials := request("/v1/sso/break-glass/consume", consumeBody, flowCookie)
	var consumed struct {
		RecoverySessionID identity.CommandID `json:"recoverySessionID"`
		AuditID           string             `json:"auditID"`
		ExpiresAt         time.Time          `json:"expiresAt"`
		CommitOutcome     string             `json:"commitOutcome"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &consumed) != nil || consumed.RecoverySessionID == "" || consumed.AuditID == "" || consumed.CommitOutcome != "committed" || len(credentials) != 3 {
		t.Fatal("real HTTPS did not consume original grant and flow once", status)
	}
	var token, csrf *http.Cookie
	for _, cookie := range credentials {
		switch cookie.Name {
		case "__Host-identity_sso_recovery":
			token = cookie
		case "__Host-identity_sso_recovery_csrf":
			csrf = cookie
		case "__Host-identity_sso_recovery_flow":
			if cookie.MaxAge >= 0 || cookie.Value != "" {
				t.Fatal("redemption did not retire original browser cookie")
			}
		default:
			t.Fatal("redemption delivered an unrelated credential")
		}
	}
	if token == nil || csrf == nil || token.Value == "" || csrf.Value == "" || !token.HttpOnly || csrf.HttpOnly {
		t.Fatal("HTTPS did not deliver exact recovery-only credential pair")
	}
	for _, cookie := range []*http.Cookie{token, csrf} {
		if !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || cookie.Domain != "" || cookie.MaxAge < 1 || cookie.MaxAge > 300 || cookie.Expires.After(consumed.ExpiresAt) {
			t.Fatal("HTTPS extended or weakened recovery-only cookie custody")
		}
	}
	record, err := sessionpg.ReadSSORecoverySession(ctx, stores.pool.Raw(), repository, otpTenant, consumed.RecoverySessionID)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := record.Bindings()
	if err != nil || recovery.TenantID != otpTenant || recovery.OrganizationID != string(fixture.organization) || recovery.RecipientID != fixture.breakGlass.recipient || recovery.CapabilityID != payload.ID || recovery.PolicyVersion != 7 || recovery.PreAuthID != begun.FlowID || recovery.Origin != native.Origin || recovery.Audience != "identity.sso.enforcement.disable" || !recovery.ExpiresAt.Equal(consumed.ExpiresAt) || !recovery.PreAuthExpiresAt.Equal(begun.ExpiresAt) || !recovery.CapabilityExpiresAt.Equal(payload.ExpiresAt) || recovery.ExpiresAt.After(begun.ExpiresAt) || recovery.ExpiresAt.After(payload.ExpiresAt) {
		t.Fatal("HTTPS changed original bounded recovery-only session", err)
	}
	recoveryToken, err := session.ParseToken(token.Value)
	if err != nil {
		t.Fatal(err)
	}
	recoveryCSRF, err := session.ParseCSRFToken(csrf.Value)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := recoveryToken.Digest(native.RecoveryLookupKey, otpTenant)
	if err != nil || digest != recovery.Lookup || recovery.CSRF.Check(session.CSRFBinding{TenantID: otpTenant, SessionID: string(consumed.RecoverySessionID), SessionVersion: 1}, recoveryCSRF, native.RecoveryCSRFKey) != nil {
		t.Fatal("HTTPS cookies differ from actual native recovery custody", err)
	}
	ordinary, err := sessionpg.NewRepository(stores.pool, repository)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ordinary.Lookup(ctx, otpTenant, digest); !errors.Is(err, sessionpg.ErrRecordAbsent) {
		t.Fatal("recovery credential entered ordinary session authority", err)
	}
	commandBytes, err := base64.RawURLEncoding.DecodeString(string(recovery.ConsumeCommandID))
	if err != nil {
		t.Fatal(err)
	}
	assertOneUse := func() {
		t.Helper()
		var state string
		var uses, sessions, audits int
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT state,uses,(SELECT count(*) FROM `+pgx.Identifier{repository.Schema, "sso_recovery_sessions"}.Sanitize()+` WHERE tenant_id=$1 AND capability_id=$2),(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id WHERE b.command_id=$3 AND a.record_id=$4 AND a.action='identity.sso.use_break_glass') FROM public.capability_identity_one_use WHERE tenant_id=$1 AND capability_id=$2`, otpTenant, payload.ID, commandBytes, consumed.AuditID).Scan(&state, &uses, &sessions, &audits); err != nil || state != "finalized" || uses != 1 || sessions != 1 || audits != 1 {
			t.Fatal("HTTPS duplicated grant use, recovery session or use audit", err)
		}
		var mappings, prepared int
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE command_id=$3 AND request_preparation_identity IS NOT NULL AND request_preparation_ciphertext IS NOT NULL) FROM identity.request_key_mappings WHERE namespace=$1 AND tenant_id=$2 AND actor_id=$4 AND actor_kind='service-account' AND method='POST' AND route_id='identity.sso.break-glass.consume'`, keys.Namespace, otpTenant, commandBytes, string(native.ActorID)).Scan(&mappings, &prepared); err != nil || mappings != 1 || prepared != 1 {
			t.Fatal("HTTPS replaced its exact original canonical server command", err)
		}
		if snapshot() != unchanged {
			t.Fatal("HTTPS recovery changed ordinary session, password or enforcement authority")
		}
	}
	assertOneUse()
	replayStatus, replayReply, replayCookies := request("/v1/sso/break-glass/consume", consumeBody, flowCookie)
	if replayStatus == http.StatusOK || len(replayCookies) != 0 {
		t.Fatal("HTTPS replay redelivered recovery authority")
	}
	// A used grant must answer exactly like a grant that was never issued.
	if replayStatus != unknownStatus || !bytes.Equal(replayReply, unknownReply) {
		t.Fatal("HTTPS told a used grant apart from an unknown grant", replayStatus, unknownStatus, string(replayReply), string(unknownReply))
	}
	assertOneUse()
	owner, err := features.SSOBreakGlassConsume()
	if err != nil {
		t.Fatal(err)
	}
	query := identity.RecoveryQuery{TenantID: otpTenant, CommandID: recovery.ConsumeCommandID, UserID: fixture.breakGlass.recipient, ActorID: native.ActorID, ActorKind: authorization.SubjectServiceAccount, RecordID: string(fixture.organization), OperationID: "identity.sso.break-glass.consume"}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(native.ActorID)}, Action: "identity.sso.break-glass.consume", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(fixture.breakGlass.recipient)}}}
	if receipt, err := owner.RecoverBreakGlassConsume(ctx, query, caller); err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.AuditEventID != consumed.AuditID || receipt.Binding.CommandID != recovery.ConsumeCommandID {
		t.Fatal("HTTP canonical result could not recover its one original server command", err)
	}
	if err := graph.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if status, _, cookies := request("/v1/sso/break-glass/consume", consumeBody, flowCookie); status == http.StatusOK || len(cookies) != 0 {
		t.Fatal("retained HTTP handler survived graph close")
	}
	assertOneUse()
}
