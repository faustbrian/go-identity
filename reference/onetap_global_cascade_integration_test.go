//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	clock "github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
)

// TestReferencePostgresOneTapGlobalCompromiseHTTP proves the One Tap consumer
// of the global compromise cascade through the composed graph: composing the
// global advance with One Tap installs the consumer shape, a One Tap flow
// started before the compromise cannot complete afterwards and issues no
// session, and the worker acknowledges the consumer once, replaying the
// original, while the logout acknowledgement refuses a compromise cascade.
func TestReferencePostgresOneTapGlobalCompromiseHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oneTapAssertion: true, oneTapGlobal: &referenceOneTapGlobalFixture{}}, true)
}

type referenceOneTapGlobalFixture struct{}

func (*referenceOneTapGlobalFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.OTP == nil || c.OneTap == nil {
		t.Fatal("One Tap global fixture needs the One Tap graph")
	}
	contracts := make(map[string]kernel.StatusConsumerContract)
	for _, consumer := range kernel.GlobalAuthorityAdvanceConsumers() {
		contracts[consumer] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("reference-onetap-global:" + consumer))}
	}
	c.GlobalAuthorityAdvance = &kernel.GlobalAuthorityAdvanceServiceConfig{
		ControlPlaneTenantID: "reference-control-plane", GlobalAuthorityID: c.OTP.Store.GlobalAuthorityID,
		ActorID: "reference-deployment-operator", ActorPolicyNamespace: "reference-deployment-operators",
		PolicyID: "reference-deployment-authority", RetentionPolicyVersion: 1, ConsumerContracts: contracts,
		Policy: kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: referenceDeploymentAuthorityPolicy{
			partition: "reference-control-plane", actor: "reference-deployment-operator", authority: authorization.ResourceID(c.OTP.Store.GlobalAuthorityID),
		}},
	}
}

func (*referenceOneTapGlobalFixture) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, features reference.FeatureSet, workers reference.WorkerSet, baseClient *http.Client, endpoint, origin string, signing *rsa.PrivateKey) {
	t.Helper()
	// The unchanged journey links and signs in the provider subject first.
	proveReferenceOneTapPopupTLS(t, ctx, c, deps, baseClient, endpoint, origin, signing)
	client := *baseClient
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	call := func(path string, body any, key string, cookies ...*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 {
			t.Fatal("global journey response lost bounded delivery")
		}
		return response, payload
	}
	preauth, _ := call("/v1/session/preauth-issue", map[string]string{"method": "password"}, "")
	var device *http.Cookie
	for _, cookie := range preauth.Cookies() {
		if cookie.Name == "__Host-identity_device" {
			device = cookie
		}
	}
	if preauth.StatusCode != http.StatusOK || device == nil {
		t.Fatal("global journey did not acquire its browser device", preauth.StatusCode)
	}
	startBody := map[string]any{"button": map[string]string{"type": "standard", "theme": "outline", "size": "large"}}
	started, payload := call("/v1/oauth/onetap-start", startBody, "reference-onetap-global-pending", device)
	var flow referenceOneTapPopupStart
	if started.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || len(started.Cookies()) != 1 {
		t.Fatal("pending One Tap flow was not issued", started.StatusCode)
	}
	flowCookie := started.Cookies()[0]
	google := &http.Cookie{Name: "g_csrf_token", Value: "reference-neutral-global-csrf", Path: "/", Secure: true}
	body := map[string]string{"flowId": flow.FlowID, "credential": referenceOneTapCredentialForIssuer(t, signing, flow, c.OneTap.Start.Provider.Profile().Issuer), "g_csrf_token": google.Value, "client_id": flow.ClientID}
	sessions := func() int {
		t.Helper()
		var n int
		query := `SELECT count(*) FROM ` + c.Session.Native.Execution.Repository.Schema + `.session_issuances WHERE purpose='identity.oauth.onetap-callback'`
		if err := deps.PostgreSQL.Raw().QueryRow(ctx, query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := sessions()

	n := c.GlobalAuthorityAdvance
	operatorScope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(n.ControlPlaneTenantID), PolicyNamespace: n.ActorPolicyNamespace, SubjectID: authorization.SubjectID(n.ActorID)}
	if _, err := authoritypg.InitializeAuthority(ctx, deps.PostgreSQL.Raw(), operatorScope, time.Second); err != nil {
		t.Fatal("initialize the deployment operator authority", err)
	}
	operator, err := features.GlobalAuthorityAdvance()
	if err != nil {
		t.Fatal("global advance not composed", err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	result, err := operator.Advance(ctx, kernel.GlobalAuthorityAdvanceRequest{CommandID: command, ExpectedGlobalVersion: 1, ActorVersion: 1, Reason: identity.GlobalAuthorityCompromise,
		Caller: authorization.DecisionContext{PolicyRevision: authorization.Revision(n.Policy.PolicyVersion), Request: authorization.Request{
			Tenant: authorization.TenantID(n.ControlPlaneTenantID), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(n.ActorID)},
			Action: identity.GlobalAuthorityAdvanceOperation, Resource: authorization.Resource{Type: "identity.deployment-authority", ID: authorization.ResourceID(n.GlobalAuthorityID)},
		}}})
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.GlobalAuthorityAdvance == nil {
		t.Fatal("global compromise did not commit", err)
	}

	// The flow started before the compromise cannot complete afterwards.
	if refused, _ := call("/v1/oauth/onetap-callback", body, "", device, flowCookie, google); refused.StatusCode == http.StatusOK || len(refused.Cookies()) != 0 {
		t.Fatal("a One Tap flow from before the compromise completed", refused.StatusCode)
	}
	if after := sessions(); after != before {
		t.Fatal("the refused flow issued a session", before, after)
	}

	scope := kernel.OneTapGlobalConsumerScope{AuthorityID: n.GlobalAuthorityID, CascadeID: result.GlobalAuthorityAdvance.CascadeID, SourceCommandID: command}
	var forbidden identity.ForbiddenError
	// The acknowledgement runs on a separate operator pool, never the runtime.
	if _, err := workers.AcknowledgeOneTapGlobalCompromise(ctx, deps.PostgreSQL, scope); !errors.As(err, &forbidden) {
		t.Fatal("the runtime pool acknowledged a global consumer", err)
	}
	operatorPool, err := database.Connect(ctx, database.Config{DSN: deps.PostgreSQL.Raw().Config().ConnConfig.ConnString(), MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = operatorPool.Close(context.WithoutCancel(ctx)) }()
	if _, err := workers.AcknowledgeOneTapGlobalLogout(ctx, operatorPool, scope); !errors.As(err, &forbidden) {
		t.Fatal("the logout acknowledgement admitted a compromise cascade", err)
	}
	acknowledged, err := workers.AcknowledgeOneTapGlobalCompromise(ctx, operatorPool, scope)
	if err != nil {
		t.Fatal("the One Tap consumer was not acknowledged", err)
	}
	replayed, err := workers.AcknowledgeOneTapGlobalCompromise(ctx, operatorPool, scope)
	if err != nil || replayed != acknowledged {
		t.Fatal("the acknowledgement replay changed", err)
	}
	var state string
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT state FROM identity.global_authority_consumers WHERE cascade_id=$1 AND consumer_id='identity/oauth/onetap'`, string(scope.CascadeID)).Scan(&state); err != nil || state != "applied" {
		t.Fatal("the One Tap consumer is not applied", state, err)
	}
}
