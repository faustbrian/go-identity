//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestReferencePostgresOrganizationMFAOTPBearerSelectionHTTPS(t *testing.T) {
	// A user who completed password/OTP in the cookie graph signs in again in
	// the same store recomposed as a bearer graph. The native OTP completion
	// issues a CSRF-free bearer session, which selects an organization over
	// HTTPS until a factor generation change ends it.
	witness := &referenceOTPBearerSelectionWitness{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaOTPEnrollment: true, organizationMFAOTPBearer: witness,
	}, true)
	if !witness.ran {
		t.Fatal("the bearer OTP organization selection never followed the completed password/OTP sign-in")
	}
}

type referenceOTPBearerSelectionWitness struct{ ran bool }

func proveReferenceOrganizationMFAOTPBearerSelection(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, config reference.ReferenceConfig, workers reference.WorkerSet, origin string, messages <-chan string, user identity.UserID, factor mfa.FactorID, address string) {
	t.Helper()
	if c.PasswordSignin == nil || c.PasswordSignin.OTP == nil || c.Organization == nil || !c.Organization.ActiveSelection {
		t.Fatal("the OTP bearer journey requires the password/OTP graph with active organization selection")
	}
	features, primary := referenceBearerPasswordPrimary(t, ctx, c, deps, workerConfigs, origin, address, "reference-mfa-otp-bearer")
	flow, cookie, callback, caller, device := primary.flow, primary.cookie, primary.callback, primary.caller, primary.device
	completion, err := features.PasswordOTP()
	if err != nil {
		t.Fatal(err)
	}
	continuation := mfa.ContinuationID(primary.challenge.ID)
	otpCaller := func(action string) authorization.DecisionContext {
		selected := caller.Clone()
		selected.Request.Action = authorization.Action(action)
		selected.Request.Resource = authorization.Resource{Type: "identity.mfa-continuation", ID: authorization.ResourceID(primary.challenge.ID)}
		return selected
	}
	// The cookie journey just sent this factor a login code; wait out its
	// resend interval so the bearer send is a fresh, admitted send.
	var lastSent time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT max(sent_at[cardinality(sent_at)]) FROM otp_store.send_families WHERE tenant_id=$1`, otpTenant).Scan(&lastSent); err != nil {
		t.Fatal("observe the cookie journey's last login send", err)
	}
	timer := time.NewTimer(max(0, time.Until(lastSent.Add(profileResendInterval(t, f)))))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("deadline waiting for the OTP resend interval")
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-mfa-otp-bearer-send"))
	if err != nil {
		t.Fatal(err)
	}
	sent, err := completion.OtpSend(ctx, mfa.OtpSendRequest{TenantID: otpTenant, ContinuationID: continuation, FactorID: factor, Channel: delivery.ChannelEmail, IdempotencyKey: key, Proof: primary.challenge.Proof, PreAuthID: flow, Cookie: cookie, Caller: otpCaller("identity.mfa.otp-send"), Origin: origin, Callback: callback, Network: "127.0.0.1", Device: device})
	if err != nil || sent.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("bearer password/OTP login send", err, sent.Outcome)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("bearer OTP login delivery worker", err)
	}
	var wire string
	select {
	case wire = <-messages:
	case <-ctx.Done():
		t.Fatal("bearer OTP login code unavailable")
	}
	code, err := proofauth.NewOneTimeCode(wire)
	if err != nil {
		t.Fatal(err)
	}
	command, _ := identity.NewCommandID()
	completed, err := completion.OtpVerify(ctx, mfa.OtpVerifyRequest{TenantID: otpTenant, CommandID: command, ContinuationID: continuation, Code: code, Proof: primary.challenge.Proof, PreAuthID: flow, Cookie: cookie, Caller: otpCaller("identity.mfa.otp-verify"), Origin: origin, Callback: callback, Network: "127.0.0.1", Device: device})
	if err != nil || completed.Outcome != identity.CommitOutcomeCommitted || completed.Session.Token == (session.Token{}) || completed.CSRFToken != (session.CSRFToken{}) || completed.Session.Session.CSRFState() != (session.CSRFState{}) {
		t.Fatal("native bearer password/OTP completion did not issue a CSRF-free session", err)
	}
	if method, err := completed.Session.Session.MFAAuthentication().Bindings(); err != nil || method.Method != "otp" {
		t.Fatal("the bearer session did not record its OTP completion", err)
	}
	bearer, err := completed.Session.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	proveReferenceBearerOrganizationSelectionHTTPS(t, ctx, f, features, deps, config, origin, user, bearer, "otp")
}

// referenceBearerPrimary is a bearer graph's password primary that requires
// the second factor, with the original browser custody its completion needs.
type referenceBearerPrimary struct {
	flow      identity.PreAuthTransactionID
	cookie    auth.BearerCredential
	callback  string
	caller    authorization.DecisionContext
	device    string
	challenge password.MFAChallengeResult
}

// referenceBearerPasswordPrimary recomposes the cookie password/MFA graph as a
// bearer graph, then signs the user in natively until the second factor.
func referenceBearerPasswordPrimary(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, origin, address, device string) (reference.FeatureSet, referenceBearerPrimary) {
	t.Helper()
	c, lifetime := referenceBearerOrganizationGraph(c)
	_, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize the bearer password/MFA graph", err)
	}
	issuer, err := features.PasswordPreAuth()
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.RememberDefault, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	prepared, err := issuer.Prepare(ctx, session.PreAuthPrepareInput{CommandID: id, TenantID: otpTenant, CorrelationID: string(id), Remember: remember})
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.Issue(ctx, prepared)
	if err != nil || issued.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("bearer password flow", err)
	}
	flow, _ := issued.Flow.Bindings()
	flowToken, err := issued.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	input, err := identifier.NewInput(address)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := features.PasswordSignin()
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Tenant: otpTenant, Action: "identity.password.signin", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.signin"}}}
	cookie := auth.NewBearerCredential(flowToken)
	callback := c.PasswordSignin.Native.CallbackURLs[0]
	primary, err := signer.Signin(ctx, password.SigninRequest{TenantID: otpTenant, PreAuthID: flow.Binding.ID, Cookie: cookie, Identifier: input, Password: secret, Remember: remember, Caller: caller, Origin: origin, CallbackURL: callback, Network: "127.0.0.1", Device: device})
	if err != nil || primary.State != proofauth.SignInStateChallengeRequired || primary.Challenge.ID == "" {
		t.Fatal("bearer password primary did not require the second factor", err)
	}
	return features, referenceBearerPrimary{flow: flow.Binding.ID, cookie: cookie, callback: callback, caller: caller, device: device, challenge: primary.Challenge}
}

// proveReferenceBearerOrganizationSelectionHTTPS creates an organization with a
// completed bearer password/MFA session, selects it over HTTPS, and shows a
// factor generation change ending the selected session.
func proveReferenceBearerOrganizationSelectionHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, deps reference.ReferenceDependencies, config reference.ReferenceConfig, origin string, user identity.UserID, bearer, method string) {
	t.Helper()
	// A graph deployed under a DNS origin serves only that host; requests to
	// the local TLS listener keep the selected Host.
	selected, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	host := ""
	if net.ParseIP(selected.Hostname()) == nil {
		host = selected.Host
	}
	// The bearer session creates its own organization through the real owner,
	// which also writes the organization's authority.
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	owner := organization.Authentication{TenantID: otpTenant, Bearer: auth.NewBearerCredential(bearer)}
	created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner, IdempotencyKey: teamCRUDKey(t, "mfa-"+method+"-bearer-org"), Name: "MFA bearer " + method, Slug: "mfa-" + method + "-bearer", CorrelationID: "mfa-" + method + "-bearer-setup"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a bearer password/MFA session could not create an organization", method, err)
	}
	org := created.OrganizationID
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal("compose the bearer organization HTTPS", err)
	}
	api := httptest.NewTLSServer(server.Handler())
	t.Cleanup(api.Close)
	https := api.Client()
	https.Timeout = 5 * time.Second
	call := func(method, path, body, key string, reply any) int {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, api.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			req.Host = host
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		resp, err := https.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(resp.Body, 8193))
		closeErr := resp.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 8192 || resp.Header.Get("Cache-Control") != "no-store" || len(resp.Cookies()) != 0 || bytes.Contains(payload, []byte(bearer)) {
			t.Fatal("bearer organization response custody")
		}
		if reply != nil && resp.StatusCode == http.StatusOK && json.Unmarshal(payload, reply) != nil {
			t.Fatal("bearer organization response schema", path)
		}
		return resp.StatusCode
	}
	var current organizationhttp.ActiveOrganizationResponse
	if code := call(http.MethodGet, "/v1/organization/active-get", "", "", &current); code != http.StatusOK || current.Selected {
		t.Fatal("the bearer password/MFA session is not an unselected organization session", method, code)
	}
	body, _ := json.Marshal(map[string]any{"organizationID": org})
	if code := call(http.MethodPost, "/v1/organization/active-set", string(body), "mfa-"+method+"-bearer-active-set", nil); code != http.StatusOK {
		t.Fatal("a bearer password/MFA session could not select its organization", method, code)
	}
	if code := call(http.MethodGet, "/v1/organization/active-get", "", "", &current); code != http.StatusOK || !current.Selected || current.Organization == nil || current.Organization.ID != org {
		t.Fatal("the selected organization did not follow the bearer password/MFA session", method, code)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	if code := call(http.MethodGet, "/v1/organization/active-get", "", "", nil); code != http.StatusForbidden {
		t.Fatal("the selected password/MFA session was not forbidden after a factor generation change", method, code)
	}
}
