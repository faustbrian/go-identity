//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	primitive "github.com/faustbrian/go-password/v2"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresOrganizationMFATeamSelectionHTTPS(t *testing.T) {
	// A TOTP-enrolled owner's completed password/TOTP browser session selects
	// and clears its active team; a factor generation change denies it.
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, mfaEnrollment: true, passwordMFA: true, organizationMFA: true,
		activeStepUp: true, regeneration: true, passwordRecovery: true, organizationTeams: true, organizationMFATeam: true,
	}, true)
}

func proveReferenceOrganizationMFATeamSelectionHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, config reference.ReferenceConfig, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	if c.Organization == nil || !c.Organization.ActiveTeamSelection || !c.Organization.ActiveSelection || c.PasswordSignin == nil || c.PasswordSignin.MFA == nil {
		t.Fatal("the MFA team journey requires the password/TOTP graph with active team selection")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	var enrolled organizationTestHuman
	var factor mfa.FactorID
	ownerCookies, ownerCSRF := referenceAdminThroughMFAObserved(t, ctx, &transport, base, origin, features, workers, messages, "org-mfa-team-owner", "synthetic-registration-password", nil, nil, true, false, nil,
		func(human organizationTestHuman, id mfa.FactorID, _ string) { enrolled, factor = human, id })
	owner := organizationHumanFromSession(t, ctx, sessions, ownerCookies, ownerCSRF)
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "mfa-team-org"), Name: "MFA team sessions", Slug: "mfa-team-sessions", CorrelationID: "mfa-team-setup"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.Receipt.Feature == nil {
		t.Fatal("a password/TOTP owner could not create an organization", err)
	}
	org, orgVersion := created.OrganizationID, created.Receipt.Feature.AfterVersion
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	team := organization.ID(id)
	made, err := port.CreateTeam(ctx, organization.CreateTeamOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "mfa-team-create"), OrganizationID: org, OrganizationVersion: orgVersion, TeamID: team, Name: "mfa", CorrelationID: "mfa-team-setup"}, "127.0.0.1")
	if err != nil || made.Receipt.Outcome != identity.CommitOutcomeCommitted || made.Receipt.Feature == nil {
		t.Fatal("a password/TOTP owner could not create a team", err)
	}
	orgVersion = made.Receipt.Feature.AfterVersion
	bound, err := port.AddTeamMember(ctx, organization.AddTeamMemberOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "mfa-team-bind"), OrganizationID: org, OrganizationVersion: orgVersion, TeamID: team, TeamVersion: 1, UserID: owner.user, OrganizationMemberVersion: 1, CorrelationID: "mfa-team-setup"}, "127.0.0.1")
	if err != nil || bound.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a password/TOTP owner could not join its team", err)
	}
	// Organization selection stays bearer-only: the completed password/TOTP
	// browser session carries CSRF state, so selecting its organization is
	// refused rather than delivered without a replacement synchronizer.
	var suffix bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE conname='session_record_binding_organization_mfa_factor_v1' AND convalidated)`).Scan(&suffix); err != nil || !suffix {
		t.Fatal("the MFA active-selection graph did not install its validated record suffix", err)
	}
	sessionRecord := func() string {
		t.Helper()
		var record string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(record,version::text,state)::text FROM `+pgx.Identifier{c.Session.Native.Execution.Repository.Schema, "sessions"}.Sanitize()+` WHERE tenant_id=$1 AND session_id=$2`, otpTenant, owner.sessionID).Scan(&record); err != nil {
			t.Fatal(err)
		}
		return record
	}
	before := sessionRecord()
	if current, err := port.GetActiveOrganization(ctx, organization.ActiveOrganizationReadRequest{Authentication: owner.auth, CorrelationID: "mfa-cookie-active-get"}); !errors.Is(err, organization.ErrForbidden) || current != (organization.ActiveOrganizationView{}) {
		t.Fatal("a cookie password/TOTP session read an active organization", err)
	}
	chosen, err := port.SetActiveOrganization(ctx, organization.ActiveOrganizationOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "mfa-cookie-active-set"), SessionID: owner.sessionID, OrganizationID: org, CorrelationID: "mfa-cookie-active-set"}, "127.0.0.1")
	if !errors.Is(err, organization.ErrForbidden) || chosen.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a cookie password/TOTP session selected an organization", err)
	}
	if sessionRecord() != before {
		t.Fatal("a refused organization selection changed the cookie password/TOTP session")
	}
	set := func(target organization.ID, key string) (int, organization.ID) {
		t.Helper()
		var selected *organization.ID
		if target != "" {
			selected = &target
		}
		body, err := json.Marshal(struct {
			TeamID *organization.ID `json:"teamID"`
		}{selected})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/organization/team/active-set", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set("Idempotency-Key", key)
		req.Header.Set("X-CSRF-Token", owner.csrf)
		req.AddCookie(owner.cookies[0])
		response, err := transport.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 8192 || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(wire, []byte(owner.cookies[0].Value)) {
			t.Fatal("active-team response custody")
		}
		var out struct {
			TeamID *organization.ID `json:"teamID"`
		}
		if response.StatusCode != http.StatusOK {
			return response.StatusCode, ""
		}
		if json.Unmarshal(wire, &out) != nil {
			t.Fatal("active-team response schema")
		}
		if out.TeamID == nil {
			return response.StatusCode, ""
		}
		return response.StatusCode, *out.TeamID
	}
	if code, selected := set(team, "mfa-team-select"); code != http.StatusOK || selected != team {
		t.Fatal("a password/TOTP session could not select its team", code)
	}
	if code, selected := set("", "mfa-team-clear"); code != http.StatusOK || selected != "" {
		t.Fatal("a password/TOTP session could not clear its team", code)
	}
	preference := func() string {
		t.Helper()
		var row string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(preference_version::text,COALESCE(team_id,''))::text FROM `+pgx.Identifier{c.Session.Native.Execution.Repository.Schema, "team_selections"}.Sanitize()+` WHERE tenant_id=$1 AND session_id=$2`, otpTenant, owner.sessionID).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	cleared := preference()
	if cleared != `["2", ""]` {
		t.Fatal("the cleared team preference is not the second native revision", cleared)
	}
	// A factor generation change ends the session's factor authority, so the
	// next selection is denied rather than downgraded to single-factor.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(owner.user)); err != nil {
		t.Fatal(err)
	}
	if code, _ := set(team, "mfa-team-after-factor-change"); code != http.StatusForbidden {
		t.Fatal("a password/TOTP session was not forbidden after its factor generation changed", code)
	}
	if preference() != cleared {
		t.Fatal("a refused password/TOTP team selection wrote a preference")
	}
	proveReferenceOrganizationMFABearerSelection(t, ctx, f, c, deps, workerConfigs, config, origin, enrolled, factor, org)
}

// proveReferenceOrganizationMFABearerSelection recomposes the same store as a
// bearer sign-in graph. Bearer completion has no HTTP form: the owner signs in
// and completes TOTP natively, then selects its organization over HTTPS with
// that bearer, as single-factor bearer graphs do. A factor generation change
// then ends the selected session.
func proveReferenceOrganizationMFABearerSelection(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, config reference.ReferenceConfig, origin string, owner organizationTestHuman, factor mfa.FactorID, org organization.ID) {
	t.Helper()
	cookieHTTPSignin := c.HTTPPasswordSignin
	c, lifetime := referenceBearerOrganizationGraph(c)
	// The completion's transport is explicit: a bearer graph refuses the cookie
	// HTTP sign-in rather than serving it a bearer completion.
	if cookieHTTPSignin != nil {
		candidate := c
		candidate.HTTPPasswordSignin = cookieHTTPSignin
		graph, err := reference.ComposeStores(candidate, deps)
		if err == nil {
			bounded, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			cancel()
			t.Fatal("a bearer password/TOTP graph composed the cookie HTTP sign-in")
		}
		if invalid, ok := errors.AsType[identity.InvalidInputError](err); !ok || invalid.Field != "reference_http_password_signin" {
			t.Fatal("a bearer password/TOTP graph refused the cookie HTTP sign-in for another reason", err)
		}
	}
	// Recovery-code and OTP completions are cookie-only: a bearer graph refuses
	// them explicitly instead of issuing another transport.
	for name, selected := range map[string]func(*reference.PasswordSigninConfiguration) bool{
		"recovery": func(p *reference.PasswordSigninConfiguration) bool { return p.Recovery != nil },
	} {
		if !selected(c.PasswordSignin) {
			continue
		}
		graph, err := reference.ComposeStores(c, deps)
		if err == nil {
			bounded, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			cancel()
			t.Fatal("a bearer graph composed a cookie-only completion", name)
		}
		if invalid, ok := errors.AsType[identity.InvalidInputError](err); !ok || invalid.Field != "reference_password_recovery_transport" {
			invalid, _ := errors.AsType[identity.InvalidInputError](err)
			t.Fatal("a bearer graph refused a cookie-only completion for another reason", name, err, invalid.Field)
		}
		withoutRecovery := *c.PasswordSignin
		withoutRecovery.Recovery = nil
		c.PasswordSignin = &withoutRecovery
	}
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize the bearer password/TOTP graph", err)
	}
	_ = stores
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
	// referenceAdminThroughMFAObserved registers this exact profile address.
	input, err := identifier.NewInput("org-mfa-team-owner@example.invalid")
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
	primary, err := signer.Signin(ctx, password.SigninRequest{TenantID: otpTenant, PreAuthID: flow.Binding.ID, Cookie: cookie, Identifier: input, Password: secret, Remember: remember, Caller: caller, Origin: origin, CallbackURL: callback, Network: "127.0.0.1", Device: "reference-mfa-bearer"})
	if err != nil || primary.State != proofauth.SignInStateChallengeRequired || primary.Challenge.ID == "" {
		t.Fatal("bearer password primary did not require the owner's TOTP", err)
	}
	completion, err := features.PasswordTOTP()
	if err != nil {
		t.Fatal(err)
	}
	command, _ := identity.NewCommandID()
	verifyCaller := caller.Clone()
	verifyCaller.Request.Action = "identity.mfa.totp-verify"
	verifyCaller.Request.Resource = authorization.Resource{Type: "identity.mfa-continuation", ID: authorization.ResourceID(primary.Challenge.ID)}
	next := owner.totpNextAt
	for !time.Now().After(next.Add(time.Second)) {
		select {
		case <-time.After(time.Until(next.Add(time.Second))):
		case <-ctx.Done():
			t.Fatal("deadline waiting for the next TOTP step")
		}
	}
	code, err := proofauth.NewOneTimeCode(passwordMFAFixtureCode(owner.totpSecret, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	completed, err := completion.TotpVerify(ctx, mfa.TotpVerifyRequest{TenantID: otpTenant, CommandID: command, ChallengeID: mfa.ChallengeID(primary.Challenge.ID), FactorID: factor, Proof: primary.Challenge.Proof, Code: code, PreAuthID: flow.Binding.ID, Cookie: cookie, Caller: verifyCaller, Origin: origin, Callback: callback, Network: "127.0.0.1"})
	if err != nil || completed.Outcome != identity.CommitOutcomeCommitted || completed.Session.Token == (session.Token{}) || completed.CSRFToken != (session.CSRFToken{}) || completed.Session.Session.CSRFState() != (session.CSRFState{}) {
		t.Fatal("native bearer password/TOTP completion did not issue a CSRF-free session", err)
	}
	bearer, err := completed.Session.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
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
		t.Fatal("the bearer password/TOTP session is not an unselected organization session", code)
	}
	body, _ := json.Marshal(map[string]any{"organizationID": org})
	if code := call(http.MethodPost, "/v1/organization/active-set", string(body), "mfa-bearer-active-set", nil); code != http.StatusOK {
		t.Fatal("a bearer password/TOTP session could not select its organization", code)
	}
	if code := call(http.MethodGet, "/v1/organization/active-get", "", "", &current); code != http.StatusOK || !current.Selected || current.Organization == nil || current.Organization.ID != org {
		t.Fatal("the selected organization did not follow the bearer password/TOTP session", code)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(owner.user)); err != nil {
		t.Fatal(err)
	}
	if code := call(http.MethodGet, "/v1/organization/active-get", "", "", nil); code != http.StatusForbidden {
		t.Fatal("the selected password/TOTP session was not forbidden after a factor generation change", code)
	}
}

// referenceBearerOrganizationGraph recomposes a cookie password/MFA graph as a
// bearer sign-in graph that serves only the bearer organization selection
// over HTTP, and returns it with the pre-auth flow lifetime.
func referenceBearerOrganizationGraph(c reference.StoreConfiguration) (reference.StoreConfiguration, session.LifetimeConfig) {
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin = &signin, nil
	// The bearer graph serves only the bearer organization selection over
	// HTTP: every browser HTTP surface of the cookie graph is unselected.
	lifetime := c.HTTPPreAuth.Lifetime
	keep := map[string]bool{"HTTPSession": true, "HTTPOrganization": true, "HTTPRate": true}
	selected := reflect.ValueOf(&c).Elem()
	for i := range selected.NumField() {
		field := selected.Type().Field(i)
		if strings.HasPrefix(field.Name, "HTTP") && !keep[field.Name] && field.Type.Kind() == reflect.Pointer {
			selected.Field(i).SetZero()
		}
	}
	httpSession := *c.HTTPSession
	c.HTTPOrganization = &reference.HTTPOrganizationConfiguration{
		ActiveSet: true, ActiveGet: true, SafeNamespace: "reference-organization-mfa-selection",
		EmergencyMaximumKeys: httpSession.EmergencyMaximumKeys, Degraded: httpSession.Degraded,
	}
	// The bearer session HTTP serves only reads: every cookie-only route of
	// the cookie graph (refresh, last-login method, transfer, account
	// sessions, self devices and revocation, labels, cookie cache) is
	// unselected, keeping only the transport-neutral rate and enrichment.
	c.HTTPSession = &reference.HTTPSessionConfiguration{
		Transport: session.CredentialBearer, RateNamespace: httpSession.RateNamespace,
		EmergencyMaximumKeys: httpSession.EmergencyMaximumKeys, Degraded: httpSession.Degraded,
		Enrichment: httpSession.Enrichment, FamilyReplayRevocation: httpSession.FamilyReplayRevocation,
	}
	// A bearer graph cannot also serve the cookie HTTP completion, browser
	// password verification or record the browser's last sign-in method.
	c.HTTPMFA, c.HTTPPasswordVerification = nil, nil
	// Active team selection is a cookie operation.
	selection := *c.Organization
	selection.ActiveTeamSelection = false
	c.Organization = &selection
	if c.PasswordVerification != nil {
		verification := *c.PasswordVerification
		verification.CSRFKeys = nil
		c.PasswordVerification = &verification
	}
	if c.Session.LastLoginMethod != nil {
		sessions := *c.Session
		sessions.LastLoginMethod = nil
		c.Session = &sessions
	}
	return c, lifetime
}
