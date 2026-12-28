package mfahttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
)

type securityKeyStepUpOwner struct {
	options, verifies int
	lastOptions       mfa.SecurityKeyStepUpOptionsRequest
	lastVerify        mfa.SecurityKeyStepUpVerifyRequest
	optionsResult     mfa.SecurityKeyStepUpOptionsResult
	optionsErr        error
	verifyResult      mfa.SecurityKeyStepUpVerifyResult
	verifyErr         error
}

func (o *securityKeyStepUpOwner) StepUpOptions(_ context.Context, r mfa.SecurityKeyStepUpOptionsRequest) (mfa.SecurityKeyStepUpOptionsResult, error) {
	o.options++
	o.lastOptions = r
	return o.optionsResult, o.optionsErr
}

func (o *securityKeyStepUpOwner) StepUpVerify(_ context.Context, r mfa.SecurityKeyStepUpVerifyRequest) (mfa.SecurityKeyStepUpVerifyResult, error) {
	o.verifies++
	o.lastVerify = r
	// The arm clears its response custody once the call returns.
	o.lastVerify.Response = append([]byte(nil), r.Response...)
	return o.verifyResult, o.verifyErr
}

func (o *securityKeyStepUpOwner) RecoverStepUpOptions(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (mfa.SecurityKeyStepUpOptionsResult, error) {
	return mfa.SecurityKeyStepUpOptionsResult{}, identity.UnavailableError{}
}

func (o *securityKeyStepUpOwner) RecoverStepUpVerify(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (mfa.SecurityKeyStepUpVerifyResult, error) {
	return mfa.SecurityKeyStepUpVerifyResult{}, identity.UnavailableError{}
}

func TestSecurityKeyStepUpHTTPRequiresNativeComposition(t *testing.T) {
	for _, verify := range []bool{false, true} {
		if h, err := newSecurityKeyStepUpHandler(SecurityKeyStepUpConfig{}, verify, nil); err == nil || h != nil {
			t.Fatal("unconfigured security-key step-up acquired authority", verify)
		}
	}
	for _, purpose := range []auth.Purpose{"identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer"} {
		if !securityKeyStepUpPurpose(purpose) {
			t.Fatal("organization action refused", purpose)
		}
	}
	if securityKeyStepUpPurpose("identity.mfa.factor-update") || securityKeyStepUpPurpose("identity.email.change-request") {
		t.Fatal("security-key step-up purposes are not the organization actions")
	}
}

func securityKeyStepUpHTTPConfig(t *testing.T, owner *securityKeyStepUpOwner, c URIConfig, clock *enableClock) SecurityKeyStepUpConfig {
	t.Helper()
	verifyRate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: &strictRate{}, Namespace: "security-key-step-up-test", Key: [32]byte{6}, Now: clock.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	optionsRate, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: &otpSendRate{}, Namespace: "security-key-step-up-options-test", IdentifierKey: [32]byte{7}, Now: clock.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { verifyRate.Close(); optionsRate.Close() })
	return SecurityKeyStepUpConfig{Purposes: []auth.Purpose{"identity.organization.archive", "identity.organization.delete"}, Network: c.Network, Sessions: c.Sessions, Service: owner,
		OptionsRate: optionsRate, VerifyRate: verifyRate, Cookie: c.Cookie, TrustedOrigins: c.TrustedOrigins, PolicyRevision: c.PolicyRevision, Now: c.Now, MaximumDuration: c.MaximumDuration}
}

func TestSecurityKeyStepUpHTTPVerifyConservesProof(t *testing.T) {
	for _, mode := range []string{"fresh", "replay", "unknown", "denied", "outage", "foreign-method", "unselected-purpose", "bad-organization", "missing-variant", "foreign-fields", "idempotency-key", "string-response"} {
		t.Run(mode, func(t *testing.T) {
			c, _, reader, clock, r := uriFixture(t)
			command, _ := identity.NewCommandID()
			options, _ := identity.NewCommandID()
			b, _ := reader.observation.Session.Bindings()
			owner := &securityKeyStepUpOwner{verifyResult: mfa.SecurityKeyStepUpVerifyResult{Outcome: identity.CommitOutcomeCommitted}}
			proof := auth.ReauthenticationProof{Proof: auth.Proof{ID: auth.ProofID(command), Tenant: string(b.TenantID), Subject: string(b.UserID), Method: "security-key", Assurance: auth.AssuranceMultiFactor, Purpose: "identity.organization.archive", Audience: "organization", IssuedAt: clock.now, ExpiresAt: clock.now.Add(time.Minute)}, SessionID: b.SessionID, SessionVersion: b.Version, Action: "identity.organization.archive"}
			switch mode {
			case "replay":
				proof = auth.ReauthenticationProof{}
			case "unknown":
				owner.verifyResult.Outcome, owner.verifyErr, proof = identity.CommitOutcomeUnknown, identity.UnknownCommitError{CommandID: command}, auth.ReauthenticationProof{}
			case "denied":
				owner.verifyResult.Outcome, owner.verifyErr, proof = identity.CommitOutcomeNotCommitted, identity.ProofDeniedError{}, auth.ReauthenticationProof{}
			case "outage":
				owner.verifyResult.Outcome, owner.verifyErr, proof = 0, identity.UnavailableError{}, auth.ReauthenticationProof{}
			case "foreign-method":
				proof.Proof.Method = "otp"
			}
			if proof.Proof.ID != "" {
				var err error
				owner.verifyResult.StepUpProof, err = mfa.NewContinuationProof(proof)
				if err != nil {
					t.Fatal(err)
				}
			}
			config := securityKeyStepUpHTTPConfig(t, owner, c, clock)
			r.URL.Path = "/v1/mfa/security-key-assert-verify"
			r.RequestURI = r.URL.RequestURI()
			r.Header.Set("X-MFA-Variant", "step-up")
			purpose, organization, response := "identity.organization.archive", "organization-a", `{"id":"AQ","type":"public-key"}`
			switch mode {
			case "unselected-purpose":
				purpose = "identity.organization.restore"
			case "bad-organization":
				organization = "organization a"
			case "missing-variant":
				r.Header.Del("X-MFA-Variant")
			case "idempotency-key":
				r.Header.Set("Idempotency-Key", "AAAAAAAAAAAAAAAAAAAAAA")
			case "string-response":
				response = `"not-an-object"`
			}
			body := `{"commandID":"` + string(command) + `","optionsCommandID":"` + string(options) + `","response":` + response + `,"purpose":"` + purpose + `","organizationID":"` + organization + `"}`
			if mode == "foreign-fields" {
				body = strings.TrimSuffix(body, "}") + `,"trustDevice":true}`
			}
			r.Body = ioBody(body)
			r.ContentLength = int64(len(body))
			h, err := NewSecurityKeyStepUpVerifyHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Header().Get("Set-Cookie") != "" {
				t.Fatal("security-key step-up issued a session")
			}
			var out map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			switch mode {
			case "fresh":
				if w.Code != 200 || out["proofID"] != string(command) || owner.verifies != 1 || owner.lastVerify.OptionsCommandID != options || owner.lastVerify.Purpose != "identity.organization.archive" || owner.lastVerify.OrganizationID != "organization-a" || string(owner.lastVerify.Response) != `{"id":"AQ","type":"public-key"}` {
					t.Fatal("fresh security-key step-up proof unavailable", w.Code, w.Body.String())
				}
			case "replay":
				if w.Code != http.StatusConflict || out["error"] != "replay" || out["proofID"] != nil {
					t.Fatal("a replayed verification redelivered its proof", w.Code, w.Body.String())
				}
			case "unknown":
				if w.Code != http.StatusAccepted || out["commandID"] != string(command) || out["proofID"] != nil {
					t.Fatal("an unknown verification was not 202 with its command", w.Code, w.Body.String())
				}
			case "denied":
				if w.Code != http.StatusForbidden || out["proofID"] != nil {
					t.Fatal("a definite refusal was not 403", w.Code, w.Body.String())
				}
			case "outage", "foreign-method":
				if w.Code != http.StatusServiceUnavailable || out["proofID"] != nil {
					t.Fatal("an outage or foreign proof was not 503", w.Code, w.Body.String())
				}
			default:
				if w.Code != 400 || owner.verifies != 0 {
					t.Fatal("a malformed or unselected step-up reached the native owner", mode, w.Code)
				}
			}
		})
	}
}

func TestSecurityKeyStepUpHTTPOptionsDeliverOnlyFreshOptions(t *testing.T) {
	for _, mode := range []string{"fresh", "replay", "foreign-origin", "unknown", "denied", "missing-key", "unselected-purpose"} {
		t.Run(mode, func(t *testing.T) {
			c, _, reader, clock, r := uriFixture(t)
			b, _ := reader.observation.Session.Bindings()
			command := identity.CommandID(securityKeyAssertTestCommand)
			owner := &securityKeyStepUpOwner{optionsResult: mfa.SecurityKeyStepUpOptionsResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted}}
			config := securityKeyStepUpHTTPConfig(t, owner, c, clock)
			origin := string(config.TrustedOrigins[0])
			switch mode {
			case "fresh", "foreign-origin":
				if mode == "foreign-origin" {
					origin = "https://other.example.test"
				}
				owner.optionsResult.Options = securityKeyAssertionOptions(t, c.Now(), command, identity.ActorID(b.UserID), origin)
				ceremony, _ := owner.optionsResult.Options.Ceremony()
				owner.optionsResult.ExpiresAt = ceremony.ExpiresAt
			case "replay":
				owner.optionsResult.Replayed = true
			case "unknown":
				owner.optionsResult, owner.optionsErr = mfa.SecurityKeyStepUpOptionsResult{CommandID: command, Outcome: identity.CommitOutcomeUnknown}, identity.UnknownCommitError{CommandID: command}
			case "denied":
				owner.optionsResult, owner.optionsErr = mfa.SecurityKeyStepUpOptionsResult{}, identity.ForbiddenError{}
			}
			r.URL.Path = "/v1/mfa/security-key-assert-options"
			r.RequestURI = r.URL.RequestURI()
			r.Header.Set("X-MFA-Variant", "step-up")
			if mode != "missing-key" {
				r.Header.Set("Idempotency-Key", "reference-security-key-step-up-key-1")
			}
			purpose := "identity.organization.archive"
			if mode == "unselected-purpose" {
				purpose = "identity.organization.restore"
			}
			body := `{"purpose":"` + purpose + `","organizationID":"organization-a"}`
			r.Body = ioBody(body)
			r.ContentLength = int64(len(body))
			h, err := NewSecurityKeyStepUpOptionsHandler(config)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var out map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			switch mode {
			case "fresh":
				if w.Code != 200 || out["options"] == nil || out["commandID"] != string(command) || owner.lastOptions.Purpose != "identity.organization.archive" || owner.lastOptions.OrganizationID != "organization-a" || owner.lastOptions.IdempotencyKey == (identity.IdempotencyKey{}) {
					t.Fatal("fresh security-key step-up options unavailable", w.Code, w.Body.String())
				}
			case "foreign-origin":
				if w.Code != http.StatusConflict || out["options"] != nil || out["error"] != "options_unavailable" {
					t.Fatal("options bound to another origin were delivered", w.Code, w.Body.String())
				}
			case "replay":
				if w.Code != 200 || out["replayed"] != true || out["options"] != nil {
					t.Fatal("a replay delivered options or no metadata", w.Code, w.Body.String())
				}
			case "unknown":
				if w.Code != http.StatusAccepted || out["commandID"] != string(command) {
					t.Fatal("an unknown options command was not 202", w.Code, w.Body.String())
				}
			case "denied":
				if w.Code != http.StatusForbidden {
					t.Fatal("a definite options refusal was not 403", w.Code, w.Body.String())
				}
			default:
				if w.Code != 400 || owner.options != 0 {
					t.Fatal("a malformed options request reached the native owner", mode, w.Code)
				}
			}
		})
	}
}

// The step-up arms join the security-key assertion routes as their own
// operations or beside the login arms, with a valid wire and router either
// way.
func TestSecurityKeyStepUpHTTPFeatureRoutes(t *testing.T) {
	c, _, _, clock, _ := uriFixture(t)
	owner := &securityKeyStepUpOwner{}
	config := securityKeyStepUpHTTPConfig(t, owner, c, clock)
	options, _, _, _ := securityKeyAssertFixture(t)
	for name, features := range map[string]FeatureConfig{
		"step-up only":         {SecurityKeyStepUp: &config},
		"beside the login arm": {SecurityKeyStepUp: &config, SecurityKeyAssertOptions: &options},
	} {
		feature, err := NewFeature(features)
		if err != nil {
			t.Fatal("security-key step-up feature refused", name, err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal("security-key step-up operations invalid", name, err)
		}
		ids := map[string]bool{}
		for _, op := range ops {
			ids[op.Record.OperationID] = true
		}
		if !ids[securityKeyAssertOptionsOperation] || !ids[securityKeyAssertVerifyOperation] {
			t.Fatal("security-key step-up routes missing", name, ids)
		}
		if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Security-key step-up", Version: "1"}}, ops, nil); err != nil {
			t.Fatal("security-key step-up wire or router invalid", name, err)
		}
	}
}

// securityKeyLoginVerifyStub records whether the login verify arm reached
// its native owner.
type securityKeyLoginVerifyStub struct{ calls *int }

func (s securityKeyLoginVerifyStub) AssertVerify(context.Context, mfa.SecurityKeyAssertVerifyRequest) (mfa.SecurityKeyAssertVerifyResult, error) {
	*s.calls++
	return mfa.SecurityKeyAssertVerifyResult{}, identity.UnavailableError{}
}

func (s securityKeyLoginVerifyStub) SecurityKeyVerificationRateSource(context.Context, mfa.SecurityKeyAssertVerifyRequest) (identity.UserID, string, time.Duration, error) {
	*s.calls++
	return "", "", 0, identity.UnavailableError{}
}

// The login security-key verify arm refuses any X-MFA-Variant on its own,
// so it stays disjoint from the step-up arm even without the dispatch. The
// same well-formed request without the header reaches its native owner.
func TestSecurityKeyAssertVerifyLoginArmRefusesVariants(t *testing.T) {
	c, _, totpBody, device := handlerFixture(t)
	var fields map[string]any
	if err := json.Unmarshal([]byte(totpBody), &fields); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"commandID": fields["commandID"], "preAuthID": fields["preAuthID"], "continuationID": fields["challengeID"], "token": fields["token"],
		"ceremonyID": "BQUFBQUFBQUFBQUFBQUFBQ", "callbackURL": fields["callbackURL"], "credential": map[string]any{"id": "AQ", "type": "public-key"}})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	selected := SecurityKeyAssertVerifyConfig{Network: c.Network, Service: securityKeyLoginVerifyStub{calls: &calls}, Rate: c.Rate, Origin: c.Origin, CallbackURL: c.CallbackURL, SessionCookie: c.SessionCookie, Device: c.Device, ActorID: c.ActorID, PolicyRevision: c.PolicyRevision, Audience: c.Audience, Now: c.Now, MaximumDuration: c.MaximumDuration}
	h, err := NewSecurityKeyAssertVerifyHandler(selected)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(variant *string) int {
		r := httptest.NewRequest(http.MethodPost, "https://tenant.example/v1/mfa/security-key-assert-verify", strings.NewReader(string(body)))
		r.RequestURI = r.URL.RequestURI()
		r.RemoteAddr = "127.0.0.1:4242"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", string(c.Origin))
		r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
		r.AddCookie(device)
		if variant != nil {
			r.Header.Set("X-MFA-Variant", *variant)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for _, variant := range []string{"step-up", "password", ""} {
		if code := serve(&variant); code != http.StatusBadRequest || calls != 0 {
			t.Fatal("the login verify arm accepted an X-MFA-Variant", variant, code, calls)
		}
	}
	if serve(nil); calls == 0 {
		t.Fatal("the well-formed control request never reached the native owner")
	}
}
