//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-identity/username"
	primitive "github.com/faustbrian/go-password/v2"
)

// referenceUsernamePolicy admits the username operations; every other
// decision goes to next, or to the registration policy when next is nil.
type referenceUsernamePolicy struct{ next authorization.Service }

func (p referenceUsernamePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 {
		if c.Request.Subject.Kind == authorization.SubjectServiceAccount && c.Request.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" {
			switch c.Request.Action {
			case "identity.username.signup", "identity.username.signup.recover", "identity.username.signin", "identity.username.signin.recover":
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
		if c.Request.Subject.Kind == authorization.SubjectUser && (c.Request.Action == "identity.username.update" || c.Request.Action == "identity.username.update.recover") && (c.Request.Resource.Type == "identity.user" && string(c.Request.Resource.ID) == string(c.Request.Subject.ID) || c.Request.Resource.Type == "identity.request-admission" && string(c.Request.Resource.ID) == string(c.Request.Action)) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	if p.next != nil {
		return p.next.Decide(ctx, c)
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

func configureReferenceUsername(t *testing.T, c *reference.StoreConfiguration, origin string, totp ...bool) {
	t.Helper()
	configureReferencePasswordProtection(t, c, origin)
	c.PasswordChange, c.HTTPPasswordChange = nil, nil
	target := passwordpg.ReauthenticationTarget{Purpose: "identity.password.verify", Action: "identity.username.update", Audience: "reference-username-rename"}
	c.PasswordVerification.Native.Targets = append(c.PasswordVerification.Native.Targets, target)
	policy := registrationRiskPolicy(t, 9, true, true)
	emailScreen, _ := registrationScreening(t, policy)
	usernameScreen, _ := registrationScreening(t, policy, "identity.username.signup")
	c.PasswordSignup.Native.Screening.Policy = policy
	c.PasswordSignup.Native.Screening.Collect = func(ctx context.Context, scope risk.Context, secret primitive.Secret) ([]risk.Signal, error) {
		if scope.Operation == "identity.username.signup" {
			return usernameScreen(ctx, scope, secret)
		}
		return emailScreen(ctx, scope, secret)
	}
	p, err := username.NewPolicy(username.ReferencePolicySpec())
	if referenceUsernameBoundsSelected(t) {
		p, err = username.NewPolicyWithEnrollmentBounds(username.ReferencePolicySpec(), username.EnrollmentBounds{MinimumCodepoints: 4, MaximumCodepoints: 40})
	}
	if err != nil {
		t.Fatal(err)
	}
	domain := kernel.UsernameRenameDomainConfig{NormalizationProfile: string(p.ProfileID()), NormalizationVersion: username.ProfileVersion, CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {122}}, ReuseCooldown: 30 * 24 * time.Hour}
	key, err := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{203}, 32))
	if err != nil {
		t.Fatal(err)
	}
	policyID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	available := passwordpg.UsernameAvailabilityConfig{Domain: domain, Counters: riskpg.DurableCounterConfig{Schema: c.Velocity.Schema, Namespace: "reference-username-available", Policy: registrationRiskPolicy(t, 9, false), Keys: []risk.CounterDigestKey{key}, ReplayKey: bytes.Repeat([]byte{204}, 32), Tenants: []string{otpTenant}, MaximumRecords: 1000, Timeout: time.Second}, PolicyID: string(policyID), MaximumDuration: 3 * time.Second, RiskTimeout: 2 * time.Second, OnAuditLoss: func(context.Context, risk.DecisionDelivery) error { return nil }}
	requestKeys, err := kernel.NewRequestKeyConfig("reference-username-rename", [32]byte{201}, c.OTP.RequestKeys.Policy)
	if err != nil {
		t.Fatal(err)
	}
	counters := c.PasswordSignup.Counters
	counters.EnforceLockouts = true
	shared := registrationRiskPolicy(t, 9, false)
	c.Velocity.Native.Policy = shared
	commands := *counters.CommandCounters
	commands.Policy = shared
	counters.CommandCounters = &commands
	c.Username = &reference.UsernameConfiguration{Policy: p, Signup: true, Signin: true, Availability: &available, Rename: &reference.UsernameRenameConfiguration{Primary: passwordpg.ActionPrimaryConfig{Action: target.Action, Audience: target.Audience, MaximumAge: 2 * time.Minute, Transport: session.CredentialCookie, CSRFKeys: c.PasswordVerification.CSRFKeys}, Native: passwordpg.UsernameRenameConfig{PolicyID: "reference-username-rename", ConfigurationID: "reference-username-rename-v1", MaximumDuration: 4 * time.Second, Domain: domain, RequestKeys: requestKeys, IntentKey: [32]byte{202}, Risk: risk.ProtectedProviderAdmissionCustodyConfig{ConfigurationID: "reference-username-rename-v1", Keys: c.OTP.RiskKeys}, Counters: counters, ActiveEnvelopeKeyID: "issue-envelope"}}}
	c.HTTPUsername = &reference.HTTPUsernameConfiguration{Signup: true, Signin: true, Availability: true, ActorID: c.HTTPPasswordSignup.ActorID, PolicyRevision: 9, Rename: &reference.HTTPPasswordProtectionConfiguration{Transport: session.CredentialCookie, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, RateNamespace: "reference-username-rename", RateKey: [32]byte{205}}}
	if len(totp) == 1 && totp[0] {
		configureReferenceMFAEnrollment(t, c, origin)
		configureReferencePasswordMFA(t, c, origin)
		c.Username.TOTP = &reference.UsernameTOTPConfiguration{Challenge: *c.PasswordSignin.MFA, Completion: *c.PasswordSignin.TOTP}
		c.HTTPMFA.UsernameTOTPVerify = true
	}
	configureReferenceUsernamePrivacyExport(t, c)
}

func TestReferencePostgresUsernameHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true})
}

// A rename proof minted before another rename advanced the identifier
// authority is a definite 403 with nothing written; a fresh sign-in's proof
// proceeds.
func TestReferencePostgresUsernameRenameStaleProofHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, usernameStaleProof: true})
}

func TestReferencePostgresUsernameTOTPHTTPS(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		name := "browser"
		if persistent {
			name = "persistent"
		}
		t.Run(name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, usernameTOTP: true, usernameTOTPPersistent: persistent})
		})
	}
}

func TestReferencePostgresUsernameTOTPCommitRecoveryHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, usernameTOTP: true, completionCommitFault: true})
}

func TestReferencePostgresUsernameTOTPIndependentHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, usernameTOTP: true, usernameTOTPOnly: true})
}

func TestReferencePostgresUsernameTOTPWithdrawalsHTTPS(t *testing.T) {
	for _, authority := range []string{"user", "identifier", "factor"} {
		t.Run(authority, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, usernameTOTP: true, usernameTOTPWithdrawal: authority})
		})
	}
}

// The existing graph/bootstrap/worker fixture supplies actual native owners.
// Only external HIBP IO and the application's email sender are controlled.
func proveReferenceUsername(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, captcha *referenceUsernameSigninCaptchaJourney) {
	t.Helper()
	initialName, canonicalName, renamedName := "Straße", "STRASSE", "renamed-name"
	if referenceUsernameBoundsSelected(t) {
		initialName, renamedName = strings.Repeat("a", 39)+"B", strings.Repeat("r", 39)+"S"
		canonicalName = strings.ToUpper(initialName)
	}
	call := func(method, path string, body any, key, csrf string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		var input []byte
		if body != nil {
			var err error
			input, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		r, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(input))
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		r.Header.Set("Origin", origin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		if err != nil || closed != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("username response custody")
		}
		return response, payload
	}
	issue := func(method string) (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		r, data := call("POST", "/v1/session/preauth-issue", map[string]string{"method": method}, "", "", nil)
		var out sessionhttp.PreAuthResponse
		if r.StatusCode != 200 || json.Unmarshal(data, &out) != nil || !out.Issued {
			t.Fatal("username original flow", method, r.StatusCode)
		}
		return out, r.Cookies()
	}
	available := func(name string, want bool) {
		t.Helper()
		r, data := call("GET", "/v1/username/available?username="+url.QueryEscape(name), nil, "", "", nil)
		var out struct {
			Available bool `json:"available"`
		}
		if r.StatusCode != 200 || json.Unmarshal(data, &out) != nil || out.Available != want {
			t.Fatal("native advisory occupancy", r.StatusCode)
		}
	}
	// Both original registrations coexist in this same router/native graph.
	// Confirm a base email registration first, so username selection cannot
	// silently replace that owner's operation-specific encrypted input.
	emailFlow, emailCookies := issue("signup")
	emailResponse, emailData := call("POST", "/v1/password/signup", map[string]any{"flowID": string(emailFlow.FlowID), "email": "email-profile@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/confirm"}, "email-profile-original", "", emailCookies)
	var emailSignup passwordhttp.SignupResponse
	if emailResponse.StatusCode != 200 || json.Unmarshal(emailData, &emailSignup) != nil || !emailSignup.VerificationRequired || len(emailResponse.Cookies()) != 0 {
		t.Fatal("username selection replaced email signup", emailResponse.StatusCode)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("coexisting email delivery", err)
	}
	var emailLink string
	select {
	case emailLink = <-messages:
	case <-ctx.Done():
		t.Fatal("coexisting email delivery absent")
	}
	emailURL, err := url.Parse(emailLink)
	if err != nil || emailURL.Query().Get("token") == "" {
		t.Fatal("coexisting email original proof absent")
	}
	emailCommand, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	emailResponse, emailData = call("POST", "/v1/email/verification-confirm", map[string]string{"commandID": string(emailCommand), "token": emailURL.Query().Get("token"), "callback": origin + "/confirm"}, "", "", nil)
	var emailConfirmed emailhttp.ConfirmationResponse
	if emailResponse.StatusCode != 200 || json.Unmarshal(emailData, &emailConfirmed) != nil || !emailConfirmed.Confirmed || emailConfirmed.Address == nil || len(emailResponse.Cookies()) != 0 {
		t.Fatal("shared username graph lost email confirmation", emailResponse.StatusCode)
	}
	available(initialName, true)
	if referenceUsernameBoundsSelected(t) {
		for i, candidate := range []string{"abc", strings.Repeat("a", 41)} {
			advisory, _ := call("GET", "/v1/username/available?username="+url.QueryEscape(candidate), nil, "", "", nil)
			if advisory.StatusCode == 200 {
				t.Fatal("configured advisory bounds bypassed")
			}
			flow, cookies := issue("username-signup")
			r, _ := call("POST", "/v1/username/signup", map[string]any{"flowID": string(flow.FlowID), "email": "denied-bounds@example.invalid", "username": candidate, "password": "synthetic-registration-password", "callbackURL": origin + "/confirm"}, []string{"bounds-min-denial", "bounds-max-denial"}[i], "", cookies)
			if r.StatusCode == 200 || len(r.Cookies()) != 0 {
				t.Fatal("configured signup bounds bypassed", r.StatusCode)
			}
		}
	}
	flow, cookies := issue("username-signup")
	body := map[string]any{"flowID": string(flow.FlowID), "email": "username@example.invalid", "username": initialName, "password": "synthetic-registration-password", "callbackURL": origin + "/confirm"}
	r, data := call("POST", "/v1/username/signup", body, "username-registration-original", "", cookies)
	var signup passwordhttp.SignupResponse
	decodeErr := json.Unmarshal(data, &signup)
	if r.StatusCode != 200 || decodeErr != nil || !signup.VerificationRequired || signup.CommitOutcome != "committed" || len(r.Cookies()) != 0 {
		t.Fatal("username signup", r.StatusCode, signup.Error, "decode", decodeErr, "type", r.Header.Get("Content-Type"), "bytes", len(data), "outcome", signup.CommitOutcome, "correlated", signup.CommandID != "")
	}
	available(canonicalName, false)
	login := func(name string, want bool) (*http.Response, passwordhttp.SigninResponse, []*http.Cookie) {
		t.Helper()
		flow, cookies := issue("username")
		r, data := call("POST", "/v1/username/signin", map[string]any{"flowID": string(flow.FlowID), "username": name, "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}, "", "", cookies)
		var out passwordhttp.SigninResponse
		if json.Unmarshal(data, &out) != nil || out.SignedIn != want || want && (r.StatusCode != 200 || len(referenceSessionCookies(r.Cookies())) != 1 || r.Header.Get("X-CSRF-Token") == "") || !want && (r.StatusCode != 403 || len(r.Cookies()) != 0) {
			t.Fatal("username signin", r.StatusCode, out.Error)
		}
		var browser []*http.Cookie
		for _, cookie := range cookies {
			if cookie.Name == "__Host-identity_device" {
				browser = append(browser, cookie)
			}
		}
		return r, out, browser
	}
	if captcha == nil {
		login(canonicalName, false)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("username actual encrypted delivery", err)
	}
	var link string
	select {
	case link = <-messages:
	case <-ctx.Done():
		t.Fatal("username verification delivery absent")
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.Query().Get("token") == "" {
		t.Fatal("username original delivery")
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	r, data = call("POST", "/v1/email/verification-confirm", map[string]string{"commandID": string(id), "token": u.Query().Get("token"), "callback": origin + "/confirm"}, "", "", nil)
	var verified emailhttp.ConfirmationResponse
	if r.StatusCode != 200 || json.Unmarshal(data, &verified) != nil || !verified.Confirmed || verified.Address == nil || len(r.Cookies()) != 0 {
		t.Fatal("username original verification", r.StatusCode)
	}
	if captcha != nil {
		original, cookies := issue("username")
		captcha.prove(t, ctx, f, features, client, base, origin, verified.Address.UserID, original, cookies)
		return
	}
	if f.signinOracle != nil {
		flow, cookies := issue("username")
		proveSigninOracle(t, f.signinOracle, func(password string) (*http.Response, []byte) {
			return call("POST", "/v1/username/signin", map[string]any{"flowID": string(flow.FlowID), "username": canonicalName, "password": password, "callbackURL": origin + "/reset"}, "", "", cookies)
		}, "synthetic-wrong-password", "synthetic-registration-password")
	}
	r, signed, browser := login(canonicalName, true)
	originalSignin := r
	currentCookies, currentCSRF := append(browser, r.Cookies()...), r.Header.Get("X-CSRF-Token")
	if f.usernameTOTP {
		proveReferenceMFAEnrollment(t, ctx, f, features, client, base, origin, referenceSessionCookies(r.Cookies()), currentCSRF, signed.SessionID, false)
		return
	}
	readSession := func(cookies []*http.Cookie, want bool) sessionhttp.GetResponse {
		t.Helper()
		r, data := call("GET", "/v1/session/get", nil, "", "", cookies)
		var out sessionhttp.GetResponse
		if r.StatusCode != 200 || json.Unmarshal(data, &out) != nil || out.Authenticated != want {
			t.Fatal("username session authority", r.StatusCode)
		}
		return out
	}
	current := readSession(currentCookies, true)
	r, data = call("POST", "/v1/password/verify", map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": "identity.username.update", "audience": "reference-username-rename"}, "", currentCSRF, currentCookies)
	var proof passwordhttp.VerificationResponse
	if r.StatusCode != 200 || json.Unmarshal(data, &proof) != nil || !proof.Verified || proof.Proof == nil {
		t.Fatal("username fresh proof", r.StatusCode, proof.Error)
	}
	var spare passwordhttp.VerificationResponse
	if f.usernameStaleProof {
		// A second proof minted now, before the rename below advances the
		// user's identifier authority; it is stale afterwards.
		r, data = call("POST", "/v1/password/verify", map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": "identity.username.update", "audience": "reference-username-rename"}, "", currentCSRF, currentCookies)
		if r.StatusCode != 200 || json.Unmarshal(data, &spare) != nil || !spare.Verified || spare.Proof == nil {
			t.Fatal("username spare proof", r.StatusCode, spare.Error)
		}
	}
	// Trusted backend composition reads the actual public directory snapshot
	// for this freshly authenticated self principal. No application SQL/store
	// or caller-selected subject manufactures identifier/version custody.
	var identifier identity.IdentifierID
	var version, verification uint64
	if current.Principal == nil || current.Principal.TenantID != otpTenant || current.Principal.UserID != verified.Address.UserID {
		t.Fatal("username session changed confirmed self principal")
	}
	directory, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := directory.GetIdentifierState(ctx, identity.IdentifierQuery{TenantID: current.Principal.TenantID, UserID: current.Principal.UserID, MaximumIdentifiers: 128})
	if err != nil {
		t.Fatal("public native identifier snapshot", err)
	}
	for i, candidate := range snapshot.Identifiers {
		if candidate.Kind == identity.IdentifierUsername {
			if identifier != "" {
				t.Fatal("ambiguous username metadata")
			}
			identifier, version, verification = candidate.ID, candidate.Version, snapshot.Verifications[i].Version
		}
	}
	if identifier == "" {
		t.Fatal("public native username metadata absent")
	}
	const renameKey = "username-rename-original"
	rename := map[string]any{"proofID": proof.Proof.ProofID, "identifierID": identifier, "expectedIdentifierVersion": version, "expectedVerificationVersion": verification, "username": renamedName}
	r, _ = call("POST", "/v1/username/update", rename, renameKey, "", currentCookies)
	if r.StatusCode != 403 {
		t.Fatal("username rename bypassed CSRF", r.StatusCode)
	}
	if referenceUsernameBoundsSelected(t) {
		for i, candidate := range []string{"abc", strings.Repeat("r", 41)} {
			denied := map[string]any{"proofID": proof.Proof.ProofID, "identifierID": identifier, "expectedIdentifierVersion": version, "expectedVerificationVersion": verification, "username": candidate}
			r, _ := call("POST", "/v1/username/update", denied, []string{"rename-bounds-min", "rename-bounds-max"}[i], currentCSRF, currentCookies)
			if r.StatusCode == 200 || len(r.Cookies()) != 0 {
				t.Fatal("configured rename bounds bypassed", r.StatusCode)
			}
		}
	}
	if binary := os.Getenv("IDENTITYTEST_REFERENCE_USERNAME_RENAME_BINARY"); binary != "" {
		// Transfer only the original ordinary cookie from genuine username
		// signin, never the preauth flow/device cookies or reconstructed custody.
		if originalSignin.TLS == nil || !originalSignin.TLS.HandshakeComplete || len(originalSignin.TLS.VerifiedChains) == 0 || len(originalSignin.TLS.PeerCertificates) == 0 ||
			originalSignin.Request == nil || originalSignin.Request.URL == nil || originalSignin.Request.Method != http.MethodPost ||
			originalSignin.Request.URL.String() != base+"/v1/username/signin" || originalSignin.Request.Header.Get("Origin") != origin {
			t.Fatal("external username rename lacks genuine verified signin custody")
		}
		originalHeaders := originalSignin.Header.Values("Set-Cookie")
		if len(originalHeaders) != 1 {
			t.Fatal("external username rename requires one original ordinary cookie")
		}
		ordinary, err := http.ParseSetCookie(originalHeaders[0])
		if err != nil || ordinary.Name != "__Host-session" || ordinary.Value == "" {
			t.Fatal("external username rename selected a non-session cookie")
		}
		certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: originalSignin.TLS.PeerCertificates[0].Raw})
		runExternalPasswordSessionConsumer(t, ctx, binary, "^TestReferenceUsernameRenameLoopback$",
			"IDENTITYTEST_REFERENCE_USERNAME_RENAME_STDIN=1", "identitytest username rename verified", struct {
				Origin, ReferenceOrigin, Certificate, OriginalCookie, CSRF string
				RequestKey, ProofID, IdentifierID, Username                string
				ExpectedIdentifierVersion, ExpectedVerificationVersion     uint64
			}{
				Origin: base, ReferenceOrigin: origin, Certificate: string(certificate), OriginalCookie: originalHeaders[0], CSRF: currentCSRF,
				RequestKey: renameKey, ProofID: string(proof.Proof.ProofID), IdentifierID: string(identifier), Username: renamedName,
				ExpectedIdentifierVersion: version, ExpectedVerificationVersion: verification,
			})
	}
	// Without a child this is the first commit; with one it reads that exact
	// original committed result using the now-invalidated original cookie.
	r, data = call("POST", "/v1/username/update", rename, renameKey, currentCSRF, currentCookies)
	var changed passwordhttp.UsernameRenameResponse
	if r.StatusCode != 200 || json.Unmarshal(data, &changed) != nil || !changed.Changed || changed.IdentifierVersion != version+1 || len(r.Cookies()) != 0 {
		t.Fatal("username protected rename", r.StatusCode, changed.Error)
	}
	readSession(currentCookies, false)
	r, data = call("POST", "/v1/username/update", rename, renameKey, currentCSRF, currentCookies)
	var replay passwordhttp.UsernameRenameResponse
	if r.StatusCode != 200 || json.Unmarshal(data, &replay) != nil || !replay.Changed || replay.CommandID != changed.CommandID || len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("username original rename recovery", r.StatusCode, replay.Error)
	}
	// Reusing the original key with a changed body is a request-key conflict
	// (409), never an outage or a second rename.
	changedRename := maps.Clone(rename)
	changedRename["username"] = renamedName + "x"
	if r, _ = call("POST", "/v1/username/update", changedRename, renameKey, currentCSRF, currentCookies); r.StatusCode != http.StatusConflict {
		t.Fatal("reused username rename key with a changed body was not a conflict", r.StatusCode)
	}
	if f.usernameStaleProof {
		proveReferenceUsernameRenameStaleProof(t, ctx, f, call, login, available, spare.Proof.ProofID, identifier, version+1, verification, renamedName, currentCookies, currentCSRF, verified.Address.UserID, string(current.Session.ID))
		return
	}
	available(canonicalName, false)
	login(canonicalName, false)
	if t.Name() == referenceUsernamePrivacyExportTest {
		proveReferenceUsernamePrivacyExport(t, ctx, f, features, client, base, origin, verified.Address.UserID, identifier, call)
		return
	}
	r, signed, browser = login(strings.ToUpper(renamedName), true)
	proveRegistrationSessionLogout(t, ctx, client, base, origin, append(browser, r.Cookies()...), r.Header.Get("X-CSRF-Token"), signed.SessionID, f, features)
}

// proveReferenceUsernameRenameStaleProof submits a rename with a proof minted
// before the committed rename advanced the identifier authority: a definite
// 403 that renames nothing. A fresh sign-in's proof then renames once more.
func proveReferenceUsernameRenameStaleProof(t *testing.T, ctx context.Context, f liveStores,
	call func(string, string, any, string, string, []*http.Cookie) (*http.Response, []byte),
	login func(string, bool) (*http.Response, passwordhttp.SigninResponse, []*http.Cookie),
	available func(string, bool), staleProof any, identifier identity.IdentifierID, version, verification uint64, current string, cookies []*http.Cookie, csrf string, user identity.UserID, sessionID string) {
	t.Helper()
	identifierVersion := func() uint64 {
		t.Helper()
		var v uint64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT version FROM identity.identifiers WHERE tenant_id=$1 AND identifier_id=$2`, otpTenant, string(identifier)).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if identifierVersion() != version {
		t.Fatal("committed rename did not advance the identifier", version)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT verification_version FROM identity.identifiers WHERE tenant_id=$1 AND identifier_id=$2`, otpTenant, string(identifier)).Scan(&verification); err != nil {
		t.Fatal(err)
	}
	next := current + "2"
	// The proof's source session is still active and its identifier snapshot
	// is behind the user's authority: the proof gate is the only refusal left.
	assertStaleProofSession(t, ctx, f, user, sessionID)
	effects := staleProofEffects(t, ctx, f, user)
	stale := map[string]any{"proofID": staleProof, "identifierID": identifier, "expectedIdentifierVersion": version, "expectedVerificationVersion": verification, "username": next}
	r, data := call("POST", "/v1/username/update", stale, "username-rename-stale-proof", csrf, cookies)
	var denied passwordhttp.UsernameRenameResponse
	if r.StatusCode != http.StatusForbidden || json.Unmarshal(data, &denied) != nil || denied.Changed || len(r.Cookies()) != 0 {
		t.Fatal("a stale rename proof was not a definite 403", r.StatusCode, denied.Error)
	}
	if identifierVersion() != version || staleProofEffects(t, ctx, f, user) != effects {
		t.Fatal("a stale rename proof wrote the identifier or a command")
	}
	available(next, true)
	// Discriminating check: a new proof minted on the OLD session after the
	// identifier change, then the rename with it.
	// Password verification itself refuses it (401), so the old session cannot
	// launder its stale snapshot into a current proof.
	r, data = call("POST", "/v1/password/verify", map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": "identity.username.update", "audience": "reference-username-rename"}, "", csrf, cookies)
	var laundered passwordhttp.VerificationResponse
	if r.StatusCode == 200 && json.Unmarshal(data, &laundered) == nil && laundered.Verified && laundered.Proof != nil {
		stale["proofID"] = laundered.Proof.ProofID
		r, data = call("POST", "/v1/username/update", stale, "username-rename-old-session-proof", csrf, cookies)
		var out passwordhttp.UsernameRenameResponse
		if r.StatusCode == 200 || json.Unmarshal(data, &out) == nil && out.Changed {
			t.Fatal("DEFECT: a proof minted on the old session after the identifier change renamed the user")
		}
		t.Logf("old-session proof minted; rename refused with %d", r.StatusCode)
	} else if r.StatusCode != http.StatusUnauthorized {
		t.Fatal("old-session proof minting was not refused as unauthenticated", r.StatusCode)
	}
	if identifierVersion() != version {
		t.Fatal("the old-session attempt wrote the identifier")
	}
	available(next, true)
	// A fresh sign-in under the current name mints a current proof.
	r, _, browser := login(current, true)
	cookies, csrf = append(browser, r.Cookies()...), r.Header.Get("X-CSRF-Token")
	r, data = call("POST", "/v1/password/verify", map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": "identity.username.update", "audience": "reference-username-rename"}, "", csrf, cookies)
	var proof passwordhttp.VerificationResponse
	if r.StatusCode != 200 || json.Unmarshal(data, &proof) != nil || !proof.Verified || proof.Proof == nil {
		t.Fatal("fresh rename proof", r.StatusCode, proof.Error)
	}
	stale["proofID"] = proof.Proof.ProofID
	r, data = call("POST", "/v1/username/update", stale, "username-rename-fresh-proof", csrf, cookies)
	var changed passwordhttp.UsernameRenameResponse
	if r.StatusCode != 200 || json.Unmarshal(data, &changed) != nil || !changed.Changed || changed.IdentifierVersion != version+1 {
		t.Fatal("a fresh sign-in proof did not proceed", r.StatusCode, changed.Error)
	}
	available(next, false)
}
