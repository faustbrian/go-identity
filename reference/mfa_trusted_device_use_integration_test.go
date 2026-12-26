//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePasswordTrustedDeviceUseFromRealIssuance(t *testing.T) {
	for _, test := range []struct {
		name, fault   string
		revoke, quota bool
	}{
		{name: "young-device-no-rotation-and-real-revocation", revoke: true},
		{name: "commit-acknowledgement-lost", fault: "after"},
		{name: "connection-torn-before-commit", fault: "before"},
		{name: "current-native-risk-quota", quota: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := &referenceTrustedDeviceUseFixture{faultMode: test.fault, revoke: test.revoke, quota: test.quota}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
				passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
				trustedDeviceUse:          fixture,
			}, true)
			if !fixture.completed {
				t.Fatal("selected original-issuance fixture did not exercise native trusted-device use")
			}
		})
	}
}

type referenceTrustedDeviceUseFixture struct {
	phone bool
	// phoneHTTPS proves phone remembered-device use at HTTPS sign-in;
	// phoneCaptcha additionally selects phone sign-in CAPTCHA.
	phoneHTTPS   bool
	phoneCaptcha *referencePhoneSigninCaptchaJourney
	// phoneLastLogin proves the phone remembered-device session records
	// "phone-password".
	phoneLastLogin           *referenceDeviceLastLoginFixture
	browser                  *referenceTrustedDeviceUseHTTPSFixture
	historical               *referenceTrustedDeviceUseHistoricalFixture
	faultMode                string
	revoke, quota, completed bool
	fault                    *completionCommitFault
	revocation               referenceTrustedDeviceRevokeFixture
	mu                       sync.Mutex
	device                   session.Token
	authorizationOwner       identity.UserID
	configuration            *reference.StoreConfiguration
	dependencies             reference.ReferenceDependencies
	worker                   deliverypg.WorkerConfig
}

type referenceTrustedDeviceUsePolicy struct {
	base    authorization.Service
	fixture *referenceTrustedDeviceUseFixture
}

func (p referenceTrustedDeviceUsePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Action != "identity.mfa.trusted-device-use" && r.Action != "identity.mfa.trusted-device-use.recover" {
		return p.base.Decide(ctx, c)
	}
	deny := authorization.Decision{Outcome: authorization.Deny, Revision: 9}
	if p.fixture != nil && p.fixture.browser != nil && p.fixture.browser.deny.Load() {
		return deny, nil
	}
	if c.Validate() != nil || c.PolicyRevision != 9 || string(r.Tenant) != otpTenant || r.Subject.Kind != authorization.SubjectServiceAccount || r.Subject.ID != "AAAAAAAAAAAAAAAAAAAAAw" || p.fixture == nil {
		return deny, nil
	}
	p.fixture.mu.Lock()
	owner := p.fixture.authorizationOwner
	p.fixture.mu.Unlock()
	if owner == "" {
		return deny, nil
	}
	// The native reader keeps the trusted service actor while replacing only
	// the resource with its issuer-authenticated continuation's actual user.
	if r.Action == "identity.mfa.trusted-device-use" && r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(owner) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	if r.Action == "identity.mfa.trusted-device-use" && r.Resource.Type == "identity.request-admission" && r.Resource.ID == authorization.ResourceID(r.Action) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	// Command observation and recovery retain the original anonymous flow;
	// only the kernel sets these mutually exclusive disclosure attributes.
	if r.Resource.Type == "identity.anonymous-flow" {
		_, flowErr := identity.ParsePreAuthTransactionID(string(r.Resource.ID))
		command, commandOK := r.Resource.Attributes["identity.command.id"].String()
		_, commandErr := identity.ParseCommandID(command)
		admission, admissionOK := r.Resource.Attributes["identity.command.read-admission"].Bool()
		recovery, recoveryOK := r.Resource.Attributes["identity.command.recovery"].Bool()
		if flowErr == nil && commandOK && commandErr == nil && admissionOK && recoveryOK && admission != recovery {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return deny, nil
}

func (p *referenceTrustedDeviceUseFixture) configure(t *testing.T, ctx context.Context, c *reference.StoreConfiguration, dependencies *reference.ReferenceDependencies, worker deliverypg.WorkerConfig, origin string) {
	t.Helper()
	if c.PasswordSignin == nil || c.PasswordSignin.TrustedDevice == nil {
		t.Fatal("trusted-device use requires selected genuine password/TOTP device issuance")
	}
	intentKey, err := session.NewDigestKey(1, bytes.Repeat([]byte{0xe8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c.PasswordSignin.TrustedDeviceUse = &reference.PasswordTrustedDeviceUseConfiguration{
		ConfigurationID: "reference-device-use-v1", PolicyID: "password-device-use",
		LookupKeys: map[uint32]session.TrustedDeviceLookupKey{1: c.PasswordSignin.TrustedDevice.LookupKey}, CurrentKeyVersion: 1,
		IntentKey: intentKey,
	}
	if p.revoke {
		configureReferenceActiveStepUp(t, c, origin)
		c.MFAEnrollment.ActiveStepUp.TrustedDeviceRevoke = true
		p.revocation.configure(t, c, *dependencies, worker)
	}
	p.configuration, p.worker = c, worker
	p.dependencies = *dependencies
	if p.faultMode == "" {
		return
	}
	p.fault = &completionCommitFault{beforeCommit: p.faultMode == "before"}
	pool, err := database.Connect(ctx, database.Config{DSN: dependencies.PostgreSQL.Raw().Config().ConnConfig.ConnString(), MaxConns: 4, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = p.fault.dial
		config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		return nil
	}})
	if err != nil {
		t.Fatal("native completion fault transport unavailable")
	}
	dependencies.PostgreSQL = pool
	p.dependencies = *dependencies
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(bounded); err != nil {
			t.Error("native completion fault pool cleanup failed")
		}
	})
}

type referenceTrustedDeviceUseTransport struct {
	next    http.RoundTripper
	fixture *referenceTrustedDeviceUseFixture
}

func (p *referenceTrustedDeviceUseFixture) transport(next http.RoundTripper) http.RoundTripper {
	return referenceTrustedDeviceUseTransport{next: next, fixture: p}
}

func (p referenceTrustedDeviceUseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := p.next.RoundTrip(request)
	if err != nil {
		return response, err
	}
	for _, cookie := range response.Cookies() {
		if cookie.Name != "__Host-identity_trusted_device" || cookie.MaxAge <= 0 {
			continue
		}
		token, err := session.ParseToken(cookie.Value)
		if err != nil {
			return response, errors.New("native trusted-device delivery was malformed")
		}
		p.fixture.mu.Lock()
		p.fixture.device = token
		p.fixture.mu.Unlock()
	}
	return response, nil
}

func (p *referenceTrustedDeviceUseFixture) prove(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, client *http.Client, base, origin string, factor mfa.FactorID, secret []byte) {
	t.Helper()
	var authorizationOwner identity.UserID
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND factor_id=$2`, otpTenant, string(factor)).Scan(&authorizationOwner); err != nil {
		t.Fatal("genuine enrolled device owner unavailable for fixture authorization", err)
	}
	p.mu.Lock()
	p.authorizationOwner = authorizationOwner
	p.mu.Unlock()
	if p.browser != nil {
		p.browser.prove(t, ctx, stores, features, client, base, origin, factor, p)
		p.completed = true
		return
	}
	if p.historical != nil {
		p.historical.prove(t, ctx, stores, features, client, base, origin, factor, secret, p)
		p.completed = true
		return
	}
	if p.phone && p.phoneHTTPS {
		p.provePhoneHTTPS(t, ctx, stores, features, client, base, origin)
		p.completed = true
		return
	}
	if p.phone {
		p.provePhone(t, ctx, stores, features, origin, factor)
		p.completed = true
		return
	}
	p.mu.Lock()
	device := p.device
	p.mu.Unlock()
	if device == (session.Token{}) {
		t.Fatal("actual original password/TOTP completion did not deliver device custody")
	}
	owner, err := features.PasswordTrustedDeviceUse()
	if err != nil {
		t.Fatal("selected native trusted-device completion unavailable", err)
	}
	original := referenceDeviceUseDeviceState(t, ctx, stores)
	request := referenceDeviceUsePasswordPrimary(t, ctx, client, base, origin, device)
	before := referenceDeviceUseState(t, ctx, stores, request.ContinuationID, factor)
	if p.fault != nil {
		p.fault.armed.Store(true)
		result, executeErr := owner.TrustedDeviceUse(ctx, request)
		if !p.fault.hit.Load() || executeErr == nil {
			t.Fatal("selected native final-commit transport tear was not exercised")
		}
		requireReferenceDeviceUseRedacted(t, result)
		p.fault.armed.Store(false)
		restarted := referenceDeviceUseRestart(t, ctx, p)
		recovered, recoveryErr := restarted.RecoverTrustedDeviceUse(ctx, referenceDeviceUseRecovery(request), request.Caller)
		if p.faultMode == "after" {
			if recoveryErr != nil || recovered.Outcome != identity.CommitOutcomeCommitted || !recovered.Session.Replayed {
				t.Fatal("fresh native recovery lost committed completion after acknowledgement loss", recoveryErr)
			}
			referenceDeviceUseCommittedState(t, ctx, stores, request, factor, before)
		} else {
			if recovered.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("fresh native recovery invented completion after COMMIT never reached PostgreSQL")
			}
			after := referenceDeviceUseState(t, ctx, stores, request.ContinuationID, factor)
			if after.sessions != before.sessions || after.devices != before.devices || after.uses != before.uses || after.factor != before.factor || after.completed {
				t.Fatal("torn pre-COMMIT transaction escaped session, factor, child or device effects")
			}
		}
		requireReferenceDeviceUseRedacted(t, recovered)
		if referenceDeviceUseDeviceState(t, ctx, stores) != original {
			t.Fatal("ambiguous young-device completion changed original device or expiry")
		}
		p.completed = true
		return
	}

	// The ordinary young-device lane already proves these custody denials.
	// Keep the quota lane to six genuine device completions: the shared HTTP
	// identifier budget is ten, and initial signup/TOTP setup already uses four
	// password starts. Another foreign-child setup would exhaust HTTP first.
	if !p.quota {
		foreign := referenceDeviceUsePasswordPrimary(t, ctx, client, base, origin, device)
		for _, test := range []struct {
			name   string
			mutate func(*reference.MFATrustedDeviceUseRequest)
		}{
			{"foreign original browser", func(r *reference.MFATrustedDeviceUseRequest) { r.Cookie = foreign.Cookie }},
			{"foreign signed child", func(r *reference.MFATrustedDeviceUseRequest) { r.Proof = foreign.Proof }},
			{"unknown device", func(r *reference.MFATrustedDeviceUseRequest) {
				token, err := session.ParseToken(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x91}, 32)))
				if err != nil {
					t.Fatal(err)
				}
				r.DeviceToken = token
			}},
		} {
			t.Run(test.name, func(t *testing.T) {
				denied := request
				denied.CommandID, err = identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				test.mutate(&denied)
				result, err := owner.TrustedDeviceUse(ctx, denied)
				if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("mismatched original custody completed trusted-device login")
				}
				requireReferenceDeviceUseRedacted(t, result)
				if referenceDeviceUseState(t, ctx, stores, request.ContinuationID, factor) != before || referenceDeviceUseDeviceState(t, ctx, stores) != original {
					t.Fatal("denied original custody changed protected completion state")
				}
			})
		}
	}
	result, err := owner.TrustedDeviceUse(ctx, request)
	requireReferenceDeviceUseSession(t, ctx, features, request, result, err)
	referenceDeviceUseCommittedState(t, ctx, stores, request, factor, before)
	if result.TrustedDevice != (mfa.TrustedDeviceCredential{}) || referenceDeviceUseDeviceState(t, ctx, stores) != original {
		t.Fatal("young device rotated or renewed its exact original issuance/expiry")
	}
	replayed, replayErr := owner.TrustedDeviceUse(ctx, request)
	if replayErr != nil || replayed.Outcome != identity.CommitOutcomeCommitted || !replayed.Session.Replayed {
		t.Fatal("same-command retry lost original committed completion", replayErr)
	}
	requireReferenceDeviceUseRedacted(t, replayed)
	recovered, recoveryErr := owner.RecoverTrustedDeviceUse(ctx, referenceDeviceUseRecovery(request), request.Caller)
	if recoveryErr != nil || recovered.Outcome != identity.CommitOutcomeCommitted || !recovered.Session.Replayed {
		t.Fatal("proof-free recovery lost original committed completion", recoveryErr)
	}
	requireReferenceDeviceUseRedacted(t, recovered)
	consumed := request
	consumed.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	committed := referenceDeviceUseState(t, ctx, stores, request.ContinuationID, factor)
	denied, denyErr := owner.TrustedDeviceUse(ctx, consumed)
	if denyErr == nil || denied.Outcome == identity.CommitOutcomeCommitted || referenceDeviceUseState(t, ctx, stores, request.ContinuationID, factor) != committed {
		t.Fatal("consumed original signed child authorized another session")
	}
	requireReferenceDeviceUseRedacted(t, denied)
	if p.quota {
		// All five charges come from genuine fresh password/device completions.
		// No counter allowance, risk verdict or historical device is fabricated.
		for i := 1; i < 5; i++ {
			next := referenceDeviceUsePasswordPrimary(t, ctx, client, base, origin, device)
			completed, err := owner.TrustedDeviceUse(ctx, next)
			requireReferenceDeviceUseSession(t, ctx, features, next, completed, err)
		}
		next := referenceDeviceUsePasswordPrimary(t, ctx, client, base, origin, device)
		beforeRisk := referenceDeviceUseState(t, ctx, stores, next.ContinuationID, factor)
		blocked, err := owner.TrustedDeviceUse(ctx, next)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || blocked.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("remembered device bypassed current native risk quota", err)
		}
		requireReferenceDeviceUseRedacted(t, blocked)
		if referenceDeviceUseState(t, ctx, stores, next.ContinuationID, factor) != beforeRisk || referenceDeviceUseDeviceState(t, ctx, stores) != original {
			t.Fatal("risk-denied remembered device changed session, factor, device, or original child")
		}
	}
	if p.revoke {
		p.proveRevoke(t, ctx, stores, features, client, base, origin, factor, secret, result, device)
		requireReferenceDeviceUseLogout(t, ctx, features, result)
	}
	p.completed = true
}

func referenceDeviceUsePasswordPrimary(t *testing.T, ctx context.Context, client *http.Client, base, origin string, device session.Token) reference.MFATrustedDeviceUseRequest {
	t.Helper()
	invoke := func(path string, input any, cookies []*http.Cookie) (*http.Response, []byte) {
		wire, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("fresh password-primary transport failed")
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("fresh password-primary response was not bounded and uncacheable")
		}
		return response, data
	}
	response, data := invoke("/v1/session/preauth-issue", map[string]string{"method": "password"}, nil)
	var flow sessionhttp.PreAuthResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &flow) != nil || !flow.Issued {
		t.Fatal("fresh native password browser unavailable", response.StatusCode)
	}
	clear(data)
	cookies := response.Cookies()
	response, data = invoke("/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": "registered@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}, cookies)
	defer clear(data)
	var primary passwordhttp.SigninResponse
	decodeErr := json.Unmarshal(data, &primary)
	if response.StatusCode != http.StatusOK || decodeErr != nil || !primary.ChallengeRequired || primary.SignedIn || primary.SessionID != "" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("fresh password did not retain challenge-only MFA continuation", response.StatusCode, "code", primary.Error)
	}
	proof, err := capability.ParseProof(response.Header.Get("X-MFA-Token"), capability.DefaultLimits())
	if err != nil {
		t.Fatal("genuine signed password completion child unavailable")
	}
	var browser string
	for _, cookie := range cookies {
		if cookie.Name == "__Host-identity_flow" {
			browser = cookie.Value
		}
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	request := reference.MFATrustedDeviceUseRequest{TenantID: otpTenant, CommandID: command, ContinuationID: mfa.ContinuationID(primary.ChallengeID), PreAuthID: flow.FlowID, Proof: proof, Cookie: bearerauth.NewBearerCredential(browser), Origin: origin, Callback: origin + "/reset", Network: "127.0.0.1", DeviceToken: device,
		Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Action: "identity.mfa.trusted-device-use", Resource: authorization.Resource{Type: "identity.mfa-continuation", ID: authorization.ResourceID(primary.ChallengeID)}}}}
	if err := request.Validate(); err != nil {
		t.Fatal("actual original primary/browser/device failed public request validation", err)
	}
	return request
}

type referenceDeviceUseSnapshot struct {
	sessions, devices, uses int
	factor                  string
	completed               bool
}

func referenceDeviceUseState(t *testing.T, ctx context.Context, stores liveStores, continuation mfa.ContinuationID, factor mfa.FactorID) referenceDeviceUseSnapshot {
	t.Helper()
	var out referenceDeviceUseSnapshot
	err := stores.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),(SELECT count(*) FROM identity_mfa.trusted_devices),p.uses,coalesce(f.last_step::text,''),c.state=3 FROM identity_mfa.continuations c JOIN public.capability_identity_one_use p ON p.tenant_id=c.tenant_id AND p.capability_id=c.continuation_id JOIN identity_mfa.totp_factors f ON f.tenant_id=c.tenant_id AND f.factor_id=$3 WHERE c.tenant_id=$1 AND c.continuation_id=$2`, otpTenant, string(continuation), string(factor)).Scan(&out.sessions, &out.devices, &out.uses, &out.factor, &out.completed)
	if err != nil {
		t.Fatal("native device-use protected-state observation failed", err)
	}
	return out
}

func referenceDeviceUseDeviceState(t *testing.T, ctx context.Context, stores liveStores) [32]byte {
	t.Helper()
	var record string
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.device_id)::text,'[]') FROM identity_mfa.trusted_devices d WHERE d.tenant_id=$1`, otpTenant).Scan(&record); err != nil {
		t.Fatal("native original device snapshot unavailable", err)
	}
	return sha256.Sum256([]byte(record))
}

func referenceDeviceUseCommittedState(t *testing.T, ctx context.Context, stores liveStores, request reference.MFATrustedDeviceUseRequest, factor mfa.FactorID, before referenceDeviceUseSnapshot) {
	t.Helper()
	after := referenceDeviceUseState(t, ctx, stores, request.ContinuationID, factor)
	if after.sessions != before.sessions+1 || after.devices != before.devices || after.uses != 1 || !after.completed || after.factor != before.factor {
		t.Fatal("native completion did not atomically create one session/use while preserving historical factor and young device")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(request.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var issuances, charges, audits, events int
	err = stores.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.mfa.trusted-device-use'),(SELECT count(*) FROM risk_store.counter_charges WHERE tenant_id=$1 AND command_id=$2 AND operation='identity.mfa.trusted-device-use' AND allowed),(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$2),(SELECT count(*) FROM public.identity_outbox_bindings WHERE tenant_id=$1 AND command_id=$2)`, otpTenant, raw).Scan(&issuances, &charges, &audits, &events)
	if err != nil || issuances != 1 || charges != 1 || audits != 1 || events != 1 {
		t.Fatal("native completion lost exact issuance, risk, audit or lifecycle atomicity", err)
	}
}

func requireReferenceDeviceUseSession(t *testing.T, ctx context.Context, features reference.FeatureSet, request reference.MFATrustedDeviceUseRequest, result reference.MFATrustedDeviceUseResult, err error) {
	t.Helper()
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Session.Replayed || result.Session.Token == (session.Token{}) || result.CSRFToken == (session.CSRFToken{}) {
		var invalid identity.InvalidInputError
		if errors.As(err, &invalid) {
			t.Fatal("fresh native trusted-device completion did not deliver usable original custody", err, "field", invalid.Field)
		}
		t.Fatal("fresh native trusted-device completion did not deliver usable original custody", err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, result.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("native remembered-device result was not an accepted session", err)
	}
	binding, err := current.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	device, err := current.Session.TrustedDeviceAuthentication().Bindings()
	if err != nil || device.CommandID != request.CommandID || device.ContinuationID != identity.CommandID(request.ContinuationID) || binding.Authentication.Kind != session.AuthenticationTrustedDevice || binding.Authentication.Proof.Method != "password" || binding.Authentication.Proof.Assurance != auth.AssuranceSingleFactor || binding.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || current.Session.MFAAuthentication() != (session.MFAAuthentication{}) {
		t.Fatal("remembered device replaced the original single-factor password with fresh MFA assurance")
	}
	if result.Session.Cookie.Name == "" || result.Session.Cookie.Value != "" || !result.Session.Cookie.Secure || !result.Session.Cookie.HttpOnly || result.Session.DeliveryValidUntil.IsZero() || result.Session.DeliveryValidUntil.After(device.ValidUntil) {
		t.Fatal("native session delivery lost original-browser policy or bounded original completion deadline")
	}
}

func requireReferenceDeviceUseLogout(t *testing.T, ctx context.Context, features reference.FeatureSet, result reference.MFATrustedDeviceUseResult) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, result.Session.Token)
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	request := session.SignOutRequest{TenantID: otpTenant, CommandID: commandID, CorrelationID: string(commandID), Transport: session.CredentialCookie, Credential: credential}
	if denied, err := sessions.SignOut(ctx, request, session.CSRFToken{}); err == nil || denied.SignedOut {
		t.Fatal("remembered-device session signed out without its CSRF proof")
	}
	if signedOut, err := sessions.SignOut(ctx, request, result.CSRFToken); err != nil || !signedOut.SignedOut || signedOut.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("ordinary current browser signout rejected the remembered-device session", err)
	}
	if current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential}); err != nil || current.Authenticated {
		t.Fatal("signed-out remembered-device session still authenticates", err)
	}
}

func requireReferenceDeviceUseRedacted(t *testing.T, result reference.MFATrustedDeviceUseResult) {
	t.Helper()
	if result.Session.Token != (session.Token{}) || !reflect.DeepEqual(result.Session.Cookie, http.Cookie{}) || result.CSRFToken != (session.CSRFToken{}) || result.TrustedDevice != (mfa.TrustedDeviceCredential{}) {
		t.Fatal("retry, denial or ambiguous completion disclosed original credentials")
	}
}

func referenceDeviceUseRecovery(request reference.MFATrustedDeviceUseRequest) identity.RecoveryQuery {
	return identity.RecoveryQuery{TenantID: request.TenantID, CommandID: request.CommandID, AnonymousFlowID: string(request.PreAuthID), ActorID: identity.ActorID(request.Caller.Request.Subject.ID), ActorKind: request.Caller.Request.Subject.Kind, OperationID: "identity.mfa.trusted-device-use"}
}

func referenceDeviceUseRestart(t *testing.T, ctx context.Context, p *referenceTrustedDeviceUseFixture) reference.MFATrustedDeviceUseService {
	t.Helper()
	graph, err := reference.ComposeStores(*p.configuration, p.dependencies)
	if err != nil {
		t.Fatal("fresh native device-use graph unavailable", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := graph.Close(bounded); err != nil {
			t.Error("fresh native device-use graph cleanup failed", err)
		}
	})
	providers, err := reference.ComposeProviders(graph)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(graph, providers, p.worker)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(graph, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("fresh native graph rejected installed original migration histories", err)
	}
	service, err := features.PasswordTrustedDeviceUse()
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func (p *referenceTrustedDeviceUseFixture) proveRevoke(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, client *http.Client, base, origin string, factor mfa.FactorID, secret []byte, result reference.MFATrustedDeviceUseResult, device session.Token) {
	t.Helper()
	owner, err := result.Session.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	csrfWire, err := result.CSRFToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := result.Session.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	proof := p.revocation.stepUp(t, ctx, stores, features, client, base, origin, factor, secret, bearer, csrfWire, owner)
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	revoker, err := features.MFATrustedDeviceRevocation()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := revoker.TrustedDeviceRevoke(ctx, mfa.TrustedDeviceRevokeRequest{TenantID: otpTenant, CommandID: command, FactorProof: proof.Proof, Session: bearerauth.NewBearerCredential(bearer), CSRFToken: csrf, Caller: referenceTrustedDeviceRevokeCaller(owner.UserID, "identity.mfa.trusted-device-revoke"), Origin: origin, Network: "127.0.0.1"})
	requireReferenceTrustedDeviceRevokeResult(t, revoked, err, command, 1, 1)
	request := referenceDeviceUsePasswordPrimary(t, ctx, client, base, origin, device)
	before := referenceDeviceUseState(t, ctx, stores, request.ContinuationID, factor)
	use, err := features.PasswordTrustedDeviceUse()
	if err != nil {
		t.Fatal(err)
	}
	denied, err := use.TrustedDeviceUse(ctx, request)
	if err == nil || denied.Outcome == identity.CommitOutcomeCommitted || referenceDeviceUseState(t, ctx, stores, request.ContinuationID, factor) != before {
		t.Fatal("actually revoked device completed a fresh native password continuation")
	}
	requireReferenceDeviceUseRedacted(t, denied)
}
