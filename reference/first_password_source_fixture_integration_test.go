//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	authcode "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

// The account is created by the native signup-new magic-link transaction before
// this fixture runs. Its magic-link session is never used as OTP authority.
type referenceFirstPasswordSourceFixture struct {
	configure       func(*testing.T, *reference.StoreConfiguration, *reference.ReferenceDependencies)
	afterSignin     func(*testing.T, context.Context, liveStores, reference.FeatureSet, reference.WorkerSet, <-chan string, referenceFirstPasswordSource)
	afterSigninHTTP func(*testing.T, context.Context, liveStores, reference.FeatureSet, reference.WorkerSet, <-chan string, referenceFirstPasswordSource, *http.Client, string)
	proven          bool
}

// This private in-process handoff retains the original native OTP issuance and
// bearer. It must not be serialized, logged, or reconstructed from metadata.
type referenceFirstPasswordSource struct {
	user       identity.UserID
	identifier identity.IdentifierID
	session    session.Session
	result     otp.SigninResult
	bearer     string
	flow       otp.SendFlow
	caller     authorization.DecisionContext
}

func TestReferencePostgresFirstPasswordOriginalEmailOTPSource(t *testing.T) {
	fixture := &referenceFirstPasswordSourceFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, firstPasswordSource: fixture,
	}, false, true, false, false, true, false)
	if !fixture.proven {
		t.Fatal("original passwordless account and native email OTP source were not exercised")
	}
}

func (fixture *referenceFirstPasswordSourceFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	const address = "passwordless-new@example.invalid"
	if fixture == nil || fixture.proven || f.config.HTTPEmailSignin == nil || f.config.OTP == nil || f.config.OTP.Signin == nil || f.config.PasswordSignin == nil {
		t.Fatal("first-password source requires the selected genuine signup-new and OTP graph")
	}
	var source referenceFirstPasswordSource
	if err := f.pool.Raw().QueryRow(ctx, `SELECT i.user_id,i.identifier_id
FROM identity.identifiers i JOIN identity.users u USING(tenant_id,user_id)
WHERE i.tenant_id=$1 AND i.kind='email' AND i.canonical_value=$2 AND i.verified AND u.status='active'`, otpTenant, address).Scan(&source.user, &source.identifier); err != nil || source.user == "" || source.identifier == "" {
		t.Fatal("native magic-link signup did not create the intended verified active account", err)
	}
	repository, err := passwordpg.NewRepository(f.pool, f.config.PasswordSignin.Native.Repository)
	if err != nil {
		t.Fatal("native password repository unavailable", err)
	}
	absent := func() {
		t.Helper()
		if _, err := repository.ReadPasswordCredential(ctx, password.CredentialKey{TenantID: otpTenant, SubjectID: source.user}); !errors.Is(err, password.ErrCredentialAbsent) {
			t.Fatal("genuine magic-link account already has password material or cannot establish its absence")
		}
		var material, references int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2 AND kind=1)`, otpTenant, string(source.user)).Scan(&material, &references); err != nil || material != 0 || references != 0 {
			t.Fatal("genuine no-password account retained credential material or a password reference", err)
		}
	}
	absent()

	invoke := func(path string, body any, cookies []*http.Cookie, key string) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal("cannot serialize first-password source request")
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal("cannot construct first-password source request")
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("first-password source HTTPS request failed")
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("first-password source response lost bounded verified HTTPS custody")
		}
		return response, payload
	}
	r, payload := invoke("/v1/session/preauth-issue", map[string]bool{"remember": false}, nil, "")
	var preauth sessionhttp.PreAuthResponse
	if r.StatusCode != http.StatusOK || json.Unmarshal(payload, &preauth) != nil || !preauth.Issued || preauth.FlowID == "" {
		t.Fatal("genuine original OTP preauth browser was not issued", r.StatusCode)
	}
	browser := r.Cookies()
	var flowBearer string
	for _, cookie := range browser {
		if cookie.Name == "__Host-identity_flow" {
			if flowBearer != "" {
				t.Fatal("ambiguous original OTP preauth possession")
			}
			flowBearer = cookie.Value
		}
	}
	if flowBearer == "" {
		t.Fatal("original OTP preauth possession missing")
	}
	flow, err := otp.NewPreAuthSendFlow(preauth.FlowID, auth.NewBearerCredential(flowBearer))
	if err != nil {
		t.Fatal("original OTP preauth possession malformed")
	}
	r, payload = invoke("/v1/otp/send", map[string]any{"flowID": preauth.FlowID, "email": address}, browser, "first-password-original-email-otp-send")
	var sent otphttp.SendResponse
	if r.StatusCode != http.StatusAccepted || json.Unmarshal(payload, &sent) != nil || !sent.Accepted || sent.CommitOutcome != "committed" || sent.CommandID == "" || len(r.Cookies()) != 0 || bytes.Contains(payload, []byte(address)) {
		t.Fatal("genuine verified-email OTP send was not accepted safely", r.StatusCode)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("genuine encrypted OTP delivery failed", err)
	}
	var delivered string
	select {
	case delivered = <-messages:
	case <-ctx.Done():
		t.Fatal("actual sender never received the original OTP code")
	}
	if len(delivered) != 6 || strings.Trim(delivered, "0123456789") != "" {
		t.Fatal("original source delivery was not the selected email OTP")
	}
	code, err := authcode.NewOneTimeCode(delivered)
	if err != nil {
		t.Fatal("actual delivered OTP code could not be submitted")
	}
	caller := authorization.DecisionContext{PolicyRevision: f.config.HTTPEmailSignin.PolicyRevision, Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(f.config.HTTPEmailSignin.ActorID)},
		Action: "identity.otp.signin", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.otp.signin"},
	}}
	owner, err := features.OTPSignin()
	if err != nil {
		t.Fatal("native consuming OTP signin owner unavailable", err)
	}
	result, err := owner.Signin(ctx, otp.SigninRequest{TenantID: otpTenant, Caller: caller, Flow: flow, SendCommandID: sent.CommandID, Code: code})
	if err != nil || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || result.Issuance.Replayed || result.SessionID == "" {
		t.Fatal("genuine original email OTP did not commit a native session", err)
	}
	binding, bindingErr := result.Issuance.Session.Bindings()
	provenance, provenanceErr := result.Issuance.Session.OTPAuthentication().Bindings()
	if bindingErr != nil || provenanceErr != nil || binding.TenantID != otpTenant || binding.UserID != source.user || binding.SessionID != result.SessionID || binding.Authentication.Kind != session.AuthenticationOTP || provenance.SendCommandID != sent.CommandID || provenance.IdentifierID != source.identifier || provenance.IdentifierKind != identity.IdentifierEmail {
		t.Fatal("source session did not retain the actual original email OTP authority")
	}
	// Consume the fresh native result's reveal-once token, never the earlier
	// magic-link cookie or a token reconstructed from historical metadata.
	source.bearer, err = result.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal("original native OTP issuance withheld fresh bearer custody")
	}
	if _, err := result.Issuance.Token.Reveal(); err == nil {
		t.Fatal("native OTP source bearer was revealed twice")
	}
	token, err := session.ParseToken(source.bearer)
	if err != nil {
		t.Fatal("original native OTP bearer is malformed")
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal("original native OTP bearer credential is unavailable")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("native session reader unavailable", err)
	}
	read, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated {
		t.Fatal("native reader denied the actual original OTP bearer", err)
	}
	currentOTP, currentOTPErr := read.Session.OTPAuthentication().Bindings()
	if !sameReferenceFirstPasswordSourceSession(read.Session, result.Issuance.Session) || currentOTPErr != nil || currentOTP != provenance {
		t.Fatal("original OTP bearer resolved a different session or provenance")
	}
	absent()
	source.session, source.result = result.Issuance.Session, result
	source.flow, err = otp.NewSessionSendFlow(binding.SessionID, auth.NewBearerCredential(source.bearer))
	if err != nil {
		t.Fatal("cannot retain original native OTP source possession")
	}
	source.caller = authorization.DecisionContext{PolicyRevision: f.config.HTTPEmailSignin.PolicyRevision, Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(source.user)},
		Action: "identity.password.set", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(source.user)},
	}}
	fixture.proven = true
	if fixture.afterSignin != nil {
		fixture.afterSignin(t, ctx, f, features, workers, messages, source)
	}
	if fixture.afterSigninHTTP != nil {
		fixture.afterSigninHTTP(t, ctx, f, features, workers, messages, source, client, base)
	}
}

// PostgreSQL's native timestamp scan retains time.Local, while the session
// record codec stores UTC. Compare these two fields by their full instants;
// every other scalar, authority, remember, CSRF and OTP field stays exact.
func sameReferenceFirstPasswordSourceSession(actual, issued session.Session) bool {
	a, aErr := actual.Bindings()
	i, iErr := issued.Bindings()
	if aErr != nil || iErr != nil || !a.IssuedAt.Equal(i.IssuedAt) || !a.LastActivityAt.Equal(i.LastActivityAt) {
		return false
	}
	aa, aaErr := a.Authority.Bindings()
	ia, iaErr := i.Authority.Bindings()
	if aaErr != nil || iaErr != nil || aa != ia {
		return false
	}
	ar, arErr := a.Remember.Bindings()
	ir, irErr := i.Remember.Bindings()
	if arErr != nil || irErr != nil || ar != ir {
		return false
	}
	ac, acErr := actual.CSRFState().Bindings()
	ic, icErr := issued.CSRFState().Bindings()
	if acErr != nil || icErr != nil || ac != ic {
		return false
	}
	a.Authority, a.Remember = i.Authority, i.Remember
	a.IssuedAt, a.LastActivityAt = i.IssuedAt, i.LastActivityAt
	return a == i
}
