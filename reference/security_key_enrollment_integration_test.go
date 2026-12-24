//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
	webauthn "github.com/faustbrian/go-webauthn"
)

const referenceSecurityKeyOptionsAction = "identity.mfa.security-key-register-options"

// A genuinely signed-up and signed-in account verifies its password for the
// security-key action and receives registration options over HTTPS. The
// retry with the same key returns only metadata, and the pending key and the
// consumed proof are durable.
func TestReferenceSecurityKeyRegisterOptionsHTTPS(t *testing.T) {
	p := &referenceSecurityKeyEnrollmentFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, securityKeyEnrollment: p}, true)
	if !p.proven {
		t.Fatal("security-key register-options journey was not reached")
	}
}

type referenceSecurityKeyEnrollmentFixture struct{ proven bool }

func configureReferenceSecurityKeyEnrollment(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	if c.PasswordVerification == nil || c.SecurityKeys == nil {
		t.Fatal("security-key enrollment requires real verification and security-key selection")
	}
	host, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	c.PasswordVerification.Native.Targets = append(c.PasswordVerification.Native.Targets, passwordpg.ReauthenticationTarget{Purpose: "identity.password.verify", Action: referenceSecurityKeyOptionsAction, Audience: "reference-security-key-enrollment"})
	requestKeys, err := kernel.NewRequestKeyConfig("reference-security-key-enrollment", [32]byte{190}, c.OTP.RequestKeys.Policy)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{191}, 32))
	if err != nil {
		t.Fatal(err)
	}
	counters := c.PasswordSignup.Counters
	commands := *counters.CommandCounters
	commands.Policy, commands.Keys = c.Velocity.Native.Policy, c.Velocity.Native.Keys
	admitted, err := commands.Policy.Admit(referenceSecurityKeyOptionsAction)
	if err != nil {
		t.Fatal(err)
	}
	counters.PolicyVersion, counters.CommandCounters, counters.EnforceLockouts = admitted.PolicyVersion, &commands, true
	native := mfapg.SecurityKeyEnrollmentConfig{
		ConfigurationID: "reference-security-key-enrollment-v1", PolicyID: "reference-security-key-enrollment", PolicyVersion: 1,
		MaximumDuration: 3 * time.Second, TTL: 5 * time.Minute, Coordinator: c.PasswordSignin.Native.Coordinator, RequestKeys: requestKeys,
		Protocol:            webauthn.Config{TenantID: otpTenant, RelyingParty: webauthn.RelyingParty{ID: host.Hostname(), Name: "Example", Origins: []string{origin}, Version: 1}, ChallengeKey: challenge, MaximumDuration: 3 * time.Second},
		ActiveEnvelopeKeyID: "issue-envelope",
		Risk:                risk.ProtectedProviderAdmissionCustodyConfig{ConfigurationID: "reference-security-key-enrollment-v1", Keys: c.OTP.RiskKeys},
		Counters:            counters,
	}
	c.SecurityKeys.Enrollment = &reference.SecurityKeyEnrollmentConfiguration{
		Native: native, Primary: passwordpg.MFAEnablePrimaryConfig{Audience: "reference-security-key-enrollment", MaximumAge: 2 * time.Minute, PrimaryFreshFor: 5 * time.Minute},
		CSRFKeys: c.PasswordVerification.CSRFKeys,
		HTTP:     &reference.HTTPSecurityKeyEnrollmentConfiguration{Origin: identityhttp.Origin(origin), RateNamespace: "reference-security-key-options-http", RateKey: [32]byte{192}},
	}
}

type referenceSecurityKeyOptionsResponse struct {
	CommitOutcome string             `json:"commitOutcome"`
	CommandID     identity.CommandID `json:"commandID"`
	FactorID      string             `json:"factorID"`
	ExpiresAt     time.Time          `json:"expiresAt"`
	Replayed      bool               `json:"replayed"`
	Options       json.RawMessage    `json:"options"`
	Error         string             `json:"error"`
}

func (p *referenceSecurityKeyEnrollmentFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, client *http.Client, base, origin string, user identity.UserID, cookies []*http.Cookie, csrfWire string) {
	t.Helper()
	if len(cookies) != 1 {
		t.Fatal("genuine signed-in session cookie unavailable", len(cookies))
	}
	sessionCookie := cookies[0]
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Destroy()
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: "identity.password.verify", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	proof, err := verifier.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{TenantID: otpTenant, Session: auth.NewBearerCredential(sessionCookie.Value), Password: candidate, Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: referenceSecurityKeyOptionsAction, Audience: "reference-security-key-enrollment"}, Caller: caller, Network: "127.0.0.1", Device: "reference-security-key-device"}, CSRFToken: csrf})
	if err != nil || proof.Outcome != identity.CommitOutcomeCommitted {
		t.Fatalf("security-key action verification failed: outcome=%d error=%T", proof.Outcome, err)
	}
	body, _ := json.Marshal(map[string]any{"proofID": proof.Proof.Proof.ID})
	request := func(csrfToken, key string) (int, referenceSecurityKeyOptionsResponse) {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/mfa/security-key-register-options", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrfToken)
		r.Header.Set("Idempotency-Key", key)
		r.AddCookie(sessionCookie)
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("register-options transport unavailable", err)
		}
		defer response.Body.Close()
		if response.Header.Get("Set-Cookie") != "" || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("register-options leaked a session or a cacheable response")
		}
		var out referenceSecurityKeyOptionsResponse
		if err := json.NewDecoder(io.LimitReader(response.Body, 300000)).Decode(&out); err != nil {
			t.Fatal("register-options response malformed", response.StatusCode)
		}
		return response.StatusCode, out
	}
	rows := func(query string, args ...any) int64 {
		var n int64
		if err := f.pool.Raw().QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	pending := func() int64 {
		return rows(`SELECT count(*) FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user))
	}
	consumed := func() int64 {
		return rows(`SELECT count(*) FROM identity_password.reauthentication_records WHERE proof_id=$1 AND consumed_command_id IS NOT NULL`, string(proof.Proof.Proof.ID))
	}
	// A wrong original synchronizer is the owner's definite refusal: nothing
	// is created and the proof stays unspent.
	status, denied := request(strings.Repeat("A", 43), "reference-security-key-options-denied")
	if status != http.StatusForbidden || denied.Error != "denied" || len(denied.Options) != 0 || pending() != 0 || consumed() != 0 {
		t.Fatal("wrong synchronizer response", status, denied.Error, denied.CommitOutcome)
	}
	status, fresh := request(csrfWire, "reference-security-key-options")
	if status != http.StatusOK || fresh.CommitOutcome != "committed" || fresh.Replayed || fresh.FactorID == "" || fresh.ExpiresAt.IsZero() || len(fresh.Options) == 0 {
		t.Fatal("fresh register-options not delivered", status, fresh.Error, fresh.CommitOutcome)
	}
	var creation struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID string `json:"id"`
			} `json:"rp"`
			AuthenticatorSelection struct {
				UserVerification string `json:"userVerification"`
			} `json:"authenticatorSelection"`
		} `json:"publicKey"`
	}
	host, _ := url.Parse(origin)
	if json.Unmarshal(fresh.Options, &creation) != nil || creation.PublicKey.Challenge == "" || creation.PublicKey.RP.ID != host.Hostname() || creation.PublicKey.AuthenticatorSelection.UserVerification != "required" {
		t.Fatal("register-options are not bound creation options")
	}
	if pending() != 1 || consumed() != 1 {
		t.Fatal("fresh options did not durably create one pending key from one proof use")
	}
	status, replay := request(csrfWire, "reference-security-key-options")
	if status != http.StatusOK || !replay.Replayed || replay.CommandID != fresh.CommandID || replay.FactorID != fresh.FactorID || len(replay.Options) != 0 {
		t.Fatal("retry redelivered options or changed the original command", status, replay.Replayed)
	}
	if pending() != 1 || consumed() != 1 {
		t.Fatal("retry created a second pending key or spent another proof")
	}
	p.proven = true
}
