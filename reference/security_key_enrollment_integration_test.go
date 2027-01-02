//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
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
// consumed proof are durable. A genuine registration then confirms the key
// under the client's verify command; its retry is metadata and a changed
// response under the same command is a conflict.
func TestReferenceSecurityKeyRegisterOptionsHTTPS(t *testing.T) {
	p := &referenceSecurityKeyEnrollmentFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, securityKeyEnrollment: p}, true)
	if !p.proven {
		t.Fatal("security-key register-options journey was not reached")
	}
}

// A confirmed key and a second, pending registration export through the
// MFA factors profile as exactly two security-key rows with empty labels.
func TestReferencePostgresSecurityKeyFactorsPrivacyExport(t *testing.T) {
	p := &referenceSecurityKeyEnrollmentFixture{export: &referenceMFAFactorsPrivacyExportFixture{rows: 2}}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, securityKeyEnrollment: p}, true)
	if !p.proven || !p.export.completed {
		t.Fatal("the security-key factors export journey was not reached")
	}
}

type referenceSecurityKeyEnrollmentFixture struct {
	proven bool
	// export, when selected, starts a second registration after the
	// confirmation, leaving a retained pending enrollment beside the
	// confirmed key, and exports both through the MFA factors profile.
	export *referenceMFAFactorsPrivacyExportFixture
}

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
		HTTP:     &reference.HTTPSecurityKeyEnrollmentConfiguration{Origin: identityhttp.Origin(origin), RateNamespace: "reference-security-key-options-http", RateKey: [32]byte{192}, VerifyRateNamespace: "reference-security-key-verify-http", VerifyRateKey: [32]byte{193}},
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

func (p *referenceSecurityKeyEnrollmentFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, client *http.Client, base, origin string, user identity.UserID, cookies []*http.Cookie, csrfWire string) {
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
	claims := func() int64 {
		return rows(`SELECT (SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=$1 AND actor_id=$2 AND route_id=$3)+(SELECT count(*) FROM identity.identity_command_id_claims WHERE tenant_id=$1 AND purpose=$3)`, otpTenant, string(user), referenceSecurityKeyOptionsAction)
	}
	status, denied := request(strings.Repeat("A", 43), "reference-security-key-options-denied")
	if status != http.StatusForbidden || denied.Error != "denied" || len(denied.Options) != 0 || pending() != 0 || consumed() != 0 {
		t.Fatal("wrong synchronizer response", status, denied.Error, denied.CommitOutcome)
	}
	// The refused request reserves nothing: no request-key mapping and no
	// command claim, so the key cannot later replay a refusal.
	if claims() != 0 {
		t.Fatal("a refused options request wrote a request-key or command claim row")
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
	if pending() != 1 || consumed() != 1 || claims() != 2 {
		t.Fatal("fresh options did not durably create one pending key from one proof use and one command")
	}
	status, replay := request(csrfWire, "reference-security-key-options")
	if status != http.StatusOK || !replay.Replayed || replay.CommandID != fresh.CommandID || replay.FactorID != fresh.FactorID || len(replay.Options) != 0 {
		t.Fatal("retry redelivered options or changed the original command", status, replay.Replayed)
	}
	if pending() != 1 || consumed() != 1 {
		t.Fatal("retry created a second pending key or spent another proof")
	}
	var tracked uint64
	if p.export != nil {
		// A second registration begun before the first confirms stays a
		// retained pending enrollment beside the confirmed key. The
		// register-options and confirmation writers each advance the tracked
		// lifecycle position.
		second, err := verifier.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{TenantID: otpTenant, Session: auth.NewBearerCredential(sessionCookie.Value), Password: candidate, Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: referenceSecurityKeyOptionsAction, Audience: "reference-security-key-enrollment"}, Caller: caller, Network: "127.0.0.1", Device: "reference-security-key-device"}, CSRFToken: csrf})
		if err != nil || second.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("the second registration's verification failed", err)
		}
		// The baseline follows the password proof, which is tracked too, so
		// the rise below is the register-options writer's own.
		tracked = p.export.lifecyclePosition(t, ctx, f, user)
		first := body
		body, _ = json.Marshal(map[string]any{"proofID": second.Proof.Proof.ID})
		if status, out := request(csrfWire, "reference-security-key-options-second"); status != http.StatusOK || out.FactorID == "" || out.FactorID == fresh.FactorID || pending() != 2 {
			t.Fatal("the second registration did not leave a pending enrollment", status, out.Error, pending())
		}
		body = first
		if advanced := p.export.lifecyclePosition(t, ctx, f, user); advanced <= tracked {
			t.Fatal("the second registration options did not advance the tracked lifecycle position", tracked, advanced)
		} else {
			tracked = advanced
		}
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registration := referenceSecurityKeyRegistration(t, signer, []byte("reference-security-key"), creation.PublicKey.Challenge, host.Hostname(), origin)
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	verify := func(csrfToken string, response []byte) (int, map[string]json.RawMessage) {
		payload, _ := json.Marshal(map[string]any{"commandID": command, "ceremonyID": fresh.CommandID, "response": json.RawMessage(response)})
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/mfa/security-key-register-verify", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrfToken)
		r.AddCookie(sessionCookie)
		response2, err := client.Do(r)
		if err != nil {
			t.Fatal("register-verify transport unavailable", err)
		}
		defer response2.Body.Close()
		if response2.Header.Get("Set-Cookie") != "" || response2.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("register-verify leaked a session or a cacheable response")
		}
		var out map[string]json.RawMessage
		if err := json.NewDecoder(io.LimitReader(response2.Body, 16384)).Decode(&out); err != nil {
			t.Fatal("register-verify response malformed", response2.StatusCode)
		}
		return response2.StatusCode, out
	}
	confirmed := func() (int64, int64) {
		var factors, active int64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2),(SELECT active_factors FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2)`, otpTenant, string(user)).Scan(&factors, &active); err != nil {
			t.Fatal(err)
		}
		return factors, active
	}
	if status, out := verify(strings.Repeat("A", 43), registration); status != http.StatusForbidden || string(out["error"]) != `"denied"` {
		t.Fatal("wrong synchronizer verify response", status, string(out["error"]))
	}
	if factors, active := confirmed(); factors != 0 || active != 0 {
		t.Fatal("wrong synchronizer confirmed a factor")
	}
	status, activated := verify(csrfWire, registration)
	if status != http.StatusOK || string(activated["activated"]) != "true" || string(activated["replayed"]) != "false" || string(activated["commandID"]) != `"`+string(command)+`"` || string(activated["factorID"]) != `"`+fresh.FactorID+`"` {
		t.Fatal("genuine registration not confirmed under the client's command", status, string(activated["error"]))
	}
	if factors, active := confirmed(); factors != 1 || active != 1 {
		t.Fatal("verify did not make the key the first active factor", factors, active)
	}
	if p.export != nil {
		if advanced := p.export.lifecyclePosition(t, ctx, f, user); advanced <= tracked {
			t.Fatal("the confirmation did not advance the tracked lifecycle position", tracked, advanced)
		}
	}
	status, replayed := verify(csrfWire, registration)
	if status != http.StatusOK || string(replayed["activated"]) != "false" || string(replayed["replayed"]) != "true" || string(replayed["commandID"]) != `"`+string(command)+`"` {
		t.Fatal("verify retry was not metadata only", status, string(replayed["error"]))
	}
	changed := referenceSecurityKeyRegistration(t, signer, []byte("reference-security-key-2"), creation.PublicKey.Challenge, host.Hostname(), origin)
	if status, out := verify(csrfWire, changed); status != http.StatusConflict || string(out["commitOutcome"]) != `"conflict"` {
		t.Fatal("a changed response under the committed command was not a conflict", status, string(out["error"]))
	}
	if factors, active := confirmed(); factors != 1 || active != 1 {
		t.Fatal("retries changed the confirmed factor", factors, active)
	}
	if p.export != nil {
		sessions, err := features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		rows := p.export.prove(t, ctx, f, features, c, organizationHumanFromSession(t, ctx, sessions, cookies, csrfWire))
		keys := 0
		for _, row := range rows {
			if row.Kind == "security-key" && row.Label == "" {
				keys++
			}
		}
		if keys != 2 {
			t.Fatal("the confirmed key and the pending enrollment were not both exported", rows)
		}
	}
	p.proven = true
}

// referenceSecurityKeyRegistration is a genuine none-attestation ES256
// security-key registration with UV, credProtect and a non-resident key,
// signed by key over the delivered challenge for rpID and origin.
func referenceSecurityKeyRegistration(t *testing.T, key *ecdsa.PrivateKey, id []byte, challenge, rpID, origin string) []byte {
	t.Helper()
	head := func(major byte, n int) []byte {
		if n < 24 {
			return []byte{major<<5 | byte(n)}
		}
		if n < 256 {
			return []byte{major<<5 | 24, byte(n)}
		}
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	}
	text := func(s string) []byte { return append(head(3, len(s)), s...) }
	raw := func(b []byte) []byte { return append(head(2, len(b)), b...) }
	cose := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21}
	cose = append(cose, raw(key.X.FillBytes(make([]byte, 32)))...)
	cose = append(cose, 0x22)
	cose = append(cose, raw(key.Y.FillBytes(make([]byte, 32)))...)
	rp := sha256.Sum256([]byte(rpID))
	auth := append(append([]byte{}, rp[:]...), 0x45|0xc0)
	auth = binary.BigEndian.AppendUint32(auth, 0)
	auth = append(auth, make([]byte, 16)...)
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(id)))
	auth = append(auth, id...)
	auth = append(auth, cose...)
	auth = append(auth, 0xa1)
	auth = append(auth, text("credProtect")...)
	auth = append(auth, 0x03)
	att := []byte{0xa3}
	att = append(att, text("fmt")...)
	att = append(att, text("none")...)
	att = append(att, text("attStmt")...)
	att = append(att, 0xa0)
	att = append(att, text("authData")...)
	att = append(att, raw(auth)...)
	client, err := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": origin, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire, err := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key",
		"response":               map[string]string{"clientDataJSON": b64(client), "attestationObject": b64(att)},
		"clientExtensionResults": map[string]any{"credProps": map[string]bool{"rk": false}}})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}
