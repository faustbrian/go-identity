//go:build integration

package reference_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP, not a security boundary in this test.
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
	"github.com/jackc/pgx/v5"
)

// enrollReferenceOAuthMFATOTP enrolls and activates TOTP for the signed-in
// password user over the public HTTPS routes, exactly as a browser would:
// password re-verification, POST /v1/mfa/enable, the reveal-once
// /v1/mfa/totp-uri and enrollment confirmation through /v1/mfa/totp-verify.
// It returns the active factor and its secret.
func enrollReferenceOAuthMFATOTP(t *testing.T, ctx context.Context, features reference.FeatureSet, d reference.ReferenceDependencies, counterSchema string, client *http.Client, base, origin string, user identity.UserID, cookies []*http.Cookie, csrfWire string) (mfa.FactorID, []byte) {
	t.Helper()
	// This enrollment's own identity.mfa.enable charge: the count rises by
	// exactly one across it, so the check is scoped to this subject's command
	// rather than any enrollment in the tenant.
	enableCharges := func() int {
		t.Helper()
		var n int
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{counterSchema}.Sanitize()+`.counter_charges WHERE tenant_id=$1 AND operation='identity.mfa.enable'`, otpTenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	chargesBefore := enableCharges()
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string, body any, headers map[string]string, out any) int {
		t.Helper()
		wire, _ := json.Marshal(body)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, strings.NewReader(string(wire)))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		request.Header.Set("X-CSRF-Token", csrfWire)
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		request.AddCookie(cookies[0])
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("enrollment transport unavailable", path)
		}
		defer response.Body.Close()
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Set-Cookie") != "" {
			t.Fatal("enrollment response escaped its delivery policy", path)
		}
		if json.NewDecoder(io.LimitReader(response.Body, 32769)).Decode(out) != nil {
			t.Fatal("enrollment response malformed", path, response.StatusCode)
		}
		return response.StatusCode
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: "identity.password.verify", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	verifier, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Destroy()
	proof, err := verifier.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{TenantID: otpTenant, Session: auth.NewBearerCredential(cookies[0].Value), Password: candidate, Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.mfa.enable", Audience: "reference-mfa-enable"}, Caller: caller, Network: "127.0.0.1", Device: "reference-oauth-mfa-enrollment"}, CSRFToken: csrf})
	if err != nil || proof.Outcome != identity.CommitOutcomeCommitted {
		t.Fatalf("password re-verification for enrollment failed: outcome=%d error=%T", proof.Outcome, err)
	}
	var enabled struct {
		Enabled       bool
		CommitOutcome string
		EnrollmentID  mfa.EnrollmentID
		RecoveryCodes []string
		Error         string
	}
	status := post("/v1/mfa/enable", map[string]any{"proofID": proof.Proof.Proof.ID}, map[string]string{"Idempotency-Key": "reference-oauth-mfa-enable"}, &enabled)
	clear(enabled.RecoveryCodes)
	if status != http.StatusOK || !enabled.Enabled || enabled.CommitOutcome != "committed" || enabled.EnrollmentID == "" {
		t.Fatal("HTTPS TOTP enable failed", status, enabled.Error)
	}
	uriCommand, _ := identity.NewCommandID()
	var revealed struct {
		Disclosed bool
		URI       string
	}
	if status := post("/v1/mfa/totp-uri", map[string]any{"commandID": uriCommand, "enrollmentID": enabled.EnrollmentID}, nil, &revealed); status != http.StatusOK || !revealed.Disclosed {
		t.Fatal("HTTPS TOTP provisioning URI failed", status)
	}
	parsed, err := url.Parse(revealed.URI)
	if err != nil {
		t.Fatal("provisioning URI malformed")
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(parsed.Query().Get("secret"))
	if err != nil || len(secret) == 0 {
		t.Fatal("provisioning URI secret malformed")
	}
	// Confirm with the previous step, which the one-step skew admits, so the
	// signin's current-step code is not a replay of the confirmation's.
	// The verifier compares against database time, so the step comes from it
	// too; the local clock could sit across a 30s boundary from it.
	var now time.Time
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	var step [8]byte
	binary.BigEndian.PutUint64(step[:], uint64(now.Unix()/30-1))
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(step[:])
	digest := mac.Sum(nil)
	at := digest[len(digest)-1] & 15
	code := fmt.Sprintf("%06d", (binary.BigEndian.Uint32(digest[at:at+4])&0x7fffffff)%1000000)
	confirmCommand, _ := identity.NewCommandID()
	var activated struct {
		Activated     bool
		CommitOutcome string
		Error         string
	}
	if status := post("/v1/mfa/totp-verify", map[string]any{"commandID": confirmCommand, "factorID": enabled.EnrollmentID, "code": code}, map[string]string{"X-MFA-Variant": "enrollment"}, &activated); status != http.StatusOK || !activated.Activated || activated.CommitOutcome != "committed" {
		t.Fatal("HTTPS TOTP enrollment confirmation failed", status, activated.Error)
	}
	if after := enableCharges(); after != chargesBefore+1 {
		t.Fatal("this enrollment did not charge identity.mfa.enable exactly once against the durable counters", chargesBefore, after)
	}
	return mfa.FactorID(enabled.EnrollmentID), secret
}
