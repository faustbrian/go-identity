//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/reference"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestReferencePostgresFirstPasswordHTTPS(t *testing.T) {
	for _, selected := range []bool{false, true} {
		name := "unselected"
		if selected {
			name = "selected"
		}
		t.Run(name, func(t *testing.T) {
			var screens *atomic.Int32
			fixture := &referenceFirstPasswordSourceFixture{
				afterSigninHTTP: func(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, source referenceFirstPasswordSource, client *http.Client, base string) {
					if !selected {
						response, _ := invokeReferenceFirstPasswordHTTPS(t, ctx, client, base, source.bearer, "unselected-first-password", nil, map[string]string{})
						if response.StatusCode != http.StatusNotFound {
							t.Fatal("unselected first-password operation was reachable", response.StatusCode)
						}
						firstPasswordAssertMaterial(t, ctx, f, source.user, false)
						return
					}
					proveReferenceFirstPasswordHTTPS(t, ctx, f, features, workers, messages, source, client, base, screens)
				},
			}
			if selected {
				fixture.configure = func(t *testing.T, c *reference.StoreConfiguration, _ *reference.ReferenceDependencies) {
					screens = configureReferenceFirstPassword(t, c)
					c.HTTPFirstPassword = &reference.HTTPFirstPasswordConfiguration{RateNamespace: "reference-first-password-http", RateKey: [32]byte{0x76}}
				}
			}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, firstPasswordSource: fixture}, false, true, false, false, true, false)
			if !fixture.proven {
				t.Fatal("HTTPS proof did not reach the genuine original Email OTP source")
			}
		})
	}
}

func proveReferenceFirstPasswordHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, source referenceFirstPasswordSource, client *http.Client, base string, screens *atomic.Int32) {
	t.Helper()
	owner, err := features.FirstPassword()
	if err != nil || owner == nil || screens == nil {
		t.Fatal("selected first-password native owner unavailable", err)
	}
	originalSession := firstPasswordOriginalSessionSnapshot(t, ctx, f, source)
	destination, err := otp.NewDestinationInput("passwordless-new@example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	sendKey, err := identity.NewIdempotencyKey([]byte("reference-http-first-password-step-up"))
	if err != nil {
		t.Fatal(err)
	}
	sent, err := owner.Send(ctx, otp.SendRequest{TenantID: otpTenant, UserID: source.user, Caller: source.caller, Flow: source.flow, Channel: otp.ChannelEmail, Destination: destination, Purpose: otp.PurposeStepUp, TargetID: "password", IdempotencyKey: sendKey, Network: "127.0.0.1", Device: "reference-first-password"})
	if err != nil || sent.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native original-source step-up was not committed", err, sent.Outcome)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("native worker did not deliver original first-password step-up", err)
	}
	var code string
	select {
	case code = <-messages:
	case <-ctx.Done():
		t.Fatal("native sender did not receive original first-password code")
	}
	const candidate = "synthetic-http-first-password"
	const requestKey = "reference-http-first-password-set"
	body := map[string]string{"sendCommandID": string(sent.CommandID), "code": code, "newPassword": candidate}
	originalAttempt := firstPasswordKeyedAttempt(t, ctx, f, sent.CommandID)
	response, denied := invokeReferenceFirstPasswordHTTPS(t, ctx, client, base, "", requestKey, &http.Cookie{Name: "__Host-identity_session", Value: source.bearer}, body)
	if response.StatusCode != http.StatusBadRequest || denied.Set || denied.CommandID != "" || screens.Load() != 0 || firstPasswordKeyedAttempt(t, ctx, f, sent.CommandID) != originalAttempt {
		t.Fatal("cookie-only first-password submission reached native password/OTP work", response.StatusCode)
	}
	firstPasswordAssertMaterial(t, ctx, f, source.user, false)
	foreignBearer := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x77}, 32))
	response, denied = invokeReferenceFirstPasswordHTTPS(t, ctx, client, base, foreignBearer, requestKey, &http.Cookie{Name: "__Host-identity_session", Value: source.bearer}, body)
	if response.StatusCode != http.StatusUnauthorized || denied.Set || denied.CommandID != "" || screens.Load() != 0 || firstPasswordKeyedAttempt(t, ctx, f, sent.CommandID) != originalAttempt {
		t.Fatal("foreign bearer fell back to the original source cookie", response.StatusCode)
	}
	firstPasswordAssertMaterial(t, ctx, f, source.user, false)
	response, out := invokeReferenceFirstPasswordHTTPS(t, ctx, client, base, source.bearer, requestKey, nil, body)
	if response.StatusCode != http.StatusOK || !out.Set || out.CommitOutcome != "committed" || out.CredentialVersion != 1 || out.Error != "" {
		t.Fatal("canonical HTTPS first-password request did not commit initial material", response.StatusCode, out.CommitOutcome)
	}
	if _, err := identity.ParseCommandID(string(out.CommandID)); err != nil {
		t.Fatal("HTTPS response omitted original native command")
	}
	firstPasswordAssertMaterial(t, ctx, f, source.user, true)
	attempt := firstPasswordKeyedAttempt(t, ctx, f, sent.CommandID)
	verifier := firstPasswordKeyedVerifier(t, ctx, f, source.user, true)
	if attempt.used != 1 || attempt.failed != 0 || attempt.state != "finalized" || screens.Load() != 1 || firstPasswordOriginalSessionSnapshot(t, ctx, f, source) != originalSession {
		t.Fatal("HTTPS first-password changed original OTP accounting, screening or source session")
	}
	response, replay := invokeReferenceFirstPasswordHTTPS(t, ctx, client, base, source.bearer, requestKey, nil, body)
	if response.StatusCode != http.StatusOK || replay != out || screens.Load() != 1 || firstPasswordKeyedAttempt(t, ctx, f, sent.CommandID) != attempt || firstPasswordKeyedVerifier(t, ctx, f, source.user, true) != verifier || firstPasswordOriginalSessionSnapshot(t, ctx, f, source) != originalSession {
		t.Fatal("same-key HTTPS retry repeated native work or changed original result/source", response.StatusCode)
	}
	secret, err := primitive.NewSecret([]byte(candidate))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	firstPasswordProvePasswordSignin(t, ctx, f, features, firstPasswordNativeEvaluation(t, f), source.user, secret)
}

func invokeReferenceFirstPasswordHTTPS(t *testing.T, ctx context.Context, client *http.Client, base, bearer, key string, cookie *http.Cookie, body map[string]string) (*http.Response, passwordhttp.FirstPasswordResponse) {
	t.Helper()
	wire, err := json.Marshal(body)
	if err != nil {
		t.Fatal("cannot serialize first-password request")
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/password/set", bytes.NewReader(wire))
	if err != nil {
		t.Fatal("cannot construct first-password HTTPS request")
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", key)
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	response, err := client.Do(r)
	if err != nil {
		t.Fatal("first-password HTTPS request failed")
	}
	payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || len(payload) > 16384 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("first-password response lost bounded HTTPS or changed cookie custody")
	}
	for _, secret := range []string{bearer, body["code"], body["newPassword"]} {
		if secret != "" && bytes.Contains(payload, []byte(secret)) {
			t.Fatal("first-password response disclosed original secret custody")
		}
	}
	var out passwordhttp.FirstPasswordResponse
	if response.StatusCode != http.StatusNotFound && json.Unmarshal(payload, &out) != nil {
		t.Fatal("first-password response is not bounded typed metadata")
	}
	return response, out
}
