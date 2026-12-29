//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	proofauth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// TestReferencePostgresSecurityKeyRemovalHTTPS removes the account's only
// security key through the composed HTTPS routes: a factor-management
// step-up bound to the key, then factor-update Remove with the email
// recovery path kept. Before that, the graph refuses to initialize while
// a step-up target CHECK is only NOT VALID.
func TestReferencePostgresSecurityKeyRemovalHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{removal: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, mfaEnrollment: true, activeStepUp: true, factorRemoval: true, securityKeyAssertion: p}, true)
	if !p.removalProven || !p.removalReadinessProven {
		t.Fatal("the security-key removal journey was not reached", p.removalProven, p.removalReadinessProven)
	}
}

// TestReferencePostgresSecurityKeyOnlyRemovalHTTPS runs the same removal
// on a graph with security keys and no TOTP management: the factor-update
// route is security-key only.
func TestReferencePostgresSecurityKeyOnlyRemovalHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{removal: true, removalKeysOnly: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, factorRemoval: true, securityKeyAssertion: p}, true)
	if !p.removalProven || !p.removalReadinessProven {
		t.Fatal("the security-key-only removal journey was not reached", p.removalProven, p.removalReadinessProven)
	}
}

// configureReferenceSecurityKeyRemoval selects factor-management step-up
// proofs, the removal owner with email recovery, the step-up HTTP arm for
// identity.mfa.factor-update and the factor-update route's security-key
// removal. The TOTP management owner the route borrows keeps email removal.
// With keysOnly no TOTP management is composed and the route is
// security-key only.
func configureReferenceSecurityKeyRemoval(t *testing.T, c *reference.StoreConfiguration, origin string, keysOnly bool) {
	t.Helper()
	if c.SecurityKeys == nil || !keysOnly && (c.MFAEnrollment == nil || c.MFAEnrollment.ActiveStepUp == nil || c.HTTPMFAEnrollment == nil) {
		t.Fatal("security-key removal needs security keys, and beside TOTP management the TOTP step-up and MFA enrollment HTTP")
	}
	host, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	audience, namespace, key := "reference-security-key-removal", "reference-security-key-removal-http", [32]byte{207}
	if !keysOnly {
		audience, namespace, key = c.MFAEnrollment.ActiveStepUp.Audience, c.HTTPMFAEnrollment.RateNamespace, c.HTTPMFAEnrollment.RateKey
	}
	selectReferenceSecurityKeyStepUp(t, c, host, origin, nil, audience)
	c.SecurityKeys.StepUp.Native.FactorUpdate = true
	c.HTTPMFASecurityKeyStepUp.Purposes = []proofauth.Purpose{mfa.SecurityKeyFactorUpdatePurpose}
	c.SecurityKeys.Removal = &reference.SecurityKeyRemovalConfiguration{MaximumAge: 2 * time.Minute, PrimaryMaximumAge: 5 * time.Minute, EmailRecovery: true}
	if !keysOnly {
		c.MFAEnrollment.FactorManagement = &mfapg.FactorUpdateConfig{MaximumAge: time.Minute, PrimaryMaximumAge: 2 * time.Minute, RemovalRecoveryPath: proofauth.RecoveryPathEmail}
	}
	// Security-key removal is advertised on its own; TOTP Remove is listed
	// only beside the TOTP owner that supports it.
	c.HTTPMFAFactorUpdate = &reference.HTTPMFAFactorUpdateConfiguration{TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, RateNamespace: namespace, RateKey: key, SecurityKeyRemoval: true}
	if !keysOnly {
		c.HTTPMFAFactorUpdate.Actions = []mfa.FactorUpdateAction{mfa.Remove}
	}
}

// proveReferenceSecurityKeyRemovalReadiness runs after the native
// security-key history is installed and before Initialize: with one step-up
// target CHECK only NOT VALID the graph refuses to initialize, and once it
// is validated again initialization may proceed.
func proveReferenceSecurityKeyRemovalReadiness(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, p *referenceSecurityKeyAssertionFixture) {
	t.Helper()
	var definition string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT pg_catalog.pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.security_key_factor_verifications'::regclass AND conname='security_key_factor_verifications_target_use' AND convalidated`).Scan(&definition); err != nil {
		t.Fatal("the installed target CHECK is not validated", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity_mfa.security_key_factor_verifications DROP CONSTRAINT security_key_factor_verifications_target_use, ADD CONSTRAINT security_key_factor_verifications_target_use `+definition+` NOT VALID`); err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("the security-key removal initialized with a NOT VALID target CHECK")
	}
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity_mfa.security_key_factor_verifications VALIDATE CONSTRAINT security_key_factor_verifications_target_use`); err != nil {
		t.Fatal(err)
	}
	p.removalReadinessProven = true
}

// proveReferenceSecurityKeyRemoval removes the account's only security key
// from its own security-key session over HTTPS.
func proveReferenceSecurityKeyRemoval(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base, origin string, user identity.UserID, issued []*http.Cookie, csrf string, signer *ecdsa.PrivateKey, credential []byte) {
	t.Helper()
	post := referenceSecurityKeySessionPost(t, ctx, client, base, issued, csrf)
	var factor string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&factor); err != nil {
		t.Fatal("the account has no confirmed security key", err)
	}
	// A factor-management step-up bound to the key, through the real arms.
	proof := referenceSecurityKeyFactorProof(t, ctx, f, post, origin, csrf, mfa.SecurityKeyFactorUpdatePurpose, factor, user, signer, credential, "security-key-removal-options", 2000)
	removeHeaders := map[string]string{"Origin": origin, "X-CSRF-Token": csrf}
	remove := func(key string, version uint64) (int, map[string]json.RawMessage) {
		headers := map[string]string{"Idempotency-Key": key}
		for name, value := range removeHeaders {
			headers[name] = value
		}
		return post("/v1/mfa/factor-update", headers, map[string]any{"factorID": factor, "proofID": proof, "action": "remove", "expectedVersion": version})
	}
	// A stale expected version is refused and leaves the proof unused.
	if code, out := remove("security-key-removal-stale", 1); code != http.StatusConflict || len(out["factor"]) != 0 {
		t.Fatal("a stale security-key removal was not refused", code, string(out["error"]))
	}
	var authority string
	var active int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text,active_factors FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&authority, &active); err != nil || active != 1 {
		t.Fatal("the key is not the account's only active factor", active, err)
	}
	code, removed := remove("security-key-removal", 2)
	var result struct {
		Factor struct {
			ID      string          `json:"id"`
			Method  string          `json:"method"`
			State   mfa.FactorState `json:"state"`
			Version uint64          `json:"version"`
		} `json:"factor"`
	}
	wire, _ := json.Marshal(removed)
	if code != http.StatusOK || json.Unmarshal(wire, &result) != nil || result.Factor.ID != factor || result.Factor.Method != "security-key" || result.Factor.State != mfa.FactorRevoked || result.Factor.Version != 3 {
		t.Fatal("the security-key removal did not commit over HTTPS", code, string(removed["error"]))
	}
	var factors, enrollments, references, effects, used, liveKey int
	var after string
	var activeAfter int
	var recovery bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND factor_id=$3),
 (SELECT count(*) FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND factor_id=$3),
 (SELECT count(*) FROM identity_mfa.factor_references WHERE tenant_id=$1 AND factor_id=$3 AND method='security-key'),
 (SELECT count(*) FROM identity_mfa.security_key_factor_update_effects WHERE tenant_id=$1 AND factor_id=$3 AND proof_id=$4),
 (SELECT count(*) FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$4 AND used_purpose='identity.mfa.factor-update'),
 (SELECT count(*) FROM webauthn.credentials WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$5 AND COALESCE(record->>'PublicKey','')<>''),
 (SELECT version::text FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2),
 (SELECT active_factors FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2),
 (SELECT recovery_identity IS NOT NULL FROM identity_mfa.security_key_factor_update_effects WHERE tenant_id=$1 AND factor_id=$3)`,
		otpTenant, string(user), factor, proof, credential).Scan(&factors, &enrollments, &references, &effects, &used, &liveKey, &after, &activeAfter, &recovery); err != nil {
		t.Fatal(err)
	}
	if factors != 0 || enrollments != 0 || references != 1 || effects != 1 || used != 1 || liveKey != 0 || after == authority || activeAfter != 0 || !recovery {
		t.Fatal("the removal's effects are not exact", factors, enrollments, references, effects, used, liveKey, authority, after, activeAfter, recovery)
	}
	// The removal revoked the session it ran in: a same-key retry is
	// unauthenticated and changes nothing.
	if code, out := remove("security-key-removal", 2); code != http.StatusUnauthorized || len(out["factor"]) != 0 {
		t.Fatal("the removing session survived the removal", code, string(out["error"]))
	}
}

// referenceSecurityKeySessionPost posts JSON over HTTPS with the security-key
// session's cookie and returns the status and decoded top-level fields.
func referenceSecurityKeySessionPost(t *testing.T, ctx context.Context, client *http.Client, base string, issued []*http.Cookie, csrf string) func(string, map[string]string, any) (int, map[string]json.RawMessage) {
	t.Helper()
	var sessionCookie *http.Cookie
	for _, cookie := range issued {
		if cookie.HttpOnly {
			sessionCookie = cookie
		}
	}
	if sessionCookie == nil || csrf == "" {
		t.Fatal("the security-key session has no cookie or synchronizer")
	}
	return func(path string, headers map[string]string, body any) (int, map[string]json.RawMessage) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		r.AddCookie(sessionCookie)
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out, readErr := io.ReadAll(io.LimitReader(response.Body, 300001))
		if readErr != nil || response.Body.Close() != nil || len(out) > 300000 {
			t.Fatal("security-key session response custody", path)
		}
		var decoded map[string]json.RawMessage
		_ = json.Unmarshal(out, &decoded)
		return response.StatusCode, decoded
	}
}

// referenceSecurityKeyFactorProof obtains, through the real step-up arms, a
// proof for purpose bound to the confirmed key factor, and checks the
// stored proof names that factor.
func referenceSecurityKeyFactorProof(t *testing.T, ctx context.Context, f liveStores, post func(string, map[string]string, any) (int, map[string]json.RawMessage), origin, csrf string, purpose proofauth.Purpose, factor string, user identity.UserID, signer *ecdsa.PrivateKey, credential []byte, key string, counter uint32) string {
	t.Helper()
	host, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	stepUpHeaders := map[string]string{"Origin": origin, "X-CSRF-Token": csrf, "X-MFA-Variant": "step-up"}
	optionsHeaders := map[string]string{"Idempotency-Key": key}
	for name, value := range stepUpHeaders {
		optionsHeaders[name] = value
	}
	code, options := post("/v1/mfa/security-key-assert-options", optionsHeaders, map[string]any{"purpose": string(purpose), "factorID": factor})
	var command string
	var delivered struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			AllowCredentials []struct {
				ID string `json:"id"`
			} `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if code != http.StatusOK || json.Unmarshal(options["commandID"], &command) != nil || json.Unmarshal(options["options"], &delivered) != nil || delivered.PublicKey.Challenge == "" ||
		len(delivered.PublicKey.AllowCredentials) != 1 || delivered.PublicKey.AllowCredentials[0].ID != base64.RawURLEncoding.EncodeToString(credential) {
		t.Fatal("the step-up options did not bind the confirmed key", code, string(options["error"]))
	}
	verifyCommand, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	assertion := referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(user), delivered.PublicKey.Challenge, origin, host.Hostname(), counter)
	code, verified := post("/v1/mfa/security-key-assert-verify", stepUpHeaders, map[string]any{"commandID": string(verifyCommand), "optionsCommandID": command, "response": json.RawMessage(assertion), "purpose": string(purpose), "factorID": factor})
	var proof string
	if code != http.StatusOK || json.Unmarshal(verified["proofID"], &proof) != nil || proof != string(verifyCommand) {
		t.Fatal("the step-up did not issue a proof", code, string(verified["error"]))
	}
	var target string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT target_factor_id FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1 AND organization_id IS NULL AND used_command_id IS NULL`, proof).Scan(&target); err != nil || target != factor {
		t.Fatal("the proof is not bound to the key", target, err)
	}
	return proof
}
