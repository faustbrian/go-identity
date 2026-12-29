//go:build integration

package reference_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	proofauth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
)

// TestReferencePostgresSecurityKeyDisableHTTPS disables MFA over the
// account's only security key through the composed HTTPS routes, beside
// TOTP disable: a disable-purpose step-up bound to the key, then a
// one-target disable from the security-key session. Before that, the graph
// refuses to initialize before the disable cutover and while the
// disable_target CHECK is only NOT VALID.
func TestReferencePostgresSecurityKeyDisableHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{disable: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, mfaEnrollment: true, activeStepUp: true, disable: true, factorRemoval: true, securityKeyAssertion: p}, true)
	if !p.disableProven || !p.disableReadinessProven {
		t.Fatal("the security-key disable journey was not reached", p.disableProven, p.disableReadinessProven)
	}
}

// TestReferencePostgresSecurityKeyOnlyDisableAllHTTPS runs an all-target
// disable on a graph with security keys and no TOTP disable: the disable
// route is security-key only.
func TestReferencePostgresSecurityKeyOnlyDisableAllHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{disable: true, disableAll: true, disableKeysOnly: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, factorRemoval: true, securityKeyAssertion: p}, true)
	if !p.disableProven || !p.disableReadinessProven {
		t.Fatal("the security-key-only disable journey was not reached", p.disableProven, p.disableReadinessProven)
	}
}

// configureReferenceSecurityKeyDisable selects disable-purpose step-up
// proofs, the disable owner, the step-up HTTP arm for identity.mfa.disable
// and the disable route's security-key disable, on the retained removal
// history the disable history extends. Beside TOTP disable the route
// borrows the graph's TOTP disable owner; with keysOnly the route is
// security-key only.
func configureReferenceSecurityKeyDisable(t *testing.T, c *reference.StoreConfiguration, origin string, keysOnly bool) {
	t.Helper()
	if c.SecurityKeys == nil || !keysOnly && (c.MFAEnrollment == nil || c.MFAEnrollment.ActiveStepUp == nil || c.MFAEnrollment.Disable == nil || c.HTTPMFAEnrollment == nil) {
		t.Fatal("security-key disable needs security keys, and beside TOTP disable the TOTP step-up, disable and MFA enrollment HTTP")
	}
	host, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	audience, namespace, key := "reference-security-key-disable", "reference-security-key-disable-http", [32]byte{208}
	if !keysOnly {
		audience, namespace, key = c.MFAEnrollment.ActiveStepUp.Audience, c.HTTPMFAEnrollment.RateNamespace, c.HTTPMFAEnrollment.RateKey
	}
	selectReferenceSecurityKeyStepUp(t, c, host, origin, nil, audience)
	c.SecurityKeys.StepUp.Native.Disable = true
	c.HTTPMFASecurityKeyStepUp.Purposes = []proofauth.Purpose{mfa.SecurityKeyDisablePurpose}
	c.SecurityKeys.Disable = &reference.SecurityKeyDisableConfiguration{MaximumAge: 2 * time.Minute, PrimaryMaximumAge: 5 * time.Minute}
	c.RetainSecurityKeyRemovalHistory = true
	c.HTTPMFADisable = &reference.HTTPMFADisableConfiguration{TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, RateNamespace: namespace, RateKey: key, SecurityKeyDisable: true}
}

// proveReferenceSecurityKeyDisableReadiness runs after the native
// security-key history is installed and before Initialize. With the effect
// purpose CHECK back at its pre-cutover state (the factor-update-only
// canonical CHECK beside its *_v2 replacement), and then with the
// disable_target CHECK only NOT VALID, the graph refuses to initialize;
// once both are restored initialization may proceed.
func proveReferenceSecurityKeyDisableReadiness(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, p *referenceSecurityKeyAssertionFixture) {
	t.Helper()
	exec := func(sql string) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	var definition string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT pg_catalog.pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint WHERE conrelid='identity_mfa.security_key_factor_update_effects'::regclass AND conname='security_key_factor_update_effects_disable_target' AND convalidated`).Scan(&definition); err != nil {
		t.Fatal("the installed disable_target CHECK is not validated", err)
	}
	exec(`ALTER TABLE identity_mfa.security_key_factor_update_effects RENAME CONSTRAINT security_key_factor_update_effects_purpose_check TO security_key_factor_update_effects_purpose_v2;
ALTER TABLE identity_mfa.security_key_factor_update_effects ADD CONSTRAINT security_key_factor_update_effects_purpose_check CHECK(purpose='identity.mfa.factor-update')`)
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("the security-key disable initialized before the cutover")
	}
	exec(`ALTER TABLE identity_mfa.security_key_factor_update_effects DROP CONSTRAINT security_key_factor_update_effects_purpose_check;
ALTER TABLE identity_mfa.security_key_factor_update_effects RENAME CONSTRAINT security_key_factor_update_effects_purpose_v2 TO security_key_factor_update_effects_purpose_check`)
	exec(`ALTER TABLE identity_mfa.security_key_factor_update_effects DROP CONSTRAINT security_key_factor_update_effects_disable_target, ADD CONSTRAINT security_key_factor_update_effects_disable_target ` + definition + ` NOT VALID`)
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("the security-key disable initialized with a NOT VALID disable_target CHECK")
	}
	exec(`ALTER TABLE identity_mfa.security_key_factor_update_effects VALIDATE CONSTRAINT security_key_factor_update_effects_disable_target`)
	p.disableReadinessProven = true
}

// proveReferenceSecurityKeyDisable disables MFA over the account's only
// security key from its own security-key session over HTTPS, naming the key
// or, with all, every factor.
func proveReferenceSecurityKeyDisable(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base, origin string, user identity.UserID, issued []*http.Cookie, csrf string, signer *ecdsa.PrivateKey, credential []byte, all bool) {
	t.Helper()
	post := referenceSecurityKeySessionPost(t, ctx, client, base, issued, csrf)
	var factor string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&factor); err != nil {
		t.Fatal("the account has no confirmed security key", err)
	}
	// A disable-purpose step-up bound to the key, through the real arms.
	proof := referenceSecurityKeyFactorProof(t, ctx, f, post, origin, csrf, mfa.SecurityKeyDisablePurpose, factor, user, signer, credential, "security-key-disable-options", 2000)
	var authority string
	var active int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text,active_factors FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&authority, &active); err != nil || active != 1 {
		t.Fatal("the key is not the account's only active factor", active, err)
	}
	body, target := map[string]any{"target": "one", "factorID": factor, "proofID": proof}, 1
	if all {
		body, target = map[string]any{"target": "all", "proofID": proof}, 2
	}
	disable := func() (int, map[string]json.RawMessage) {
		return post("/v1/mfa/disable", map[string]string{"Idempotency-Key": "security-key-disable", "Origin": origin, "X-CSRF-Token": csrf}, body)
	}
	code, disabled := disable()
	if code != http.StatusOK || string(disabled["commitOutcome"]) != `"committed"` || string(disabled["factors"]) != `[]` {
		t.Fatal("the security-key disable did not commit over HTTPS", code, string(disabled["error"]))
	}
	var factors, enrollments, references, effects, used, liveKey, activeAfter int
	var after string
	var recovery bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND factor_id=$3),
 (SELECT count(*) FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND factor_id=$3),
 (SELECT count(*) FROM identity_mfa.factor_references WHERE tenant_id=$1 AND factor_id=$3 AND method='security-key'),
 (SELECT count(*) FROM identity_mfa.security_key_factor_update_effects WHERE tenant_id=$1 AND factor_id=$3 AND proof_id=$4 AND purpose='identity.mfa.disable' AND disable_target=$6),
 (SELECT count(*) FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$4 AND used_purpose='identity.mfa.disable'),
 (SELECT count(*) FROM webauthn.credentials WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$5 AND COALESCE(record->>'PublicKey','')<>''),
 (SELECT version::text FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2),
 (SELECT active_factors FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2),
 (SELECT recovery_identity IS NOT NULL FROM identity_mfa.security_key_factor_update_effects WHERE tenant_id=$1 AND factor_id=$3)`,
		otpTenant, string(user), factor, proof, credential, target).Scan(&factors, &enrollments, &references, &effects, &used, &liveKey, &after, &activeAfter, &recovery); err != nil {
		t.Fatal(err)
	}
	if factors != 0 || enrollments != 0 || references != 1 || effects != 1 || used != 1 || liveKey != 0 || after == authority || activeAfter != 0 || !recovery {
		t.Fatal("the disable's effects are not exact", factors, enrollments, references, effects, used, liveKey, authority, after, activeAfter, recovery)
	}
	// The disable revoked the session it ran in: a same-key retry is
	// unauthenticated and changes nothing.
	if code, out := disable(); code != http.StatusUnauthorized || len(out["factors"]) != 0 {
		t.Fatal("the disabling session survived the disable", code, string(out["error"]))
	}
}
