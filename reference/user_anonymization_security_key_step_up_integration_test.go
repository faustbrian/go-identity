//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// TestReferencePostgresUserAnonymizationSecurityKeyStepUpApplied runs the
// MFA completion journey with a TOTP target that holds a security-key
// step-up proof: the composed step-up's sweep erases the proof's signed
// record and the target's anonymization reaches Applied.
func TestReferencePostgresUserAnonymizationSecurityKeyStepUpApplied(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, regeneration: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, anonymizeMFAMaterialCleanup: true,
		anonymizeMFACompletion: true, securityKeys: true, anonymizeSecurityKeyStepUp: "composed",
	}, true)
}

// TestReferencePostgresUserAnonymizationRetainedSecurityKeyStepUpApplied is
// the same journey after the step-up is deselected: the completion graph
// retains its history and erases the target's proof through the standalone
// eraser, and the anonymization still reaches Applied.
func TestReferencePostgresUserAnonymizationRetainedSecurityKeyStepUpApplied(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, regeneration: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, anonymizeMFAMaterialCleanup: true,
		anonymizeMFACompletion: true, securityKeys: true, anonymizeSecurityKeyStepUp: "retained",
	}, true)
}

const referenceAnonymizationSecurityKeyAudience = "reference-anonymization-security-key"

// The anonymization graph serves on an IP origin, which WebAuthn refuses as
// a relying party, so its step-up uses its own relying party and origin,
// and the target calls it natively, as the graph's passkeys do.
const (
	referenceAnonymizationSecurityKeyRP     = "example.com"
	referenceAnonymizationSecurityKeyOrigin = "https://login.example.com"
)

// configureReferenceAnonymizationSecurityKeyStepUp selects the security-key
// step-up for the archive action, so the anonymization target can hold a
// genuine proof.
func configureReferenceAnonymizationSecurityKeyStepUp(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.SecurityKeys == nil || c.PasswordVerification == nil {
		t.Fatal("the anonymization step-up needs security keys and password verification")
	}
	selectReferenceSecurityKeyStepUp(t, c, &url.URL{Scheme: "https", Host: referenceAnonymizationSecurityKeyRP}, referenceAnonymizationSecurityKeyOrigin,
		[]proofauth.Purpose{proofauth.Purpose(organization.Archive)}, referenceAnonymizationSecurityKeyAudience)
	// The target takes its proof through the native step-up, so the graph
	// selects no step-up routes.
	c.HTTPMFASecurityKeyStepUp = nil
}

// retainReferenceSecurityKeyStepUp deselects the step-up and its routes,
// retains the history, and carries its verification keys to the eraser.
func retainReferenceSecurityKeyStepUp(c reference.StoreConfiguration) reference.StoreConfiguration {
	keys := *c.SecurityKeys
	keys.RetainedStepUp = &reference.SecurityKeyStepUpRetention{VerificationKeys: c.SecurityKeys.StepUp.Native.VerificationKeys}
	keys.StepUp = nil
	c.SecurityKeys, c.HTTPMFASecurityKeyStepUp, c.RetainSecurityKeyStepUpHistory = &keys, nil, true
	return c
}

// referenceAnonymizationSecurityKey is the target's confirmed key and the
// signer behind it.
type referenceAnonymizationSecurityKey struct {
	signer     *ecdsa.PrivateKey
	credential []byte
}

// seedReferenceAnonymizationSecurityKey confirms a key for the target under
// the step-up's relying party.
func seedReferenceAnonymizationSecurityKey(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) referenceAnonymizationSecurityKey {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return referenceAnonymizationSecurityKey{signer: signer, credential: seedReferenceConfirmedSecurityKeyWith(t, ctx, f, user, referenceAnonymizationSecurityKeyRP, referenceAnonymizationSecurityKeyOrigin, referenceSecurityKeyCOSE(signer))}
}

// proveReferenceAnonymizationSecurityKeyStepUpProof takes one archive
// step-up proof with the target's confirmed key through the native step-up
// on its TOTP-completed session. It returns the proof ID.
func proveReferenceAnonymizationSecurityKeyStepUpProof(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, target organizationTestHuman, confirmed referenceAnonymizationSecurityKey) string {
	t.Helper()
	owner, err := features.MFASecurityKeyStepUp()
	if err != nil {
		t.Fatal("selected native security-key step-up unavailable", err)
	}
	origin := referenceAnonymizationSecurityKeyOrigin
	signer, credential := confirmed.signer, confirmed.credential
	if signer == nil || len(credential) == 0 {
		t.Fatal("the target holds no confirmed security key")
	}
	csrf, err := session.ParseCSRFToken(target.csrf)
	if err != nil || len(target.cookies) != 1 {
		t.Fatal("the target's original session inputs are unavailable")
	}
	caller := func(operation string) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
			Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(target.user)},
			Action: authorization.Action(operation), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(target.user)},
			Environment: authorization.Environment{Time: time.Now().UTC()},
		}}
	}
	key, err := identity.NewIdempotencyKey([]byte("anonymization-security-key-options"))
	if err != nil {
		t.Fatal(err)
	}
	const org = "anonymization-security-key-organization"
	options, err := owner.StepUpOptions(ctx, mfa.SecurityKeyStepUpOptionsRequest{
		TenantID: otpTenant, IdempotencyKey: key, Session: bearer.NewBearerCredential(target.cookies[0].Value), CSRFToken: csrf,
		Purpose: proofauth.Purpose(organization.Archive), OrganizationID: org, Caller: caller("identity.mfa.security-key-step-up-options"), Origin: origin, Network: "127.0.0.1",
	})
	if err != nil || options.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the target's native step-up options were refused", err)
	}
	var wire []byte
	if err := options.Options.TransferJSON(ctx, func(_ context.Context, b []byte) error { wire = bytes.Clone(b); return nil }); err != nil {
		t.Fatal("the target's step-up options did not transfer", err)
	}
	var delivered struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			AllowCredentials []struct {
				ID string `json:"id"`
			} `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if json.Unmarshal(wire, &delivered) != nil || len(delivered.PublicKey.AllowCredentials) != 1 || delivered.PublicKey.AllowCredentials[0].ID != base64.RawURLEncoding.EncodeToString(credential) {
		t.Fatal("the target's step-up options did not bind its confirmed key")
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	assertion := referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(target.user), delivered.PublicKey.Challenge, origin, referenceAnonymizationSecurityKeyRP, 1000)
	verified, err := owner.StepUpVerify(ctx, mfa.SecurityKeyStepUpVerifyRequest{
		TenantID: otpTenant, CommandID: command, OptionsCommandID: options.CommandID, Response: assertion,
		Session: bearer.NewBearerCredential(target.cookies[0].Value), CSRFToken: csrf, Purpose: proofauth.Purpose(organization.Archive), OrganizationID: org,
		Caller: caller("identity.mfa.security-key-step-up-verify"), Origin: origin, Network: "127.0.0.1",
	})
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted || verified.StepUpProof.Bindings().Proof.ID != proofauth.ProofID(command) {
		t.Fatal("the target's native step-up verify issued no proof", err)
	}
	var held bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT record IS NOT NULL FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1 AND user_id=$2`, string(command), string(target.user)).Scan(&held); err != nil || !held {
		t.Fatal("the target holds no signed step-up proof", err)
	}
	return string(command)
}
