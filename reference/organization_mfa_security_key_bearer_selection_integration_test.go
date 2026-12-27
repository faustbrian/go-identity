//go:build integration

package reference_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresOrganizationMFASecurityKeyBearerSelectionHTTPS(t *testing.T) {
	// A user with a confirmed security key signs in to the same store
	// recomposed as a bearer graph. The native security-key completion issues
	// a CSRF-free bearer session, which selects an organization over HTTPS
	// until a factor generation change ends it.
	p := &referenceSecurityKeyAssertionFixture{bearerOrganization: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, securityKeyAssertion: p}, true)
	if !p.proven {
		t.Fatal("the bearer security-key organization selection was not reached")
	}
}

func proveReferenceOrganizationMFASecurityKeyBearerSelection(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, config reference.ReferenceConfig, origin string, user identity.UserID, signer *ecdsa.PrivateKey, credential []byte) {
	t.Helper()
	if c.SecurityKeys == nil || c.SecurityKeys.Completion == nil || c.Organization == nil || !c.Organization.ActiveSelection {
		t.Fatal("the security-key bearer journey requires the password/security-key graph with active organization selection")
	}
	host, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	features, primary := referenceBearerPasswordPrimary(t, ctx, c, deps, workerConfigs, origin, "registered@example.invalid", "reference-mfa-security-key-bearer")
	caller := primary.caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.mfa-continuation", ID: authorization.ResourceID(primary.challenge.ID)}
	assertion, err := features.MFASecurityKeyAssertion()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-mfa-security-key-bearer-options"))
	if err != nil {
		t.Fatal(err)
	}
	optionsCaller := caller.Clone()
	optionsCaller.Request.Action = "identity.mfa.security-key-assert-options"
	options, err := assertion.AssertOptions(ctx, mfa.SecurityKeyAssertOptionsRequest{TenantID: otpTenant, IdempotencyKey: key, ContinuationID: mfa.ContinuationID(primary.challenge.ID), Proof: primary.challenge.Proof, PreAuthID: primary.flow, Cookie: primary.cookie, Caller: optionsCaller, Origin: origin, Callback: primary.callback, Network: "127.0.0.1", Device: primary.device})
	if err != nil || options.Outcome != identity.CommitOutcomeCommitted || options.Replayed {
		t.Fatal("bearer security-key assertion options", err, options.Outcome)
	}
	var wire []byte
	if err := options.Options.TransferJSON(ctx, func(_ context.Context, b []byte) error { wire = append([]byte(nil), b...); return nil }); err != nil {
		t.Fatal(err)
	}
	var delivered struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if json.Unmarshal(wire, &delivered) != nil || delivered.PublicKey.Challenge == "" {
		t.Fatal("bearer security-key options carried no challenge")
	}
	completion, err := features.MFASecurityKeyCompletion()
	if err != nil {
		t.Fatal(err)
	}
	verifyCaller := caller.Clone()
	verifyCaller.Request.Action = "identity.mfa.security-key-assert-verify"
	command, _ := identity.NewCommandID()
	completed, err := completion.AssertVerify(ctx, mfa.SecurityKeyAssertVerifyRequest{TenantID: otpTenant, CommandID: command, ContinuationID: mfa.ContinuationID(primary.challenge.ID), CeremonyID: string(options.CommandID), ExpectedVersion: 1,
		Response: referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(user), delivered.PublicKey.Challenge, origin, host.Hostname(), 2),
		Proof:    primary.challenge.Proof, PreAuthID: primary.flow, Cookie: primary.cookie, Caller: verifyCaller, Origin: origin, Callback: primary.callback, Network: "127.0.0.1", Device: primary.device})
	if err != nil || completed.Outcome != identity.CommitOutcomeCommitted || completed.Session.Token == (session.Token{}) || completed.CSRFToken != (session.CSRFToken{}) || completed.Session.Session.CSRFState() != (session.CSRFState{}) {
		t.Fatal("native bearer password/security-key completion did not issue a CSRF-free session", err)
	}
	if method, err := completed.Session.Session.MFAAuthentication().Bindings(); err != nil || method.Method != "security-key" {
		t.Fatal("the bearer session did not record its security-key completion", err)
	}
	bearer, err := completed.Session.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	proveReferenceBearerOrganizationSelectionHTTPS(t, ctx, f, features, deps, config, origin, user, bearer, "security-key")
}
