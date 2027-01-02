//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	httpclient "github.com/faustbrian/go-http-client/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/email"
	identityhttp "github.com/faustbrian/go-identity/http"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	magicpg "github.com/faustbrian/go-identity/magiclink/postgres"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	organization "github.com/faustbrian/go-organization"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

type referenceRegistrationPolicy struct{}

func (referenceRegistrationPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 {
		if c.Request.Subject.Kind == authorization.SubjectUser && (c.Request.Action == "identity.passkey.register-options" || c.Request.Action == "identity.passkey.update" || c.Request.Action == "identity.passkey.delete") && c.Request.Resource.Type == "identity.request-admission" && string(c.Request.Resource.ID) == string(c.Request.Action) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		if c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Resource.Type == "identity.request-admission" && string(c.Request.Resource.ID) == string(c.Request.Action) {
			switch c.Request.Action {
			case "identity.session.last-method-durable-opt-in", "identity.session.last-method-durable-clear", "identity.session.last-method-durable-withdraw", "identity.sso.enforcement.update",
				identity.DeletionRequestOperation, identity.DeletionConfirmOperation:
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
		if c.Request.Subject.Kind == authorization.SubjectServiceAccount && c.Request.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" && c.Request.Action == "identity.passkey.signin-options" {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		if c.Request.Subject.Kind == authorization.SubjectServiceAccount && c.Request.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" && (c.Request.Resource.Type == "identity.anonymous-flow" || c.Request.Resource.Type == "identity.request-admission" || c.Request.Resource.Type == "identity.preauth") {
			switch c.Request.Action {
			case "identity.passkey.register-options", "identity.passkey.register-verify", "identity.passkey.register-options.recover", "identity.passkey.register-verify.recover":
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
		if c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Resource.Type == "identity.user" && string(c.Request.Resource.ID) == string(c.Request.Subject.ID) {
			switch c.Request.Action {
			case "identity.passkey.register-options", "identity.passkey.register-verify", "identity.passkey.register-verify.recover", "identity.passkey.signin-verify", "identity.passkey.list", "identity.passkey.update", "identity.passkey.delete":
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			case session.LastLoginMethodReadAction, "identity.session.last-method-durable-opt-in", "identity.session.last-method-durable-clear", "identity.session.last-method-durable-withdraw", "identity.sso.enforcement.update":
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			case "identity.i18n.set":
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			case identity.DeletionRequestOperation, identity.DeletionConfirmOperation:
				// Self-service deletion admits only the subject itself.
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
		if c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Resource.Type == "locale_preference" && string(c.Request.Resource.ID) == string(c.Request.Subject.ID) {
			switch c.Request.Action {
			case "identity.i18n.get", "identity.i18n.set":
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectUser && (c.Request.Action == "identity.phone.send-verification" || c.Request.Action == "identity.phone.verify" || c.Request.Action == "identity.phone.verify.recover" || c.Request.Action == "identity.phone.update" || c.Request.Action == "identity.phone.update.recover") {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectServiceAccount && c.Request.Subject.ID == "AAAAAAAAAAAAAAAAAAAAAw" {
		switch c.Request.Action {
		case "identity.mfa.otp-send", "identity.mfa.otp-verify", "identity.mfa.otp-send.recover", "identity.mfa.otp-verify.recover":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		case "identity.mfa.security-key-assert-options", "identity.mfa.security-key-assert-verify", "identity.mfa.security-key-assert-options.recover", "identity.mfa.security-key-assert-verify.recover":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		case "identity.otp.check":
			// The deployment explicitly grants the selected non-consuming check.
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		case "identity.password.signup", "identity.user.create", "identity.email.verification-confirm", "identity.email.verification-signin", "identity.email.change-confirm", "identity.password.signup.recover", "identity.magic-link.request", "identity.magic-link.consume", "identity.magic-link.request.recover", "identity.magic-link.consume.recover", "identity.mfa.totp-verify", "identity.mfa.totp-verify.recover", "identity.mfa.recovery-use", "identity.mfa.recovery-use.recover":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectUser && (c.Request.Action == "identity.session.revoke-one" || c.Request.Action == "identity.session.revoke-one.recover" || c.Request.Action == "identity.session.revoke-other" || c.Request.Action == "identity.session.revoke-all" || c.Request.Action == "identity.password.verify" || c.Request.Action == "identity.password.verify.recover" || c.Request.Action == "identity.password.change" || c.Request.Action == "identity.password.change.recover") {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Resource.Type == "identity.user" && string(c.Request.Resource.ID) == string(c.Request.Subject.ID) {
		switch c.Request.Action {
		case "identity.mfa.otp-send", "identity.mfa.otp-verify":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		case "identity.mfa.trusted-device-revoke":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		case "identity.mfa.security-key-register-options", "identity.mfa.security-key-register-verify":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		case "identity.mfa.security-key-step-up-options", "identity.mfa.security-key-step-up-verify":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		case "identity.mfa.enable", "identity.mfa.totp-uri", "identity.mfa.totp-verify", "identity.mfa.recovery-regenerate", "identity.mfa.list", "identity.mfa.factor-update", "identity.mfa.disable", "identity.email.verification-send", "identity.email.change-request", "identity.email.address-remove", "identity.email.address-remove.recover", "identity.email.address-get", "identity.email.address-list", "identity.otp.send", "identity.otp.email-verify", "identity.otp.email-verify.recover", "identity.otp.email-change-request", "identity.otp.email-change-confirm", "identity.otp.email-change-confirm.recover":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectUser && (c.Request.Action == "identity.mfa.security-key-register-options" || c.Request.Action == "identity.mfa.security-key-register-verify" || c.Request.Action == "identity.mfa.security-key-step-up-options") && c.Request.Resource.Type == "identity.request-admission" && string(c.Request.Resource.ID) == string(c.Request.Action) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectUser && (c.Request.Action == "identity.mfa.enable" || c.Request.Action == "identity.mfa.factor-update" || c.Request.Action == "identity.mfa.disable" || c.Request.Action == "identity.email.verification-send" || c.Request.Action == "identity.email.change-request" || c.Request.Action == "identity.email.address-remove" || c.Request.Action == "identity.otp.send") && c.Request.Resource.Type == "identity.request-admission" && string(c.Request.Resource.ID) == string(c.Request.Action) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	if string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Action == "identity.mfa.otp-send" && c.Request.Resource.Type == "identity.request-admission" && c.Request.Resource.ID == "identity.mfa.otp-send" {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return (referenceResetPolicy{}).Decide(ctx, c)
}

func registrationRiskPolicy(t *testing.T, version uint64, screening bool, username ...bool) risk.Policy {
	t.Helper()
	p, err := risk.NewPolicy(registrationRiskPolicyConfig(version, screening, username...))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func registrationRiskPolicyConfig(version uint64, screening bool, username ...bool) risk.PolicyConfig {
	c := risk.PolicyConfig{Version: version, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity"}},
	}}
	if screening {
		c.HIBP = risk.HIBPPolicy{CacheTTL: time.Hour, Operations: []risk.Action{"identity.password.signup", "identity.password.change"}}
		if len(username) != 0 && username[0] {
			c.HIBP.Operations = append(c.HIBP.Operations, "identity.username.signup")
		}
	}
	return c
}

// Only provider IO is synthetic. The owned client derives padded SHA-1-prefix
// requests and binds results to the actual native command before hashing.
func registrationScreening(t *testing.T, policy risk.Policy, selected ...string) (func(context.Context, risk.Context, primitive.Secret) ([]risk.Signal, error), *atomic.Int32) {
	t.Helper()
	operation := "identity.password.signup"
	if len(selected) != 0 {
		operation = selected[0]
	}
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.Host != "api.pwnedpasswords.com" || !strings.HasPrefix(r.URL.Path, "/range/") || r.Header.Get("Add-Padding") != "true" || r.URL.RawQuery != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.ContentLength > 0 {
			t.Error("HIBP transport leaked candidate/custody")
			w.WriteHeader(400)
			return
		}
		_, _ = io.WriteString(w, strings.Repeat("0", 35)+":0\r\n")
	}))
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	owner, err := httpclient.New(httpclient.Config{Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := owner.Close(); err != nil {
			t.Error(err)
		}
	})
	checker, err := hibp.New(hibp.Config{UserAgent: "golib-reference/synthetic-registration", AddPadding: true, CacheEntries: 100, CacheTTL: time.Hour, ResponseBytes: 1024, MaxBreachCount: 1000000000, OutboundConcurrency: 1, Timeout: time.Second, PolicyVersion: "reference-signup-v1", MaxWaiters: 8, MaxCandidateBytes: 128, CacheBytes: 1024, DisableCache: true}, owner, clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	native := checker.(*hibp.Client)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := native.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	provider, err := hibp.NewSignalProvider(native, policy)
	if err != nil {
		t.Fatal(err)
	}
	return func(ctx context.Context, b risk.Context, candidate primitive.Secret) ([]risk.Signal, error) {
		command, err := identity.ParseCommandID(b.Attempt)
		if err != nil {
			return nil, err
		}
		signal, err := provider.Assess(ctx, hibp.CheckRequest{OperationID: operation, TenantID: identity.TenantID(b.Tenant), Action: b.Operation, Purpose: operation, SubjectScope: "password-screening", PolicyVersion: "reference-signup-v1", ReplayID: command, Candidate: candidate})
		return []risk.Signal{signal}, err
	}, &calls
}

func configureReferenceRegistration(t *testing.T, c *reference.StoreConfiguration, origin string, selected ...authorization.Service) *atomic.Int32 {
	t.Helper()
	return configureReferenceRegistrationWithField(t, c, origin, "name", selected...)
}

func configureReferenceRegistrationWithField(t *testing.T, c *reference.StoreConfiguration, origin, field string, selected ...authorization.Service) *atomic.Int32 {
	t.Helper()
	query := kernel.CommandQueryPolicy{Authorization: referenceRegistrationPolicy{}, Clock: clock.System{}, PolicyVersion: 9}
	if len(selected) > 1 {
		t.Fatal("ambiguous application authorization policy")
	}
	if len(selected) == 1 {
		query.Authorization = selected[0]
	}
	c.OTP.RequestKeys.Policy = query
	c.OTP.Signin.Coordinator.QueryPolicy = &query
	c.PasswordSignin.Native.Coordinator.QueryPolicy, c.PasswordSignin.Native.Coordinator.AdmissionPolicy = &query, &query
	n := c.PasswordReset.Native
	coordinator := n.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	schema := identity.AttributeSchema{ID: "reference-signup-fields", Version: 1, Fields: []identity.FieldPolicy{{Name: field, Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteSystem, Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1, Default: identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "registered"}}}}}
	fields, err := identity.NewAttributeProcessor(schema, query.Authorization, func(ctx context.Context, _ identity.NormalizationPolicy, value identity.AttributeScalar) (identity.AttributeScalar, error) {
		return value, ctx.Err()
	}, identity.AttributeProcessorConfig{Clock: clock.System{}, MaximumDuration: time.Second, PolicyVersion: 9, ValidateCanonicalUserID: func(ctx context.Context, user identity.UserID) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := identity.ParseSubjectID(string(user)); err != nil {
			return err
		}
		return nil
	}, ValidateValue: func(ctx context.Context, _ identity.FieldPolicy, _ identity.AttributeValue) error { return ctx.Err() }})
	if err != nil {
		t.Fatal(err)
	}
	callback := origin + "/confirm"
	verification, err := email.NewRegistrationVerificationPolicy(email.RegistrationVerificationConfig{Address: c.PasswordSignin.Native.Address, Issuer: origin, Audience: "email", MaximumLifetime: 5 * time.Minute, Redirects: []string{callback}, CurrentBindingKeyVersion: 1, RetainedBindingKeys: map[uint32][32]byte{1: {118}}})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := capability.NewHMACSHA256Signer("reference-signup", bytes.Repeat([]byte{119}, 32))
	if err != nil {
		t.Fatal(err)
	}
	verifier, _ := capability.NewHMACSHA256Verifier(bytes.Repeat([]byte{119}, 32))
	resolver, err := capability.NewKeySet([]capability.Key{{Issuer: origin, ID: "reference-signup", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	requestKeys, err := kernel.NewRequestKeyConfig("reference-signup", [32]byte{120}, query)
	if err != nil {
		t.Fatal(err)
	}
	screening := n.Screening
	screening.Policy = registrationRiskPolicy(t, 3, true)
	var calls *atomic.Int32
	screening.Collect, calls = registrationScreening(t, screening.Policy)
	digest, _ := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{121}, 32))
	c.Delivery.Templates = append(c.Delivery.Templates, delivery.Template{ID: "registration", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "{{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{origin}, MaxRenderedBytes: 4096})
	c.PasswordSignup = &reference.PasswordSignupConfiguration{
		Native: passwordpg.SignupConfig{Repository: n.Repository, Registration: password.RegistrationPolicy{Enabled: true, RequireVerifiedEmail: true, MinimumBytes: 8, MaximumBytes: 128}, ConfigurationID: "reference-signup-v1", PolicyID: "password-signup", Fields: fields, FieldSchema: schema, Address: n.Request.Address, SelectUser: func(ctx context.Context) (identity.UserID, error) {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			id, err := identity.NewSubjectID()
			return identity.UserID(id), err
		}, Session: c.OTP.Signin.Session, FlowKeys: c.PasswordSignin.Native.FlowKeys, Origins: []string{origin}, CallbackURLs: []string{callback}, RegistrationDomain: kernel.PasswordRegistrationDomainConfig{ComparisonProfile: "reference-email-v1", CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {122}}}, RequestKeys: requestKeys, IntentKey: [32]byte{123}, ActiveEnvelopeKeyID: "issue-envelope", Screening: screening, Risk: risk.AuthenticationAdmissionCustodyConfig{ConfigurationID: "reference-signup-v1", Keys: c.OTP.RiskKeys}, Coordinator: coordinator, Verification: passwordpg.SignupVerificationConfig{Policy: verification, Lifetime: time.Minute}, Delivery: passwordpg.SignupDeliveryConfig{Resolver: resolver, Endpoint: origin + "/email/confirm", TemplateID: "registration", TemplateVersion: 1, ProviderVersion: 1, Locales: []string{"en"}, ScopeKey: [32]byte{124}, Timeout: time.Second}},
		Issuer:      issuerpg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: origin, Signer: signer, Resolver: resolver, Clock: time.Now, Limits: capability.DefaultLimits()}, Audience: "email", CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {125}}, PreparationTimeout: time.Second},
		Preparation: issuerpg.IssuancePreparationConfig{Deployment: "deployment", ActiveEnvelopeKey: "signup-issuer", EnvelopeKeys: map[string][]byte{"signup-issuer": bytes.Repeat([]byte{126}, 32)}, VerificationKeys: []issuerpg.PreparationVerificationKey{{ID: "reference-signup", HMAC: bytes.Repeat([]byte{119}, 32)}}, Clock: time.Now},
		Counters:    riskpg.Config{Schema: c.Velocity.Schema, PolicyVersion: 9, EvidenceKeys: c.OTP.RiskKeys, EnvelopeKeys: map[string][]byte{"counter": bytes.Repeat([]byte{127}, 32)}, CurrentEnvelopeKey: "counter", CommandCounters: &risk.CommandCounterPolicyConfig{Policy: registrationRiskPolicy(t, 9, false), Keys: []risk.CounterDigestKey{digest}}},
		PreAuth:     &reference.PasswordPreAuthConfiguration{ActorID: "AAAAAAAAAAAAAAAAAAAAAw", Origin: origin, CallbackURL: callback, FlowKeyIndex: 0, AuditRetentionVersion: 1, FlowTTL: 5 * time.Minute, TokenSize: 32, Cookie: c.OTP.PreAuth.Cookie},
	}
	c.HTTPPasswordSignup = &reference.HTTPPasswordSignupConfiguration{ActorID: "AAAAAAAAAAAAAAAAAAAAAw", PolicyRevision: 9}
	c.PasswordSignup.Native.AuthorizationNamespace = c.PasswordSignin.Native.Profile.PolicyNamespace
	c.HTTPRegistrationVerification = &reference.HTTPRegistrationVerificationConfiguration{Origin: origin, ActorID: "AAAAAAAAAAAAAAAAAAAAAw", PolicyRevision: 9, VerificationNamespace: "reference-registration", VerificationKey: [32]byte{128}}
	c.PasswordReset, c.HTTPPasswordReset = nil, nil
	return calls
}

// Actual public HTTP orchestration and migrations create the first account;
// no user, password, factor-authority or original-flow fixture supplies it.
func TestReferenceServerNativePasswordSignup(t *testing.T) {
	t.Run("rollback", func(t *testing.T) { proveReferenceSignupGraph(t, false) })
	t.Run("competing", func(t *testing.T) { proveReferenceSignupGraph(t, true) })
}

func installReferenceOTPFactorWitnessSchema(t *testing.T, ctx context.Context, pool *database.Pool, activeVerificationInstalled bool) {
	t.Helper()
	base := mfapg.RecoveryMigrationSource{Base: mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	activation := mfapg.TOTPActivationMigrationSource{Base: mfapg.URIRevealMigrationSource{Base: base, Version: 5}, Version: 6}
	references := mfapg.FactorReferenceMigrationSource{Base: activation, Version: 13}
	factors := mfapg.OTPFactorMigrationSource{Base: references, Version: 14}
	sends := mfapg.OTPSendMigrationSource{Base: factors, Version: 15}
	verifications := mfapg.OTPFactorVerificationMigrationSource{Base: sends, Version: 17}
	history, err := (mfapg.OTPFactorManagementMigrationSource{Base: verifications, Version: 18}).Load(ctx)
	if err != nil {
		t.Fatal("load native OTP presentation metadata history", err)
	}
	// Active step-up installs v17 itself. The enrollment-only graph needs
	// both predecessors for the same independent presentation snapshot.
	suffix := history[len(history)-2:]
	if activeVerificationInstalled {
		suffix = suffix[1:]
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin native OTP witness schema migration", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, step := range suffix {
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("apply native OTP witness schema migration", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit native OTP witness schema migration", err)
	}
}

func proveReferenceSignupGraph(t *testing.T, competing bool, protected ...bool) {
	proveReferenceSignupGraphExtensions(t, competing, signupGraphExtensions{}, protected...)
}

type usernameSignupCaptchaWitness interface {
	authorizer() authorization.Service
	configure(*testing.T, *reference.StoreConfiguration) reference.PasswordSignupCaptchaConfiguration
	prove(*testing.T, context.Context, liveStores, reference.FeatureSet, reference.WorkerSet, *http.Client, string, string, <-chan string, *reference.Server)
}

type organizationCookieReadHTTPSelection interface {
	selection() reference.OrganizationCookieReadConfiguration
	authorize(authorization.Service) authorization.Service
}

type organizationPasskeyReadHTTPWitness interface {
	organizationCookieReadHTTPSelection
	prove(*testing.T, context.Context, liveStores, *http.Client, string, session.Credential, string, identity.UserID) func()
}

type organizationOAuthReadHTTPWitness interface {
	organizationCookieReadHTTPSelection
	prove(*testing.T, context.Context, liveStores, *http.Client, string, *http.Cookie, identity.UserID) func()
}

type referenceSAMLIDPBrowserConsumer func(*testing.T, context.Context, *http.Client, string, *httptest.Server,
	*reference.HTTPEnterpriseSAMLConfiguration, enterpriseProvisioned, referenceSAMLIdPFixture)

// organizationBearerSelection reports a journey that composes organizations
// for a bearer password/MFA session without the cookie organization journey.
func (e signupGraphExtensions) organizationBearerSelection() bool {
	return e.organizationMFAOTPBearer != nil || e.securityKeyAssertion != nil && e.securityKeyAssertion.bearerOrganization
}

type signupGraphExtensions struct {
	// securityKeys selects security-key MFA storage for every MFA owner.
	securityKeys bool
	// securityKeyEnrollment selects native security-key enrollment and its
	// register-options route, proved after a genuine password sign-in.
	securityKeyEnrollment *referenceSecurityKeyEnrollmentFixture
	// securityKeyAssertion selects security-key assertion options for a
	// password-MFA continuation, proved after a genuine password sign-in.
	securityKeyAssertion *referenceSecurityKeyAssertionFixture
	// mfaSelfRevoke proves self revoke-one from a password/TOTP session.
	mfaSelfRevoke                                  *referenceMFASelfRevokeFixture
	emailOTPReset                                  *referenceEmailOTPResetFixture
	socialOIDCSignup                               string
	identitytestTOTPEnrollment                     bool
	profileUpdateHTTP                              bool
	sessionFreshness                               bool
	ssoProviderDeletionOIDCCredential              bool
	ssoProviderDeletionFinalization                bool
	ssoProviderDeletionAuthorizationCacheLostReply bool

	passwordVerificationPublicLocale *referencePasswordVerificationPublicLocaleFixture
	emailChangeLocale                *referenceManagedEmailChangeLocaleWitness
	emailVerificationLocale          *bool

	firstPasswordSource                     *referenceFirstPasswordSourceFixture
	oauthFirstPassword                      *referenceOAuthFirstPasswordFixture
	localePreferenceOAuthWrite              *referenceLocalePreferenceOAuthWriteFixture
	oauthMembershipSessionAccess            bool
	oauthMemberSessionWarm                  *referenceOAuthMemberSessionWarmWitness
	ssoProviderInventoryHTTPS               bool
	ssoProviderUpdateHTTPS                  bool
	ssoDomainVerificationHTTPS              bool
	ssoProviderCredentialsHTTPS             bool
	ssoProviderCredentialsOAuth2HTTPS       bool
	ssoProviderCredentialsSAMLHTTPS         bool
	ssoProviderDeletionHTTPS                bool
	ssoProviderDeletionSCIM                 bool
	ssoProviderDeletionSCIMOrganization     bool
	ssoProviderDeletionSCIMConfigured       bool
	ssoProviderDeletionAudit                bool
	ssoProviderDeletionOrganization         bool
	ssoProviderDeletionAuthorization        bool
	ssoProviderDeletionAuthorizationCache   bool
	ssoProviderDeletionSession              bool
	ssoProviderDeletionSessionCache         bool
	ssoProviderDisableHTTPS                 string
	ssoProviderDisableSAMLDispositionHTTPS  string
	ssoProviderEnableHTTPS                  bool
	ssoProviderEnableProtocol               string
	ssoProviderRegisterOIDCHTTPS            bool
	ssoProviderRegisterOAuthHTTPS           string
	ssoProviderRegisterSAMLHTTPS            string
	trustedDeviceRevokeStepUp               bool
	anonymizeOrganizationSelectionSnapshots bool
	anonymizeSSORecoverySessions            bool
	anonymizeSessionCompletion              bool
	migrationCatalogSweep                   bool
	migrationApplyOrder                     bool
	migrationLostExclusions                 bool
	anonymizeSessionCache                   bool
	anonymizeLocalePreferences              bool
	anonymizeImpersonationReasons           bool
	anonymizeOAuth                          bool
	anonymizeOneTap                         bool
	anonymizeOAuthProxy                     bool
	anonymizeSSO                            bool
	anonymizeSSOWithoutTokens               bool
	anonymizeAPIKey                         bool
	anonymizeOAuthServer                    bool
	anonymizeRisk                           bool
	anonymizeCapability                     bool
	anonymizeCompositionAbsence             bool
	compositionLedgerWithoutAnonymization   bool
	anonymizePendingStatus                  bool
	anonymizeQueuedDelivery                 bool
	anonymizeQueuedSignupDelivery           bool
	anonymizeQueuedResetDelivery            bool
	anonymizeQueuedMagicLinkDelivery        bool
	anonymizeExpiredDelivery                bool
	// anonymizeDeliveryCompletion selects the identity/delivery completion
	// beside the expired cleaner and every flow's eraser.
	anonymizeDeliveryCompletion bool
	// anonymizeOTPCompletion selects the identity/otp completion and its
	// owner application, applied before the settlement sweep.
	anonymizeOTPCompletion bool
	// anonymizeOTPOrigins erases the anonymous phone sign-in challenge an
	// origin links to the user through the OTP completion, outside the
	// settlement sweep.
	anonymizeOTPOrigins bool
	// anonymizeOTPOriginExport exports the target's email history over the
	// OTP delivery origins before the anonymization erases them.
	anonymizeOTPOriginExport        *referenceOTPOriginEmailExportFixture
	anonymizeAbsentLocalePreference bool

	anonymizeNativeTOTPFactorErasure                bool
	anonymizeNativeTOTPProofOrigin                  bool
	anonymizeNativeTOTPEnrollmentOutput             bool
	anonymizeNativeTOTPURIOutput                    bool
	anonymizeNativeTOTPUnattachedEnrollmentRecovery bool
	anonymizeNativeTOTPStepUpOutput                 bool
	anonymizeNativeTrustedDeviceOutput              bool
	anonymizeNativeTrustedDeviceRevokeOutput        bool
	anonymizeReferenceTOTPURIOutputs                bool
	anonymizeReferenceTOTPStepUpOutputs             bool
	anonymizeReferenceTOTPAbortedEnrollmentOutputs  bool
	anonymizeReferenceTOTPUnattachedOutputs         bool
	anonymizeReferenceTrustedDeviceOutputs          bool
	anonymizeNativeTOTPReplacementOutput            referenceNativeTOTPReplacementOutputWitness
	anonymizeNativeRecoveryCodeErasure              bool
	anonymizeNativeOTPEnrollmentConfirmationOutput  bool
	anonymizeNativeOTPFactorErasure                 bool
	anonymizeNativeOTPEnrollmentOutput              bool
	anonymizeNativeOTPEnrollmentSendOutput          *referenceOTPEnrollmentSendOutputFixture
	anonymizeNativeMFAOTPInput                      bool
	anonymizeMFAOTPOriginConsumer                   *referenceMFAOTPOriginConsumerWitness
	mfaDirectOriginAttribution                      *referenceMFADirectOriginAttributionFixture
	totpPreparationAttribution                      *referenceTOTPPreparationAttributionFixture
	mfaOTPNonissuedInput                            *referenceMFAOTPNonissuedFixture
	anonymizeMFAOTPInputPages                       bool
	anonymizeNativeOTPReplacementOutput             referenceNativeOTPReplacementOutputWitness
	anonymizeNativeRecoveryRegenerationOutput       bool
	anonymizeMFAMaterialCleanup                     bool
	anonymizeGenuineMFAEstate                       *referenceGenuineMFAEstateFixture
	anonymizeMFAReplacementOutputCleanup            bool
	anonymizeMFAGeneratedOutputPages                bool
	anonymizeMFACompletion                          bool
	anonymizePasswordCompletion                     bool

	// securityKeyHistoryUpgrade adds the TOTP organization owner actions to
	// a database the security-key composition installed.
	securityKeyHistoryUpgrade bool
	// anonymizeSecurityKeyStepUp gives the MFA completion target a
	// security-key step-up proof: "composed" keeps the step-up in the
	// completion graph, "retained" deselects it and retains its history.
	anonymizeSecurityKeyStepUp string

	anonymizePasswordChangeOutputs                bool
	anonymizePasswordChangeOutputDurable          bool
	anonymizePasswordChangeInputs                 bool
	anonymizePasswordChangeInputObservation       bool
	anonymizePasswordChangeUnclaimedInput         *referencePasswordChangeUnclaimedInputFixture
	passwordChangePreparationRecovery             *referencePasswordChangePreparationRecoveryFixture
	anonymizePasswordResetCompletionOutputs       bool
	anonymizePasswordResetCompletionOutputDurable *referenceResetCompletionOutputDurableFixture
	anonymizePasswordResetRequestOutputs          bool
	anonymizePasswordResetRequestOutputDurable    *referenceResetRequestOutputDurableFixture
	anonymizePhoneResetRequestOutputDurable       *referencePhoneResetRequestOutputDurableFixture
	anonymizePhoneResetCompletionOutputs          bool
	anonymizePhoneResetCompletionOutputDurable    *referencePhoneResetCompletionOutputDurableFixture
	phoneResetDeliveryLocales                     bool
	phoneResetRequestOutputs                      *referencePhoneResetRequestOutputFixture
	anonymizeSignupOutput                         bool
	anonymizeSignupInput                          bool
	anonymizePasswordMaterial                     bool
	anonymizePasswordSigninRecords                bool
	anonymizePasswordReauthenticationRecords      bool
	anonymizePasswordMFAPrimaries                 bool
	anonymizeMFAContinuationScopes                bool
	mfaRecoveryToolkit                            bool

	magicLinkLocale           *referenceMagicLinkLocaleJourney
	magicLinkToolkit          *referenceMagicLinkToolkitFixture
	magicLinkCaptcha          *referenceMagicLinkCaptchaJourney
	organizationMagicLinkRead *referenceOrganizationMagicLinkReadFixture
	resetCaptcha              *referenceResetCaptchaJourney
	signinCaptcha             *referenceSigninCaptchaJourney
	managedSigninCaptcha      *referenceManagedSigninCaptchaJourney
	otpSigninCaptcha          *referenceOTPSigninCaptchaHTTPSJourney
	otpSendCaptcha            *referenceOTPSendCaptchaHTTPSJourney

	localePreferenceMagicLinkRead     *referenceLocalePreferenceMagicLinkReadFixture
	localePreferenceTrustedDeviceRead *referenceLocalePreferenceTrustedDeviceReadFixture

	passwordMFALatePolicy          *referencePasswordMFALatePolicy
	passwordTOTPTrustedDevice      *referencePasswordTOTPTrustedDeviceFixture
	mfaDevicePrivacyExport         *referenceMFADevicePrivacyExportFixture
	trustedDeviceUse               *referenceTrustedDeviceUseFixture
	trustedDeviceRevocation        *referenceTrustedDeviceRevokeFixture
	trustedDeviceListing           *referenceTrustedDeviceListingFixture
	enforcementAdminAdmission      bool
	enforcementActivation          bool
	enforcementCrossover           bool
	enforcementRecoveryOwnerSignin bool
	enforcementDeactivation        bool
	ssoEnforcementUpdateHTTPS      bool
	ssoBreakGlassIssueHTTPS        bool
	ssoBreakGlassConsumeReference  bool
	ssoBreakGlassConsumeHTTPS      bool
	breakGlassIssue                bool
	impersonation                  bool
	impersonationToolkit           *referenceImpersonationStartStopToolkit
	impersonationDirect            bool
	impersonationDenial            bool
	impersonationQuorum            bool
	impersonationQuorumStandalone  bool
	impersonationConfigurable      bool
	impersonationRevocation        bool
	impersonationKeyedRequest      bool
	impersonationKeyedApproval     bool
	impersonationTyped             bool
	passwordSigninLocalization     bool
	passwordSignupLocalization     bool
	emailSigninLocalization        *referenceEmailOTPSigninLocalizationFixture
	magicLinkErrorLocale           *referenceMagicLinkErrorLocaleFixture
	magicLinkExpiry                *referenceMagicLinkExpiryFixture
	magicLinkPolicyRefusal         *referenceMagicLinkPolicyRefusalFixture
	magicLinkEnumeration           *referenceMagicLinkEnumerationFixture
	emailOTPSendDelivery           *referenceEmailOTPSendDeliveryFixture
	operationHooks                 *referenceOperationHooksFixture
	methodLastLogin                *referenceLastLoginFixture
	deliveryReceipt                *referenceDeliveryReceiptProof
	scimManagedUsersDeactivation   bool
	oauthProxyPreview              bool
	oauthProxyPreviewConsumer      func(*testing.T, context.Context, *referenceOAuthProxyPreviewProof, reference.StoreConfiguration, reference.FeatureSet, *httptest.Server, string, identity.UserID)
	socialOIDCUnlinkConsumer       func(*testing.T, context.Context, reference.StoreConfiguration, reference.ReferenceDependencies, []deliverypg.WorkerConfig, reference.FeatureSet, identity.UserID)
	oauthProxyProviderAuthority    bool
	oauthProxyRetirement           bool
	oauthProxyMaintenance          bool

	oauthConfidentialOIDCPairwise      bool
	oauthPairwiseAccountSelection      bool
	oauthPairwiseSelectedFreshZero     bool
	oauthPairwiseSelectedAge           *referencePairwiseSelectedAgeFixture
	oauthConfidentialOIDCProfile       bool
	oauthConfidentialOIDCConsentReads  bool
	oauthConfidentialOIDCClientReads   bool
	oauthOIDCAuthenticatedPublicClient bool
	oauthServerDiscovery               bool
	oauthResourceAccess                *referenceOAuthResourceAccessWitness
	oauthOIDCClientCreate              *referenceOIDCClientCreateWitness
	oauthOIDCClientUpdate              *referenceOIDCClientUpdateWitness
	oauthPublicPairwiseUpdate          *referencePublicPairwiseUpdateWitness
	oauthOIDCClientDelete              *referenceOIDCClientDeleteWitness
	oauthOIDCClientRotateSecret        bool
	oauthDynamicRegistration           *referenceDynamicRegistrationWitness
	oauthConfidentialOIDCConsentDelete bool
	oauthConfidentialOIDCConsentUpdate bool
	oauthPublicOIDC                    bool
	oauthAuthorizationPrelogin         *referenceAuthorizationPreloginFixture
	oauthPublicOIDCEmail               bool
	oauthPublicOIDCProfile             bool
	oauthPublicOIDCLogout              bool
	oauthPublicOIDCSilent              bool
	oauthPublicOIDCFresh               bool
	oauthPublicOIDCAccountSelection    bool
	oauthPublicOIDCSelectedFreshZero   bool
	oauthPublicOIDCSelectedPositiveAge bool
	oauthSelectedAgeWait               *referenceOIDCSelectedAgeWaitFixture

	directoryGroupTargetedPreview bool

	scimFinalization                 *referenceSCIMFinalizationJourney
	scimStandalonePatchWriterRollout bool

	scimManagedTokenRevokeCookie bool
	sessionRefreshValkey         bool

	scimManagedConnectionReconcile           bool
	scimConnectionService                    bool
	scimGroupWithdrawal                      bool
	scimGroupRepair                          bool
	scimManagedConnectionReconcileToolkit    *referenceSCIMManagedConnectionReconcileToolkit
	scimManagedConnectionReconcileAcceptance string

	scimBulk                              bool
	scimBulkUserAddresses                 *referenceSCIMBulkUserAddressesWitness
	scimBulkUserEmployment                *referenceSCIMBulkUserEmploymentWitness
	scimManagedRead                       bool
	scimManagedCreate                     bool
	scimManagedTokenRevoke                bool
	scimManagedMappingUpdate              bool
	scimManagedConnectionDelete           bool
	scimManagedRotation                   bool
	scimManagedUsersList                  bool
	scimManagedUsersGet                   bool
	scimManagedUsersCreate                bool
	scimManagedUsersDelete                bool
	scimManagedUsersPatch                 bool
	scimManagedUsersReplace               bool
	scimManagedUsersSearch                bool
	scimPhoneNumbers                      *referenceSCIMPhoneNumbersWitness
	scimEmployment                        *referenceSCIMEmploymentWitness
	scimManagedGroupsRead                 bool
	scimManagedGroupBulk                  bool
	scimManagedBulkUserDelete             bool
	scimManagedBulkUserCreate             bool
	scimManagedBulkUserReplace            bool
	scimManagedBulkUserPatch              bool
	scimManagedGroupsSearch               bool
	scimManagedRootSearch                 bool
	scimManagedDiscovery                  bool
	scimManagedGroupsCreate               bool
	scimManagedGroupsReplace              bool
	scimManagedGroupsPatch                bool
	scimManagedGroupsDelete               bool
	directorySync                         bool
	directorySyncStandalone               bool
	directorySyncSCIMStart                bool
	directoryGroupApply                   bool
	directoryGroupPreview                 bool
	directoryGroupRoleApply               bool
	directoryUserApply                    bool
	directoryUserPreview                  bool
	directoryMixedApply                   bool
	directorySourcePassAdvance            bool
	directorySourcePassRetainedWithdrawal bool
	directoryMixedRecovery                referenceDirectoryMixedRecovery
	sessionCache                          *referenceSessionCacheProof
	sessionCacheMembership                bool
	sessionEnrichment                     *referenceSessionEnrichmentProof
	sessionLastLoginMethod                *referenceLastLoginMethodProof
	sessionDurableLastLogin               bool
	sessionDurableLastLoginHTTP           bool
	passwordTOTPLastLogin                 *passwordTOTPLastLoginFixture
	localePreferences                     bool
	localePreferencesHTTP                 bool
	localePreferenceDeletion              *referenceLocalePreferenceDeletionFixture
	emailLifecycleDeletion                *referenceEmailLifecycleDeletionFixture
	localePreferenceReadOnly              *referenceLocalePreferenceReadOnlyFixture
	localePreferenceOTPWrite              *referenceLocalePreferenceOTPWriteFixture
	localePasskeyWrite                    *referencePasskeyLocaleWriteFixture
	localePasswordTOTPWrite               *referencePasswordTOTPLocaleWriteFixture
	localeMagicLinkWrite                  *referenceMagicLinkLocaleWriteFixture
	passwordChangeLocalization            *referencePasswordChangeLocalizationFixture
	passwordChangeRevokeOther             *referencePasswordChangeRevokeOtherFixture
	signinOracle                          bool
	signinOracleEmail                     *referenceSigninOracleFixture
	phoneVerificationLocale               *phoneVerificationLocaleFixture
	phoneChangeLocale                     *phoneVerificationLocaleFixture
	localeEmailDenial                     bool
	localeEmailHints                      bool
	sessionRefresh                        bool
	sessionRefreshComposer                func(reference.StoreConfiguration, reference.ReferenceDependencies) (reference.StoreSet, error)
	magicLinkSessionRefresh               bool
	magicLinkPersistentSession            bool
	emailOTPSessionRefresh                bool
	phoneOTPRefreshCheck                  bool
	phoneOTPSessionRefresh                bool
	passwordTOTPRefreshCheck              bool
	passwordTOTPSessionRefresh            bool
	passwordSecurityKeySessionRefresh     bool
	passwordTOTPPersistent                bool
	passwordOTPRotation                   *referencePasswordOTPRotationWitness
	passwordRecoveryRotation              *referencePasswordRecoveryRotationWitness
	passwordRecoveryRefresh               *referencePasswordRecoveryRefreshWitness
	passwordOTPRefresh                    *referencePasswordOTPRefreshWitness
	sessionSelfDeviceList                 bool
	sessionSelfRevoke                     bool
	canonicalSessionLifecycle             *referenceCanonicalSessionLifecycleWitness
	canonicalSessionCache                 *referenceCanonicalSessionCacheWitness
	canonicalSessionFamilyCache           *referenceSessionFamilyCacheWitness
	sessionSelfRevokeSet                  bool
	// enterpriseSessionRevokeAll runs the enterprise set row as revoke-all
	// including the caller instead of revoke-other.
	enterpriseSessionRevokeAll     bool
	sessionCookieLabel             bool
	sessionCookieCompanion         *referenceCookieCompanionProof
	deploymentAuthority            bool
	sessionTransfer                bool
	bearerIssuance                 *referenceBearerIssuanceFixture
	sessionAccountSets             bool
	sessionAccountSetToolkitBinary string
	oauthDevice                    bool
	oauthDeviceTiming              bool
	oauthDeviceSubjectBound        bool
	oauthDeviceConsentBound        bool
	oauthDeviceConfidential        bool
	oauthDeviceBasicToolkit        bool
	oauthDeviceBaseInstalled       bool
	oauthDeviceJWT                 bool
	// oauthDeviceTOTP proves the device flow from a password/TOTP session,
	// with the session's factor fenced at approval and the issuing poll.
	oauthDeviceTOTP                    bool
	oauthConfidentialOIDC              bool
	oauthConfidentialOIDCJWT           bool
	oauthConfidentialOIDCHumanExchange bool
	oauthConfidentialOIDCEmail         bool
	oauthConfidentialOIDCPhone         bool
	oauthConfidentialOIDCLogout        bool
	// oauthConfidentialOIDCLogoutUsername proves RP-initiated logout from a
	// username/password session; it needs username and the logout issuer.
	oauthConfidentialOIDCLogoutUsername bool
	// oauthConfidentialOIDCLogoutPhone proves RP-initiated logout from a
	// verified-phone/password session; it needs phone password and the issuer.
	oauthConfidentialOIDCLogoutPhone bool
	// oauthConfidentialOIDCLogoutMFA proves that identifier password TOTP
	// completion delivers the readable logout synchronizer.
	oauthConfidentialOIDCLogoutMFA bool
	// oauthConfidentialOIDCTOTP runs the managed confidential OIDC flow and
	// its RP-initiated logout from a genuine password/TOTP session; a separate
	// single-factor user registers the client.
	oauthConfidentialOIDCTOTP bool
	// oauthConfidentialOIDCSecurityKeyLogout runs the managed confidential
	// OIDC flow and its RP-initiated logout from a genuine
	// password/security-key session of the securityKeyAssertion journey.
	oauthConfidentialOIDCSecurityKeyLogout bool
	// oauthConfidentialOIDCOTPLogout runs the managed confidential OIDC flow
	// and its RP-initiated logout from a genuine password/OTP session of the
	// MFA OTP login journey.
	oauthConfidentialOIDCOTPLogout *referencePasswordOTPLogoutWitness
	// mfaLastLogin records durable last-login for a password/OTP or
	// password/security-key graph and proves its completion writer.
	mfaLastLogin *referenceMFALastLoginWitness
	// oauthConfidentialOIDCTOTPMode selects one password/TOTP issuer proof:
	// "logout", "refusals" or "disable".
	oauthConfidentialOIDCTOTPMode       string
	oauthSessionAccess                  bool
	oauthSessionAccessToolkit           bool
	enterpriseOIDC                      bool
	enterpriseOIDCRoles                 bool
	enterpriseOIDCJIT                   bool
	enterpriseOIDCLink                  bool
	enterpriseOIDCLogout                bool
	enterpriseOIDCUserInfo              *referenceEnterpriseOIDCUserInfoProof
	enterpriseOIDCDynamicKeys           *referenceEnterpriseOIDCDynamicKeysProof
	enterpriseOAuth2                    bool
	enterpriseOAuth2JIT                 bool
	enterpriseOAuth2RoleSnapshot        bool
	enterpriseOAuth2RefreshComposition  bool
	enterpriseOAuth2RevokeComposition   bool
	enterpriseOAuth2Basic               *referenceEnterpriseOAuth2BasicProof
	enterpriseOAuth2Upgrade             bool
	enterpriseSAML                      bool
	enterpriseSAMLNoRelay               *referenceSAMLNoRelayFixture
	enterpriseSAMLIDPPins               bool
	enterpriseSAMLRoles                 bool
	enterpriseSAMLIDP                   bool
	enterpriseSAMLIDPLogout             bool
	enterpriseSAMLSPLogout              string
	enterpriseSAMLRemember              *referenceSAMLRememberFixture
	enterpriseSAMLNameID                *referenceSAMLNameIDFixture
	enterpriseSAMLAuthenticationContext *referenceSAMLAuthenticationContextFixture
	enterpriseSAMLMetadataRefresh       *referenceSAMLMetadataRefreshFixture
	enterpriseSAMLJIT                   *referenceSAMLJITFixture

	enterpriseSAMLIDPOrigin   string
	enterpriseSAMLIDPConsumer referenceSAMLIDPBrowserConsumer

	enterpriseSAMLSignedAudienceRestrictions bool
	enterpriseOIDCAuthorizationOptions       *referenceEnterpriseOIDCAuthorizationOptionsProof
	enterpriseSSODiscovery                   *referenceEnterpriseSSODiscoveryProof

	socialNativeTokenOptionalExpiry bool
	socialOAuth2HTTP                *referenceSocialOAuth2HTTPFixture

	socialOIDC                bool
	socialDiscord             *referenceSocialDiscordFixture
	socialNativeWitness       func(*testing.T, context.Context, reference.StoreConfiguration, reference.ReferenceDependencies, string, identity.UserID, []*http.Cookie, string)
	socialOIDCPersistent      bool
	socialOIDCLinkOnly        bool
	socialOIDCRotateCounters  bool
	socialOIDCCollision       bool
	socialOIDCStartupSnapshot bool
	socialOIDCFailure         socialOIDCFailure
	socialOIDCConcurrent      bool
	socialOIDCRejectSignin    bool
	socialOIDCNativeStart     string
	socialOIDCNativeSignin    bool
	socialOIDCNativeMode      string
	// socialOIDCNativeFormPostLink drives the native form_post account link
	// (DEVELOP-9415) through real PostgreSQL in place of the query journey.
	socialOIDCNativeFormPostLink bool
	// socialOIDCFormPostLinkHTTP links a form_post provider over the public
	// HTTPS server (DEVELOP-9415) in place of the query journey.
	socialOIDCFormPostLinkHTTP bool
	// socialOIDCFormPostMFA adds OAuth MFA to the form_post link graph and
	// proves the form_post MFA handoff over HTTPS (DEVELOP-9363).
	socialOIDCFormPostMFA                bool
	socialOIDCUnlink                     string
	socialOIDCUnlinkHTTPS                bool
	linkedAccountList                    bool
	socialOIDCHTTPSignin                 bool
	socialOIDCLogout                     bool
	socialOIDCLogoutLater                bool
	enterpriseOIDCLogoutLater            bool
	socialOIDCHTTPSigninToken            bool
	socialOIDCHTTPPopup                  bool
	socialOIDCPopupRefusals              bool
	socialOIDCPopupReject                string
	socialOIDCFormPostReject             string
	socialOIDCLinkToken                  bool
	socialOIDCLinkTokenRefusals          bool
	socialOIDCLinkTokenReject            string
	socialOIDCSigninTokenReject          string
	socialOIDCSigninTokenAccountRefusals bool
	socialOIDCSigninTokenMFA             bool
	socialOIDCHTTPRemember               bool
	socialOIDCHTTPDenial                 bool
	socialOIDCHTTPForeignOrigin          bool
	socialOIDCPostAuth                   bool
	socialProviderRefresh                string
	socialDiscordRefresh                 *referenceDiscordRefreshFixture
	socialProviderRefreshHTTPS           bool
	socialProviderAccessToken            bool
	socialProviderAccessTokenHTTPS       bool
	socialProviderInfoHTTPS              bool
	socialProviderUnlinkRemote           string
	oneTapPopup                          bool
	oneTapAssertion                      bool
	oneTapProviderEpoch                  *referenceOneTapProviderEpochFixture
	oneTapGlobal                         *referenceOneTapGlobalFixture
	oneTapLink                           *referenceOneTapLinkFixture
	oneTapSignup                         bool
	oneTapSignupReadiness                bool
	oneTapRedirect                       bool
	organizationKey                      bool
	organizationAPIKeyValkeyProjection   bool
	organizationAPIKeyValkeyRetained     bool
	organizationKeyUpgrade               bool
	organizationKeyMetadata              bool
	organizationKeyUpdate                bool
	organizationKeyCreationMetadata      bool
	apiKeyUserDeletion                   *referenceAPIKeyUserDeletionFixture
	apiKey                               bool
	apiKeyUpgrade                        bool
	apiKeyRequestAuthentication          bool
	apiKeyVerifyHTTPS                    bool
	apiKeyValkeyProjection               bool
	apiKeyValkeyRetained                 bool
	apiKeyLegacy                         bool
	apiKeyLegacyNoExpiry                 bool
	apiKeyMetadata                       bool
	apiKeyCreationMetadata               bool
	apiKeyUsage                          bool
	apiKeyAdministratorMetadata          bool
	apiKeyAdministrativeRevocation       bool
	apiKeyLegacyAdministrator            *referenceLegacyAdministratorFixture
	apiKeyNarrowing                      *referenceAPIKeyNarrowingFixture
	apiKeyQuotaReduction                 bool
	apiKeyRetainedManagement             bool
	apiKeyRetainedRetire                 bool
	apiKeyQuotaCacheReduction            bool
	apiKeyUpdate                         bool
	oauthUserAPIKeyExchange              bool
	oauthUserAPIKeyExchangeJWT           bool
	oauthOrganizationAPIKeyExchangeJWT   bool
	organization                         bool
	organizationActiveSelection          bool
	organizationActiveRoleHTTP           bool
	organizationActiveTeam               bool
	organizationInvitationStatuses       bool
	organizationRecipientDetailHTTP      bool
	organizationFields                   *referenceOrganizationFieldsFixture
	organizationTeamFields               *referenceOrganizationTeamFieldsFixture
	organizationMemberSearch             bool
	organizationMemberDirectory          bool
	organizationCreateToolkit            bool
	organizationTeamRoster               bool
	organizationTeamDirectory            bool
	organizationMyTeamDirectory          bool
	organizationActiveTeamToolkit        *referenceOrganizationActiveTeamToolkit
	organizationUpgrade                  bool
	organizationTransfer                 bool
	organizationExpiry                   bool
	organizationLifecycle                bool
	organizationDeletion                 bool
	organizationArchiveKeys              *referenceOrganizationArchiveFixture
	// organizationDeletionOrganizationKeys makes the API-key extension's keys
	// organization-owned without archive revocation, so deletion revokes them
	// through its own revoker actor.
	organizationDeletionOrganizationKeys bool
	// organizationDeletionSCIM composes the SCIM owner, so the deletion
	// composes the scim and scim/organization consumers.
	organizationDeletionSCIM           bool
	organizationTeams                  bool
	organizationTeamCRUD               bool
	organizationTeamMutationsToolkit   *referenceOrganizationTeamMutationsToolkit
	organizationRoles                  bool
	organizationRoleDirectory          bool
	organizationBindings               bool
	organizationTeamBindings           bool
	userStatusAdministration           bool
	adminPasswordSet                   bool
	adminPasswordSetHTTP               *referenceAdminPasswordSetHTTPFixture
	userAnonymization                  bool
	userAnonymizationHTTP              bool
	userAnonymizationPayloads          bool
	anonymizeAccountMembers            bool
	anonymizeLastLogin                 bool
	anonymizeUpdateSnapshots           bool
	anonymizeRotationSnapshots         bool
	privacyArchiveHolds                bool
	privacyArchiveHoldHTTP             bool
	privacyArchiveErasure              bool
	privacyArchiveInitialExpiry        bool
	webauthnDevicePrivacyExport        bool
	contactPrivacyExport               *referenceContactPrivacyExportFixture
	emailHistoryPrivacyExport          *referenceEmailHistoryPrivacyExportFixture
	emailDeliveryMetadataExport        *referenceEmailDeliveryMetadataExportFixture
	phoneHistoryPrivacyExport          *referencePhoneHistoryPrivacyExportFixture
	emailGenericDeliveryExport         *referenceEmailGenericDeliveryExportFixture
	auditRetentionPolicyAdmin          bool
	auditRetentionPolicyHTTP           bool
	auditLegalHoldHTTP                 bool
	auditRetentionDeletion             bool
	auditGet                           bool
	auditGetHTTP                       bool
	auditList                          bool
	auditListHTTP                      bool
	auditSearch                        bool
	auditSearchHTTP                    bool
	auditInvestigationIntents          bool
	auditExport                        bool
	auditExportHTTPS                   bool
	userStatusHTTP                     bool
	userSuspensionHTTP                 bool
	userUpdateAdminHTTP                bool
	userCreateHTTP                     bool
	userReadHTTP                       bool
	adminSessionListHTTP               bool
	adminSessionRevokeHTTP             bool
	adminAuthorizationHTTP             bool
	platformBootstrap                  bool
	adminUserDeleteHTTP                bool
	adminUserDeleteAbsentOrganizations bool
	selfDeletionHTTP                   bool
	adminSessionRevokeAllHTTP          bool
	adminMFARecoveryIssueGo            bool
	adminMFARecoveryIssueHTTP          bool
	adminMFAResetHTTP                  bool
	apiKeyDeleteExpiredHTTPS           bool
	passkey                            bool
	passkeyUpgrade                     bool
	passkeyDiscovery                   bool
	passkeySigninCaptcha               *referencePasskeySigninCaptchaJourney
	passkeySessionHTTP                 bool
	passkeyKeyed                       bool
	passkeyHTTP                        bool
	passkeySessionRefresh              bool
	passkeySessionRefreshPersistent    bool
	passkeyInventoryToolkit            bool
	passkeyRenameToolkit               bool
	passkeyRemovalToolkit              bool
	passkeyLoginToolkit                bool
	passkeyManagement                  bool
	passkeyDeletion                    bool
	passkeySignup                      bool
	passkeySignupHTTP                  bool
	passkeyTOTP                        bool
	passkeyTOTPManagement              bool
	passkeyTOTPEnrollment              bool
	passkeyTOTPDeletion                bool
	mfaOTPDisable                      bool
	mfaOTPDisableAll                   bool
	mfaOTPActiveCase                   string
	mfaOTPManage                       bool
	mfaOTPReplacement                  referenceOTPFactorReplacementHook
	mfaOTPRemoval                      bool
	mfaOTPRemovalRace                  bool
	mfaOTPActive                       bool
	mfaOTPEnrollment                   bool
	mfaOTPEnrollmentOnly               bool
	mfaOTPFactorsExport                *referenceMFAFactorsPrivacyExportFixture
	mfaOTPEnrollmentLocale             *referenceMFAOTPEnrollmentLocaleFixture
	mfaOTPListing                      bool
	mfaOTPListingHTTP                  bool
	organizationMFARead                func(*testing.T, context.Context, liveStores, session.Credential, identity.UserID)
	organizationMFAInvitationMine      *referenceOrganizationMFAInvitationMineWitness
	organizationMFA                    bool
	organizationMFAOwner               bool
	// organizationMFAOTPOwner selects the OTP owner profiles in an OTP-only
	// graph and hands the OTP-completed session to the OTP owner journey.
	organizationMFAOTPOwner bool
	// organizationOTPOwnerCalled records that the OTP owner journey ran.
	organizationOTPOwnerCalled  *bool
	organizationMFATeam         bool
	organizationMFAReadHTTP     organizationMFAReadHTTPWitness
	organizationMFAOTPBearer    *referenceOTPBearerSelectionWitness
	organizationMFASelfListHTTP bool
	organizationMFATeamListHTTP bool
	organizationPasskeyRead     func(context.Context, liveStores, reference.StoreConfiguration, session.Credential, identity.UserID) func()
	organizationPasskeyReadHTTP organizationPasskeyReadHTTPWitness
	organizationOAuthReadHTTP   organizationOAuthReadHTTPWitness
	organizationOTPRead         *referenceOrganizationOTPReadFixture
	phoneEnrollment             bool
	phonePassword               bool
	phonePasswordToolkit        string
	phoneSigninCaptcha          *referencePhoneSigninCaptchaJourney
	usernameSignupCaptcha       usernameSignupCaptchaWitness
	usernameSigninCaptcha       *referenceUsernameSigninCaptchaJourney
	phoneTOTP                   bool
	phoneTOTPOnly               bool
	// phoneTOTPHTTP completes phone/password TOTP over HTTPS instead of the
	// native owner.
	phoneTOTPHTTP bool
	// identifierLastLogin selects durable last-login history for the
	// username and phone password methods.
	identifierLastLogin *referenceIdentifierLastLoginFixture
	// anonymizeWebAuthnAbsent leaves the anonymization target without
	// WebAuthn state.
	anonymizeWebAuthnAbsent bool
	// anonymizeWebAuthn runs the webauthn consumer proof.
	anonymizeWebAuthn bool
	// anonymizePasskey selects the passkey consumer worker and runs its proof.
	anonymizePasskey bool
	// deviceLastLogin selects durable last-login history for the
	// remembered-device journeys.
	deviceLastLogin            *referenceDeviceLastLoginFixture
	phoneTrustedDeviceIssuance *referencePhoneTrustedDeviceIssuanceFixture
	phonePasswordReset         bool
	phoneResetRollback         bool
	phoneTOTPRollback          bool
	phoneOTP                   string
	phoneOTPTOTP               bool
	phoneOTPCaptcha            *referencePhoneOTPCaptchaJourney
	phoneOTPToolkit            string
	phoneOTPSendLocalization   *referencePhoneOTPSendLocalizationFixture
	phoneOTPSigninLocalization *referencePhoneOTPSigninLocalizationFixture
	// phoneOTPLateIneligible ("suspended", "unverified" or "profile-changed")
	// withdraws the recipient after the send and requires the HTTPS signin and
	// recovery to answer exactly like a wrong code, then ends the phone OTP
	// journey.
	phoneOTPLateIneligible string
	phoneRemoval           string
	phoneChange            bool

	oauthLegacyUserAPIKeyExchange bool

	emailSignin                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            string
	usernameTOTPOnly                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       bool
	usernameTOTPPersistent                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 bool
	usernameTOTPWithdrawal                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 string
	usernameTOTP                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           bool
	usernameStaleProof                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     bool
	emailStaleProof                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        bool
	username                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               bool
	confirmationHooks                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      string
	verificationHooks                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      string
	verificationSignin                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     string
	emailOTPInitialPrimary                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 bool
	administrativeEmailRemoval                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             bool
	administrativeEmailQueries                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             bool
	emailRemoval                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           bool
	emailManagementChange                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  bool
	emailChangeCase                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        string
	emailManagementResend                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  bool
	emailAddressQueries                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    bool
	postgresBaseline                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       bool
	disable, disableAll, disablePending, disableHTTP, mfaEnrollment, mfaListing, mfaListHTTP, mfaListStandalone, mfaListDenials, mfaListRecheck, activeStepUp, activeStepUpHTTP, factorManagement, factorReplacement, factorReplacementDelayed, factorReplacementRollback, factorReplacementConfirmationFault, factorReplacementConfirmationRace, factorReplacementPredecessorUse, factorReplacementRecovery, factorManagementHTTP, factorManagementRace, factorManagementDenials, factorManagementClear, factorRemoval, factorRemovalReset, factorRemovalLocks, regeneration, regenerationHTTP, regenerationRace, regenerationDenials, passwordMFA, passwordRecovery, recoveryRace, completionCommitFault bool
	replacementContinuationDenial                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          string
	replacementSourceMethod                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                string

	scimManagedServiceProviderConfig       bool
	oauthOrganizationAPIKeyExchange        bool
	oauthOrganizationAPIKeyExchangeUpgrade bool

	directoryDiscoveredGroupWithdrawal bool
	directoryPagedGroupWithdrawal      bool
	directoryDiscoveredRoleWithdrawal  bool
	directoryPagedRoleWithdrawal       bool
}

type referenceOAuthProxyPreviewConsumerTransport struct {
	next http.RoundTripper
	host string
}

func (p referenceOAuthProxyPreviewConsumerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	owned := r.Clone(r.Context())
	owned.Host = p.host
	return p.next.RoundTrip(owned)
}

func proveReferenceSignupGraphExtensions(t *testing.T, competing bool, extensions signupGraphExtensions, protected ...bool) {
	t.Helper()
	if extensions.oauthAuthorizationPrelogin != nil {
		extensions.oauthPublicOIDC = true
	}
	if extensions.oauthPairwiseSelectedFreshZero {
		extensions.oauthConfidentialOIDCPairwise, extensions.oauthPairwiseAccountSelection = true, true
	}
	if extensions.oauthPairwiseSelectedAge != nil {
		extensions.oauthConfidentialOIDCPairwise, extensions.oauthPairwiseAccountSelection = true, true
	}
	pairwiseSelectionComposer := reference.ComposeStoresWithOAuthPairwiseAccountSelection
	if extensions.oauthPairwiseSelectedFreshZero {
		pairwiseSelectionComposer = reference.ComposeStoresWithOAuthPairwiseFreshAccountSelection
	}
	if extensions.oauthPairwiseSelectedAge != nil {
		pairwiseSelectionComposer = reference.ComposeStoresWithOAuthPairwiseMaxAgeAccountSelection
	}
	if extensions.oauthSelectedAgeWait != nil {
		extensions.oauthPublicOIDCSelectedPositiveAge = true
	}
	selectionComposer := reference.ComposeStoresWithOAuthPublicOIDCAccountSelection
	if extensions.oauthPublicOIDCSelectedPositiveAge {
		extensions.oauthPublicOIDCAccountSelection = true
		selectionComposer = reference.ComposeStoresWithOAuthPublicOIDCMaxAgeAccountSelection
	} else if extensions.oauthPublicOIDCSelectedFreshZero {
		extensions.oauthPublicOIDCAccountSelection = true
		selectionComposer = reference.ComposeStoresWithOAuthPublicOIDCFreshAccountSelection
	}
	refreshConfigured := extensions.sessionRefresh || extensions.sessionRefreshValkey || extensions.magicLinkSessionRefresh || extensions.emailOTPSessionRefresh || extensions.passkeySessionRefresh ||
		extensions.phoneOTPRefreshCheck || extensions.passwordTOTPRefreshCheck || extensions.passwordOTPRefresh != nil || extensions.passwordRecoveryRefresh != nil ||
		extensions.passwordSecurityKeySessionRefresh ||
		extensions.canonicalSessionFamilyCache != nil
	budget := 60 * time.Second
	if extensions.mfaOTPNonissuedInput != nil {
		// Three ordinary resend intervals; native deadlines stay intact.
		budget = 4 * time.Minute
	}
	if refreshConfigured || extensions.passwordOTPRotation != nil || extensions.passwordRecoveryRotation != nil {
		budget = 120 * time.Second
	}
	if extensions.magicLinkSessionRefresh && extensions.emailOTPSessionRefresh || extensions.sessionRefreshComposer != nil {
		budget = 190 * time.Second // Two original one-minute native refresh windows.
	}
	if extensions.socialOIDCFailure == socialAttachedRPExpiry {
		budget = 90 * time.Second
	}
	if extensions.oauthDeviceTiming {
		budget = 90 * time.Second // Include one genuine device expiration interval.
	}
	if extensions.mfaOTPManage {
		// Two genuine OTP logins span two required resend intervals. This is
		// a whole-journey budget, not a changed product or security timeout.
		budget = 120 * time.Second
	}
	if extensions.factorReplacementPredecessorUse || extensions.replacementSourceMethod == "totp" || extensions.phonePasswordReset {
		// The genuine predecessor replay counter needs a later TOTP step. Only
		// the whole test budget changes; native deadlines remain unchanged.
		budget = 90 * time.Second
	}
	if extensions.trustedDeviceRevocation != nil || extensions.trustedDeviceUse != nil || extensions.mfaDevicePrivacyExport != nil {
		// Device issuance and each fresh revoke proof use distinct real TOTP steps.
		budget = 150 * time.Second
	}
	if extensions.privacyArchiveInitialExpiry {
		// Only the opt-in journey waits for the real minimum artifact TTL;
		// individual command and worker deadlines remain unchanged.
		budget = 17 * time.Minute
	}
	// The whole-journey budget also covers fixture setup, whose migration run
	// has its own generous budget; live journey deadlines are unchanged.
	budget += referenceFixtureSetupTimeout(t)
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	if witness := extensions.passwordTOTPLastLogin; witness != nil {
		ctx = context.WithValue(ctx, passwordTOTPLastLoginContextKey{}, witness)
	}
	if witness := extensions.mfaLastLogin; witness != nil {
		ctx = context.WithValue(ctx, referenceMFALastLoginContextKey{}, witness)
	}
	if witness := extensions.totpPreparationAttribution; witness != nil {
		ctx = context.WithValue(ctx, referenceTOTPPreparationAttributionContextKey{}, witness)
	}
	if fixture := extensions.magicLinkErrorLocale; fixture != nil {
		ctx = context.WithValue(ctx, referenceMagicLinkErrorLocaleContextKey{}, fixture)
	}
	if fixture := extensions.magicLinkExpiry; fixture != nil {
		ctx = context.WithValue(ctx, referenceMagicLinkExpiryContextKey{}, fixture)
	}
	if fixture := extensions.magicLinkPolicyRefusal; fixture != nil {
		ctx = context.WithValue(ctx, referenceMagicLinkPolicyRefusalContextKey{}, fixture)
	}
	if fixture := extensions.magicLinkEnumeration; fixture != nil {
		ctx = context.WithValue(ctx, referenceMagicLinkEnumerationContextKey{}, fixture)
	}
	if witness := extensions.passwordOTPRotation; witness != nil {
		ctx = context.WithValue(ctx, referencePasswordOTPRotationContextKey{}, witness)
	}
	if witness := extensions.passwordOTPRefresh; witness != nil {
		ctx = context.WithValue(ctx, referencePasswordOTPRefreshContextKey{}, witness)
	}
	if witness := extensions.oauthConfidentialOIDCOTPLogout; witness != nil {
		ctx = context.WithValue(ctx, referencePasswordOTPLogoutContextKey{}, witness)
	}
	if witness := extensions.anonymizeMFAOTPOriginConsumer; witness != nil {
		ctx = context.WithValue(ctx, referenceMFAOTPOriginConsumerContextKey{}, witness)
	}
	if witness := extensions.mfaDirectOriginAttribution; witness != nil {
		ctx = context.WithValue(ctx, referenceMFADirectOriginAttributionContextKey{}, witness)
	}
	if witness := extensions.mfaOTPNonissuedInput; witness != nil {
		ctx = context.WithValue(ctx, referenceMFAOTPNonissuedContextKey{}, witness)
	}
	f := newLiveStoresProfile(t, ctx, false, extensions.postgresBaseline)
	f.anonymizeGenuineMFAEstate = extensions.anonymizeGenuineMFAEstate
	f.expiredDeliveryProof = extensions.anonymizeExpiredDelivery
	f.deliveryCompletionProof = extensions.anonymizeDeliveryCompletion
	f.otpCompletionProof = extensions.anonymizeOTPCompletion
	f.otpOriginProof = extensions.anonymizeOTPOrigins
	f.otpOriginExport = extensions.anonymizeOTPOriginExport
	if extensions.anonymizeDeliveryCompletion {
		f.deliveryCompletionReceipt = &referenceDeliveryReceiptProof{permit: new(bool)}
	}
	f.mfaOTPEnrollment = extensions.mfaOTPEnrollment
	f.organizationMFARead = extensions.organizationMFARead
	f.organizationMFAReadHTTP = extensions.organizationMFAReadHTTP
	f.mfaOTPActiveCase = extensions.mfaOTPActiveCase
	f.anonymizeMFAContinuationScopes = extensions.anonymizeMFAContinuationScopes
	f.anonymizeNativeRecoveryRegenerationOutput = extensions.anonymizeNativeRecoveryRegenerationOutput
	f.anonymizeNativeTOTPURIOutput = extensions.anonymizeNativeTOTPURIOutput
	f.anonymizeNativeTOTPUnattachedEnrollmentRecovery = extensions.anonymizeNativeTOTPUnattachedEnrollmentRecovery
	f.anonymizeNativeTOTPStepUpOutput = extensions.anonymizeNativeTOTPStepUpOutput
	f.anonymizeNativeTrustedDeviceOutput = extensions.anonymizeNativeTrustedDeviceOutput
	f.anonymizeNativeTrustedDeviceRevokeOutput = extensions.anonymizeNativeTrustedDeviceRevokeOutput
	f.anonymizeNativeTOTPReplacementOutput = extensions.anonymizeNativeTOTPReplacementOutput
	f.mfaOTPRemoval = extensions.mfaOTPRemoval
	f.mfaOTPRemovalRace = extensions.mfaOTPRemovalRace
	f.mfaOTPDisable, f.mfaOTPDisableAll = extensions.mfaOTPDisable, extensions.mfaOTPDisableAll
	f.mfaOTPEnrollmentOnly = extensions.mfaOTPEnrollmentOnly
	f.otpFactorsExport = extensions.mfaOTPFactorsExport
	f.mfaOTPEnrollmentLocale = extensions.mfaOTPEnrollmentLocale
	f.usernameTOTP = extensions.usernameTOTP
	f.usernameStaleProof = extensions.usernameStaleProof
	f.emailStaleProof = extensions.emailStaleProof
	f.phoneTOTP = extensions.phoneTOTP
	f.phoneTOTPOnly = extensions.phoneTOTPOnly
	f.phoneTOTPHTTP = extensions.phoneTOTPHTTP
	f.identifierLastLogin = extensions.identifierLastLogin
	f.deviceLastLogin = extensions.deviceLastLogin
	f.webauthnAbsent = extensions.anonymizeWebAuthnAbsent
	f.webauthnAnonymization = extensions.anonymizeWebAuthn
	f.passkeyAnonymization = extensions.anonymizePasskey
	f.passkeySignupAnonymization = extensions.anonymizePasskey && extensions.passkeySignup
	f.phoneSigninCaptchaMFA = extensions.phoneSigninCaptcha != nil && (extensions.phoneSigninCaptcha.mfa || extensions.phoneSigninCaptcha.totp)
	f.phoneTrustedDeviceIssuance = extensions.phoneTrustedDeviceIssuance
	f.phonePasswordReset = extensions.phonePasswordReset
	f.phoneResetRollback = extensions.phoneResetRollback
	if extensions.phonePasswordReset {
		f.phoneResetCompleted = new(bool)
	}
	f.phoneTOTPRollback = extensions.phoneTOTPRollback
	if extensions.phoneTOTP {
		f.phoneTOTPCompleted = new(bool)
	}
	f.usernameTOTPOnly = extensions.usernameTOTPOnly
	f.usernameTOTPWithdrawal = extensions.usernameTOTPWithdrawal
	f.usernameTOTPPersistent = extensions.usernameTOTPPersistent
	f.oidcLogoutMFACookie = extensions.oauthConfidentialOIDCLogoutMFA
	f.passwordSigninPersistent = extensions.socialOIDCPersistent || extensions.sessionRefresh || extensions.sessionRefreshValkey || extensions.canonicalSessionFamilyCache != nil || extensions.sessionCookieCompanion != nil && extensions.sessionCookieCompanion.persistent
	f.passwordTOTPRefreshCheck = extensions.passwordTOTPRefreshCheck
	f.passwordTOTPSessionRefresh = extensions.passwordTOTPSessionRefresh
	f.passwordTOTPPersistent = extensions.passwordTOTPPersistent
	f.passwordRecoveryRotation = extensions.passwordRecoveryRotation
	f.passwordRecoveryRefresh = extensions.passwordRecoveryRefresh
	f.disable, f.disableAll = extensions.disable, extensions.disableAll
	f.disablePending = extensions.disablePending
	f.securityKeys = extensions.securityKeys
	f.disableHTTP = extensions.disableHTTP
	f.recoveryRace = extensions.recoveryRace
	f.regenerationRace = extensions.regenerationRace
	f.factorManagementRace = extensions.factorManagementRace
	f.factorManagementDenials = extensions.factorManagementDenials
	f.factorManagementClear = extensions.factorManagementClear
	f.factorReplacement = extensions.factorReplacement
	f.factorReplacementDelayed = extensions.factorReplacementDelayed
	f.factorReplacementRollback = extensions.factorReplacementRollback
	f.factorReplacementConfirmationFault = extensions.factorReplacementConfirmationFault
	f.factorReplacementConfirmationRace = extensions.factorReplacementConfirmationRace
	f.factorReplacementPredecessorUse = extensions.factorReplacementPredecessorUse
	f.factorReplacementRecovery = extensions.factorReplacementRecovery
	f.replacementContinuationDenial = extensions.replacementContinuationDenial
	f.replacementSourceMethod = extensions.replacementSourceMethod
	f.factorRemoval = extensions.factorRemoval
	f.factorRemovalReset = extensions.factorRemovalReset
	f.factorRemovalResetHTTP = extensions.factorRemovalReset && extensions.factorManagementHTTP
	f.factorRemovalLocks = extensions.factorRemovalLocks
	f.regenerationDenials = extensions.regenerationDenials
	f.mfaListDenials = extensions.mfaListDenials
	f.mfaListRecheck = extensions.mfaListRecheck
	c, deps, worker := otpGraphConfiguration(t, f.config)
	deps.PostgreSQL = f.pool
	if witness := extensions.oauthPairwiseSelectedAge; witness != nil {
		deps.PostgreSQL = witness.primary(t, ctx, f.pool)
	}
	if witness := extensions.oauthSelectedAgeWait; witness != nil {
		deps.PostgreSQL = witness.primary(t, ctx, f.pool)
	}
	if fixture := extensions.passwordChangePreparationRecovery; fixture != nil {
		deps.PostgreSQL = fixture.tracePrimary(t, ctx, f.pool)
		ctx = context.WithValue(ctx, referencePasswordChangePreparationRecoveryContextKey{}, fixture)
	}
	if fixture := extensions.anonymizePasswordChangeUnclaimedInput; fixture != nil {
		deps.PostgreSQL = fixture.tracePrimary(t, ctx, f.pool)
		ctx = context.WithValue(ctx, referencePasswordChangeUnclaimedInputContextKey{}, fixture)
	}
	if fixture := extensions.phoneResetRequestOutputs; fixture != nil && fixture.historical != nil {
		deps.PostgreSQL = fixture.historical.tracePrimary(t, ctx, f.pool)
		ctx = context.WithValue(ctx, referencePhoneResetRequestHistoricalInputContextKey{}, fixture.historical)
	}
	if fixture := extensions.phoneResetRequestOutputs; fixture != nil && fixture.modern != nil {
		deps.PostgreSQL = fixture.modern.tracePrimary(t, ctx, f.pool)
		ctx = context.WithValue(ctx, referencePhoneResetRequestModernInputContextKey{}, fixture.modern)
	}
	if fixture := extensions.phoneResetRequestOutputs; fixture != nil && fixture.suppression != nil {
		ctx = context.WithValue(ctx, referencePhoneResetSuppressionContextKey{}, fixture.suppression)
	}
	if proof := extensions.anonymizePasswordResetCompletionOutputDurable; proof != nil {
		deps.PostgreSQL = proof.tracePrimary(t, ctx, f.pool)
	}
	if proof := extensions.anonymizePasswordResetRequestOutputDurable; proof != nil {
		deps.PostgreSQL = proof.tracePrimary(t, ctx, f.pool)
	}
	if proof := extensions.anonymizePhoneResetRequestOutputDurable; proof != nil {
		deps.PostgreSQL = proof.tracePrimary(t, ctx, f.pool)
		f.phoneResetRequestOutputDurable = proof
	}
	if proof := extensions.anonymizePhoneResetCompletionOutputDurable; proof != nil {
		deps.PostgreSQL = proof.tracePrimary(t, ctx, f.pool)
	}
	if extensions.sessionCache != nil {
		deps.PostgreSQL = extensions.sessionCache.tracePrimary(t, ctx, f.pool)
	}
	if proof := extensions.sessionCookieCompanion; proof != nil {
		deps.PostgreSQL = proof.primary.tracePrimary(t, ctx, f.pool)
	}
	var socialRollbackClock *referenceSocialRollbackClock
	if extensions.socialOIDCFailure == socialExpiredCleanup {
		deps.PostgreSQL, socialRollbackClock = newReferenceSocialRollbackClockPool(t, ctx, f.pool)
	}
	if strings.HasPrefix(extensions.phoneRemoval, "fence-") {
		deps.PostgreSQL, f.phoneRemovalTrace = newPhoneRemovalFencePool(t, ctx, f.pool)
	}
	if strings.HasPrefix(extensions.verificationSignin, "totp-") {
		var traced *database.Pool
		traced, f.verificationMFAHook = newVerificationMFAEnrollmentTrace(t, ctx, f.pool)
		deps.PostgreSQL = traced
	}
	if extensions.completionCommitFault {
		f.completionFault = &completionCommitFault{factorProof: extensions.activeStepUp, regeneration: extensions.regeneration || extensions.mfaOTPActiveCase == "recovery-regeneration", factorManagement: extensions.factorManagement || extensions.disable || extensions.mfaOTPManage, replacementConfirmation: extensions.factorReplacementConfirmationFault, emailRemoval: extensions.emailRemoval}
		f.completionFault.auditExport = extensions.auditExport
		f.completionFault.apiKeyExpiry = extensions.apiKeyDeleteExpiredHTTPS
		f.completionFault.phoneRemoval = extensions.phoneRemoval != ""
		f.completionFault.phonePasswordReset = extensions.phonePasswordReset
		f.completionFault.beforeCommit = extensions.phoneRemoval == "before-commit"
		f.completionFault.emailPreparation = extensions.emailChangeCase == "removal-admin-output-unknown" || extensions.mfaOTPActiveCase == "observation-expiry"
		f.completionFault.emailVerification = extensions.emailChangeCase == "otp-verification-unknown" || extensions.emailChangeCase == "otp-change-unknown"
		f.completionFault.registrationVerification = extensions.verificationSignin == "verification-unknown" || extensions.verificationHooks == "unknown"
		f.completionFault.mfaChallenge = extensions.verificationSignin == "totp-child-unknown"
		f.completionFault.socialLinkAttachment = extensions.socialOIDCFailure == socialAttachedProofExpiry || extensions.socialOIDCFailure == socialAttachedRPExpiry
		f.completionFault.socialUnlink = extensions.socialOIDCUnlink == "unknown"
		if strings.HasPrefix(extensions.emailChangeCase, "totp-change") {
			f.completionFault.factorProof = false
			f.completionFault.emailFactorUse = extensions.emailChangeCase == "totp-change-unknown-request"
			f.completionFault.emailVerification = extensions.emailChangeCase == "totp-change-unknown-confirm"
		}
		faultPool, err := database.Connect(ctx, database.Config{DSN: f.pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 4, Configure: func(pc *database.PoolConfig) error {
			pc.ConnConfig.DialFunc = f.completionFault.dial
			if f.verificationMFAHook != nil {
				pc.ConnConfig.Tracer = f.verificationMFAHook
			}
			if f.completionFault.emailPreparation || f.completionFault.emailVerification || f.completionFault.emailFactorUse || f.completionFault.registrationVerification || f.completionFault.phonePasswordReset || f.completionFault.socialLinkAttachment || f.completionFault.socialUnlink || f.completionFault.apiKeyExpiry {
				// Keep parameterized extended queries, but send their SQL rather
				// than a previously cached statement name to the fault boundary.
				pc.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
			}
			return nil
		}})
		if err != nil {
			t.Fatal("completion fault pool unavailable")
		}
		t.Cleanup(func() {
			bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if err := faultPool.Close(bounded); err != nil {
				t.Error("completion fault pool cleanup failed")
			}
		})
		deps.PostgreSQL = faultPool
	}
	configureReferencePreAuth(t, &c)
	configureReferenceSignin(t, &c)
	network := httptest.NewUnstartedServer(nil)
	t.Cleanup(network.Close)
	origin := "https://" + network.Listener.Addr().String()
	if extensions.passkeyHTTP || extensions.oauthProxyPreview || extensions.anonymizeOAuthProxy || extensions.sessionTransfer || extensions.bearerIssuance != nil || extensions.securityKeyEnrollment != nil || extensions.securityKeyAssertion != nil || extensions.signinCaptcha != nil && extensions.signinCaptcha.mfa || extensions.usernameSigninCaptcha != nil && extensions.usernameSigninCaptcha.mfa || extensions.phoneSigninCaptcha != nil && extensions.phoneSigninCaptcha.mfa {
		// These profiles require DNS deployment authority; only the TLS
		// listener is local. Requests below retain the selected Host.
		origin = referenceDNSOrigin
		if extensions.oauthProxyPreviewConsumer != nil {
			// A native browser must reach the same configured DNS origin without
			// replacing its requests or requiring a privileged port-443 listener.
			_, port, err := net.SplitHostPort(network.Listener.Addr().String())
			if err != nil {
				t.Fatal("resolve the fixture-owned browser listener", err)
			}
			origin += ":" + port
		}
	}
	c.OTP.PreAuth.Origin = origin
	c.Velocity.LeaseDuration = 10 * time.Second
	// These account graphs apply many selected histories as one operator run.
	// That setup run uses the shared fixture setup budget rather than the
	// velocity-only fixture's one-second budget. Native authentication/read
	// budgets stay capped.
	c.Velocity.PrimaryTimeout = referenceFixtureSetupTimeout(t)
	c.HTTPRate = &reference.HTTPRateConfiguration{Namespace: "reference-registration", IdentifierKey: [32]byte{1}, MaximumDuration: time.Second, Timeout: 500 * time.Millisecond, LockTimeout: 250 * time.Millisecond, RollbackTimeout: 250 * time.Millisecond}
	key, _ := session.NewBrowserDeviceKey(1, bytes.Repeat([]byte{107}, 32))
	cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
	c.HTTPPreAuth = &reference.HTTPPreAuthConfiguration{Lifetime: session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute}, Device: &session.BrowserDeviceConfig{Namespace: "reference-registration", Keys: []session.BrowserDeviceKey{key}, ActiveVersion: 1, Lifetime: 24 * time.Hour, Cookie: cookie}}
	resetRiskVersion := uint64(3)
	if extensions.emailRemoval || extensions.phoneRemoval != "" || extensions.phoneChange || extensions.phonePasswordReset {
		resetRiskVersion = 9
	}
	otpReplacementPrivacy := extensions.anonymizeNativeOTPReplacementOutput != nil
	otpActiveOutput := extensions.mfaOTPActiveCase == "anonymize-active-output"
	replacementCleanup := extensions.anonymizeMFAReplacementOutputCleanup
	mfaOTPRecovery := extensions.mfaOTPRemoval || extensions.mfaOTPReplacement != nil || otpReplacementPrivacy || replacementCleanup
	// Removal journeys expect exactly one HIBP-screened password reset after
	// the removal. The phone-removal stale-proof mode ends after its fresh
	// removal, before any reset, so it expects none.
	configureReferencePasswordResetPolicy(t, &c, origin, f.pool, resetRiskVersion, !extensions.factorRemoval && !extensions.oauthConfidentialOIDCTOTP && !extensions.oauthDeviceTOTP && !mfaOTPRecovery && !extensions.emailRemoval && extensions.phoneRemoval == "" && !extensions.phoneChange && !extensions.passkeyDeletion, extensions.factorRemoval || extensions.oauthConfidentialOIDCTOTP || extensions.oauthDeviceTOTP || mfaOTPRecovery || extensions.emailRemoval || extensions.phoneRemoval != "" || extensions.phoneChange || extensions.passkeyDeletion, extensions.factorRemovalReset || extensions.mfaOTPRemoval || extensions.emailRemoval || extensions.phoneRemoval != "" && extensions.phoneRemoval != "stale-proof")
	if extensions.userAnonymization {
		c.OTP.Store.UserPolicyNamespace = "identity-self"
		c.OTP.Signin.Profile.PolicyNamespace = "identity-self"
		c.PasswordSignin.Native.Profile.PolicyNamespace = "identity-self"
	}
	selectedReset := c.PasswordReset
	selectedResetHTTP := c.HTTPPasswordReset
	var selectedAuthorization authorization.Service = referenceRegistrationPolicy{}
	if journey := extensions.passkeySigninCaptcha; journey != nil {
		selectedAuthorization = referencePasskeySigninCaptchaPolicy{checks: &journey.checks}
	}
	if extensions.resetCaptcha != nil {
		selectedAuthorization = referenceResetCaptchaPolicy{checks: &extensions.resetCaptcha.checks}
	}
	if extensions.magicLinkCaptcha != nil {
		selectedAuthorization = referenceMagicLinkCaptchaPolicy{}
	}
	if extensions.signinCaptcha != nil {
		selectedAuthorization = referenceSigninCaptchaPolicy{checks: &extensions.signinCaptcha.checks}
	}
	if extensions.managedSigninCaptcha != nil {
		selectedAuthorization = extensions.managedSigninCaptcha.policy()
	}
	if extensions.otpSigninCaptcha != nil {
		selectedAuthorization = referenceOTPSigninCaptchaHTTPSPolicy{}
	}
	if extensions.otpSendCaptcha != nil {
		selectedAuthorization = referenceOTPSendCaptchaHTTPSPolicy{}
	}
	if extensions.sessionSelfDeviceList {
		selectedAuthorization = referenceSelfSessionListPolicy{}
	}
	if extensions.sessionCookieLabel {
		selectedAuthorization = referenceCookieLabelPolicy{}
	}
	if refreshConfigured {
		selectedAuthorization = referenceSessionRefreshPolicy{}
	}
	if extensions.sessionTransfer {
		selectedAuthorization = referenceSessionTransferPolicy{}
	}
	if extensions.bearerIssuance != nil {
		selectedAuthorization = referenceBearerIssuancePolicy{}
	}
	if extensions.sessionAccountSets {
		selectedAuthorization = referenceAccountSetPolicy{}
	}
	var adminSessionListPolicy *referenceAdminSessionListPolicy
	if extensions.adminSessionListHTTP {
		adminSessionListPolicy = &referenceAdminSessionListPolicy{}
		selectedAuthorization = adminSessionListPolicy
	}
	var adminSessionRevokePolicy *referenceAdminSessionRevokePolicy
	if extensions.adminSessionRevokeHTTP {
		adminSessionRevokePolicy = &referenceAdminSessionRevokePolicy{}
		selectedAuthorization = adminSessionRevokePolicy
	}
	var adminSessionRevokeAllPolicy *referenceAdminSessionRevokeAllPolicy
	if extensions.adminSessionRevokeAllHTTP {
		adminSessionRevokeAllPolicy = &referenceAdminSessionRevokeAllPolicy{}
		selectedAuthorization = adminSessionRevokeAllPolicy
	}
	var adminMFARecoveryIssuePolicy *referenceAdminMFARecoveryIssuePolicy
	securityKeyAdminReset := extensions.securityKeyAssertion != nil && extensions.securityKeyAssertion.adminReset
	if extensions.adminMFARecoveryIssueGo || securityKeyAdminReset {
		adminMFARecoveryIssuePolicy = &referenceAdminMFARecoveryIssuePolicy{}
		selectedAuthorization = adminMFARecoveryIssuePolicy
	}
	if securityKeyAdminReset {
		extensions.securityKeyAssertion.adminResetPolicy = adminMFARecoveryIssuePolicy
	}
	var apiKeyDeleteExpiredPolicy *referenceAPIKeyDeleteExpiredPolicy
	if extensions.apiKeyDeleteExpiredHTTPS {
		apiKeyDeleteExpiredPolicy = &referenceAPIKeyDeleteExpiredPolicy{}
		selectedAuthorization = apiKeyDeleteExpiredPolicy
	}
	var userStatusPolicy *referenceUserStatusAdministrationPolicy
	if extensions.userStatusAdministration {
		userStatusPolicy = &referenceUserStatusAdministrationPolicy{}
		selectedAuthorization = userStatusPolicy
	}
	var adminPasswordSetPolicy *referenceAdminPasswordSetPolicy
	if extensions.adminPasswordSet || extensions.adminPasswordSetHTTP != nil {
		adminPasswordSetPolicy = &referenceAdminPasswordSetPolicy{keyed: extensions.adminPasswordSetHTTP != nil}
		selectedAuthorization = adminPasswordSetPolicy
	}
	var userAnonymizationPolicy *referenceUserAnonymizationPolicy
	// anonymizeSSOIssuer is the enterprise provider the anonymization target
	// signs in through.
	var anonymizeSSOIssuer *referenceEnterpriseIssuer
	if extensions.userAnonymization {
		userAnonymizationPolicy = &referenceUserAnonymizationPolicy{organizations: extensions.anonymizeOrganizationSelectionSnapshots || extensions.anonymizeSSORecoverySessions || extensions.anonymizeSSO}
		selectedAuthorization = userAnonymizationPolicy
	}
	var privacyArchiveHoldPolicy *referencePrivacyArchiveHoldAdministrationPolicy
	if extensions.privacyArchiveHolds {
		privacyArchiveHoldPolicy = &referencePrivacyArchiveHoldAdministrationPolicy{}
		// The combined archive-erasure witness starts with a never-held
		// subject and exercises the actual anonymization administrator.
		if !extensions.userAnonymization {
			selectedAuthorization = privacyArchiveHoldPolicy
		}
	}
	if extensions.oauthDevice {
		selectedAuthorization = referenceDevicePolicy{}
	}
	var oidcManager *referenceConfidentialOIDCPolicy
	consentReadsSelected := extensions.oauthConfidentialOIDCConsentReads || extensions.oauthConfidentialOIDCConsentDelete || extensions.oauthConfidentialOIDCConsentUpdate
	publicOIDCSelected := extensions.oauthPublicOIDC || extensions.oauthPublicOIDCEmail || extensions.oauthPublicOIDCProfile || extensions.oauthPublicOIDCLogout || extensions.oauthPublicOIDCSilent || extensions.oauthPublicOIDCFresh || extensions.oauthPublicOIDCAccountSelection || extensions.oauthPublicPairwiseUpdate != nil
	updateClient := extensions.oauthOIDCClientUpdate != nil && extensions.oauthOIDCClientUpdate.selected || extensions.oauthPublicPairwiseUpdate != nil
	deleteClient := extensions.oauthOIDCClientDelete != nil && extensions.oauthOIDCClientDelete.selected
	issuerOIDCSelected := publicOIDCSelected || extensions.oauthConfidentialOIDC || extensions.oauthConfidentialOIDCHumanExchange || extensions.oauthConfidentialOIDCLogout || extensions.oauthConfidentialOIDCPairwise || extensions.oauthConfidentialOIDCEmail || extensions.oauthConfidentialOIDCProfile || consentReadsSelected || extensions.oauthConfidentialOIDCClientReads || extensions.oauthServerDiscovery || extensions.oauthResourceAccess != nil || extensions.oauthOIDCAuthenticatedPublicClient || extensions.oauthOIDCClientCreate != nil || extensions.oauthOIDCClientUpdate != nil || extensions.oauthOIDCClientDelete != nil || extensions.oauthOIDCClientRotateSecret
	issuerOIDCSelected = issuerOIDCSelected || extensions.oauthConfidentialOIDCPhone
	if issuerOIDCSelected {
		oidcManager = &referenceConfidentialOIDCPolicy{profile: extensions.oauthConfidentialOIDCProfile || extensions.oauthPublicOIDCProfile, consentReads: consentReadsSelected,
			consentDelete: extensions.oauthConfidentialOIDCConsentDelete, consentUpdate: extensions.oauthConfidentialOIDCConsentUpdate,
			clientReads:  extensions.oauthConfidentialOIDCClientReads,
			clientUpdate: updateClient, clientDelete: deleteClient, clientRotateSecret: extensions.oauthOIDCClientRotateSecret}
		selectedAuthorization = oidcManager
		if extensions.oauthPublicOIDCAccountSelection || extensions.oauthPairwiseAccountSelection {
			selectedAuthorization = referenceOIDCAccountSelectionPolicy{base: oidcManager}
		}
		if witness := extensions.oauthDynamicRegistration; witness != nil && witness.selected {
			selectedAuthorization = referenceDynamicRegistrationPolicy{Service: oidcManager, platform: referenceOIDCOwner}
		}
		if extensions.oauthConfidentialOIDCHumanExchange {
			selectedAuthorization = referenceHumanExchangePolicy{browser: oidcManager}
		}
	}
	if extensions.oauthSessionAccess {
		selectedAuthorization = referenceSessionAccessPolicy{}
	}
	var socialPolicy *referenceSocialOIDCPolicy
	if extensions.socialOIDC || extensions.socialProviderRefresh != "" || extensions.socialProviderUnlinkRemote != "" {
		socialPolicy = &referenceSocialOIDCPolicy{}
		selectedAuthorization = socialPolicy
	}
	oneTapSelected := extensions.oneTapPopup || extensions.oneTapRedirect || extensions.oneTapAssertion || extensions.oneTapSignup
	// The One Tap anonymization row composes One Tap storage only: it keeps
	// the anonymization authorization and journeys and drives no One Tap route.
	if oneTapSelected && !extensions.anonymizeOneTap {
		selectedAuthorization = referenceOneTapPopupPolicy{}
		if extensions.oneTapLink != nil {
			selectedAuthorization = referenceOneTapLinkPolicy{}
		}
	}
	var apiKeyAdministratorPolicy *referenceAPIKeyAdministratorPolicy
	var apiKeyAdministrativeRevocationPolicy *referenceAPIKeyAdministrativeRevocationPolicy
	if extensions.apiKey {
		selectedAuthorization = referenceAPIKeyPolicy{}
		if extensions.apiKeyAdministratorMetadata {
			apiKeyAdministratorPolicy = &referenceAPIKeyAdministratorPolicy{}
			selectedAuthorization = apiKeyAdministratorPolicy
		}
		if extensions.apiKeyAdministrativeRevocation {
			apiKeyAdministrativeRevocationPolicy = &referenceAPIKeyAdministrativeRevocationPolicy{}
			selectedAuthorization = apiKeyAdministrativeRevocationPolicy
		}
		if proof := extensions.apiKeyLegacyAdministrator; proof != nil {
			selectedAuthorization = proof.policy
		}
		if fixture := extensions.apiKeyNarrowing; fixture != nil {
			selectedAuthorization = fixture.policy
		}
	}
	if extensions.oauthUserAPIKeyExchange {
		selectedAuthorization = referenceOAuthUserAPIKeyExchangePolicy{}
	}
	if extensions.oauthLegacyUserAPIKeyExchange {
		selectedAuthorization = referenceOAuthLegacyUserAPIKeyExchangePolicy{}
	}
	// The user-anonymization policy already delegates organization actions to
	// referenceOrganizationPolicy, so it stays selected with organizations.
	// The security-key reset policy delegates organization actions itself.
	if (extensions.organization || extensions.organizationBearerSelection() || extensions.enforcementAdminAdmission || extensions.organizationMFAInvitationMine != nil) && userAnonymizationPolicy == nil && !securityKeyAdminReset {
		selectedAuthorization = referenceOrganizationPolicy{}
	}
	if extensions.organizationFields != nil {
		selectedAuthorization = &referenceOrganizationFieldsPolicy{delegate: selectedAuthorization, fixture: extensions.organizationFields}
	}
	if extensions.organizationTeamFields != nil {
		selectedAuthorization = &referenceOrganizationTeamFieldsPolicy{fixture: extensions.organizationTeamFields}
	}
	if extensions.organizationActiveRoleHTTP {
		selectedAuthorization = &organizationActiveRoleHTTPPolicy{delegate: selectedAuthorization}
	}
	if extensions.oauthMembershipSessionAccess {
		selectedAuthorization = referenceMembershipSessionAccessPolicy{}
	}
	if extensions.ssoProviderUpdateHTTPS {
		selectedAuthorization = referenceSSOProviderUpdateSetupPolicy{}
	}
	if extensions.ssoDomainVerificationHTTPS {
		selectedAuthorization = referenceSSODomainSetupPolicy{}
	}
	if extensions.ssoProviderCredentialsHTTPS || extensions.ssoProviderCredentialsOAuth2HTTPS || extensions.ssoProviderCredentialsSAMLHTTPS {
		selectedAuthorization = referenceEnterpriseOIDCPolicy{
			allowOAuth2: extensions.ssoProviderCredentialsOAuth2HTTPS,
			allowSAML:   extensions.ssoProviderCredentialsSAMLHTTPS,
		}
	}
	if extensions.ssoProviderDeletionHTTPS {
		selectedAuthorization = referenceSSOProviderDeletionSetupPolicy{
			sessionCache:   extensions.ssoProviderDeletionSessionCache || extensions.ssoProviderDeletionFinalization,
			oidcCredential: extensions.ssoProviderDeletionOIDCCredential || extensions.ssoProviderDeletionFinalization,
			finalization:   extensions.ssoProviderDeletionFinalization,
		}
	}
	if extensions.ssoProviderDisableHTTPS != "" {
		selectedAuthorization = referenceSSOProviderDisableSetupPolicy{}
	}
	if extensions.ssoProviderEnableHTTPS {
		selectedAuthorization = referenceEnterpriseOIDCPolicy{allowOAuth2: extensions.ssoProviderEnableProtocol == "oauth2", allowSAML: extensions.ssoProviderEnableProtocol == "saml"}
		if extensions.ssoProviderEnableProtocol == "oidc" {
			selectedAuthorization = referenceDirectoryProviderSourceAdoptionSetupPolicy{}
		}
	}
	if extensions.ssoProviderRegisterOIDCHTTPS || extensions.ssoProviderRegisterOAuthHTTPS != "" || extensions.ssoProviderRegisterSAMLHTTPS != "" {
		selectedAuthorization = referenceEnterpriseOIDCPolicy{allowOAuth2: extensions.ssoProviderRegisterOAuthHTTPS != "", allowSAML: extensions.ssoProviderRegisterSAMLHTTPS != ""}
	}
	if extensions.ssoProviderInventoryHTTPS {
		selectedAuthorization = referenceEnterpriseOIDCPolicy{allowOAuth2: true}
	}
	if extensions.directorySync {
		selectedAuthorization = referenceDirectoryPolicy{}
	}
	if extensions.enterpriseOIDC || extensions.enterpriseOAuth2 || extensions.enterpriseSAML {
		selectedAuthorization = referenceEnterpriseOIDCPolicy{allowLink: extensions.enterpriseOIDCLink,
			allowOAuth2: extensions.enterpriseOAuth2 || extensions.enterpriseOAuth2Upgrade, allowSAML: extensions.enterpriseSAML,
			allowSAMLLogout:      extensions.enterpriseSAMLIDPLogout,
			allowSAMLLogoutStart: extensions.enterpriseSAMLSPLogout != "",
			allowSAMLLogoutRelay: extensions.enterpriseSAMLSPLogout == "redirect-relay"}
		if extensions.enterpriseOIDCLogout {
			selectedAuthorization = referenceEnterpriseOIDCLogoutPolicy{referenceEnterpriseOIDCPolicy: referenceEnterpriseOIDCPolicy{}}
		}
	}
	if extensions.organizationKey {
		selectedAuthorization = referenceOrganizationKeyPolicy{}
	}
	if fixture := extensions.apiKeyUserDeletion; fixture != nil {
		selectedAuthorization = fixture.policy
	}
	if fixture := extensions.organizationArchiveKeys; fixture != nil {
		selectedAuthorization = fixture.policy
	}
	if extensions.organizationDeletionOrganizationKeys {
		selectedAuthorization = &referenceOrganizationArchivePolicy{}
	}
	if extensions.oauthOrganizationAPIKeyExchange {
		selectedAuthorization = referenceOAuthOrganizationAPIKeyExchangePolicy{}
	}
	if extensions.organizationTeams {
		selectedAuthorization = referenceOrganizationTeamsPolicy{}
	}
	if extensions.organizationRoles {
		selectedAuthorization = referenceOrganizationRolesPolicy{}
	}
	if extensions.emailSignin == "changed" {
		selectedAuthorization = &otpSigninFactorChangePolicy{pool: f.pool}
	}
	if extensions.username {
		// With the OIDC issuer selected, the username policy defers every
		// other decision to the issuer's policy, so its manager can register
		// clients.
		var next authorization.Service
		if oidcManager != nil {
			next = oidcManager
		}
		selectedAuthorization = referenceUsernamePolicy{next: next}
	}
	if captcha := extensions.usernameSignupCaptcha; captcha != nil {
		selectedAuthorization = captcha.authorizer()
	}
	if captcha := extensions.usernameSigninCaptcha; captcha != nil {
		selectedAuthorization = referenceUsernameSigninCaptchaPolicy{checks: &captcha.checks}
	}
	if extensions.phonePassword || extensions.phoneOTP != "" {
		// As for username: defer decisions it doesn't own to the issuer's
		// policy when the OIDC issuer is selected.
		var next authorization.Service
		if oidcManager != nil {
			next = oidcManager
		}
		selectedAuthorization = referencePhoneSigninPolicy{anonymization: userAnonymizationPolicy, next: next}
	}
	if extensions.phoneSigninCaptcha != nil {
		selectedAuthorization = referencePhoneSigninCaptchaPolicy{checks: &extensions.phoneSigninCaptcha.checks}
	}
	if extensions.phoneOTPCaptcha != nil {
		selectedAuthorization = referencePhoneOTPCaptchaPolicy{}
	}
	if extensions.phonePasswordReset {
		policy := referencePhonePasswordResetPolicy{}
		if extensions.anonymizePhoneResetCompletionOutputs {
			policy.anonymization = userAnonymizationPolicy
		}
		selectedAuthorization = policy
	}
	if extensions.verificationSignin == "totp-original-expiry" {
		f.verificationMFAOriginalExpiry = &verificationMFAOriginalExpiryPolicy{pool: f.pool}
		selectedAuthorization = f.verificationMFAOriginalExpiry
	}
	if strings.HasPrefix(extensions.verificationSignin, "totp-late-") {
		f.verificationMFALateAuthority = &verificationMFALateAuthorityPolicy{pool: f.pool, mode: extensions.verificationSignin}
		selectedAuthorization = f.verificationMFALateAuthority
	}
	if extensions.verificationSignin == "totp-withdrawn-parent" {
		f.verificationMFAWithdrawnParent = &verificationMFAWithdrawnParentPolicy{pool: f.pool}
		selectedAuthorization = f.verificationMFAWithdrawnParent
	}
	var verificationExpiryClock *verificationSigninExpiryClock
	if strings.HasPrefix(extensions.verificationSignin, "policy-denied") {
		selectedAuthorization = verificationSigninDenyPolicy{}
	}
	if extensions.verificationSignin == "policy-outage" || extensions.verificationSignin == "policy-stale" {
		selectedAuthorization = verificationSigninOutagePolicy{stale: extensions.verificationSignin == "policy-stale"}
	}
	if extensions.verificationSignin == "late-factor" {
		selectedAuthorization = verificationSigninLateFactorPolicy{pool: f.pool}
	}
	if strings.HasPrefix(extensions.verificationSignin, "late-issuer-expiry") {
		verificationExpiryClock = &verificationSigninExpiryClock{}
		selectedAuthorization = verificationSigninExpiryPolicy{clock: verificationExpiryClock}
	}
	if extensions.administrativeEmailQueries || extensions.administrativeEmailRemoval {
		f.adminEmailGrant = &administrativeEmailGrant{removal: extensions.administrativeEmailRemoval}
		selectedAuthorization = f.adminEmailGrant
	}
	if extensions.impersonation {
		selectedAuthorization = referenceImpersonationPolicy{}
	}
	var impersonationDenialPolicy *referenceImpersonationDenialPolicy
	if extensions.impersonationDenial {
		impersonationDenialPolicy = &referenceImpersonationDenialPolicy{}
		selectedAuthorization = impersonationDenialPolicy
	}
	var impersonationQuorumPolicy *referenceImpersonationQuorumPolicy
	if extensions.impersonationQuorum {
		impersonationDenialPolicy = &referenceImpersonationDenialPolicy{}
		impersonationQuorumPolicy = &referenceImpersonationQuorumPolicy{denial: impersonationDenialPolicy}
		selectedAuthorization = impersonationQuorumPolicy
	}
	var impersonationConfigurablePolicy *referenceImpersonationConfigurablePolicy
	if extensions.impersonationConfigurable {
		impersonationConfigurablePolicy = &referenceImpersonationConfigurablePolicy{}
		selectedAuthorization = impersonationConfigurablePolicy
	}
	var impersonationRevocationPolicy *referenceImpersonationRevocationPolicy
	if extensions.impersonationRevocation {
		impersonationRevocationPolicy = &referenceImpersonationRevocationPolicy{}
		selectedAuthorization = impersonationRevocationPolicy
	}
	var impersonationKeyedRequestPolicy *referenceImpersonationKeyedRequestPolicy
	if extensions.impersonationKeyedRequest || extensions.impersonationKeyedApproval {
		impersonationKeyedRequestPolicy = &referenceImpersonationKeyedRequestPolicy{}
		selectedAuthorization = impersonationKeyedRequestPolicy
	}
	var impersonationTypedPolicy *referenceImpersonationTypedPolicy
	var impersonationTypedDisclosure *referenceImpersonationTypedDisclosure
	if extensions.impersonationTyped {
		impersonationTypedPolicy = &referenceImpersonationTypedPolicy{}
		impersonationTypedDisclosure = &referenceImpersonationTypedDisclosure{}
		selectedAuthorization = impersonationTypedPolicy
	}
	field := "name"
	if extensions.oauthConfidentialOIDCProfile || extensions.oauthPublicOIDCProfile || extensions.profileUpdateHTTP {
		field = "display_tag" // The native profile reserves the canonical name field.
	}
	if fixture := extensions.trustedDeviceUse; fixture != nil {
		selectedAuthorization = referenceTrustedDeviceUsePolicy{base: selectedAuthorization, fixture: fixture}
	}
	if extensions.phoneOTPRefreshCheck || extensions.passwordTOTPRefreshCheck || extensions.passwordOTPRotation != nil || extensions.passwordOTPRefresh != nil || extensions.passwordRecoveryRotation != nil || extensions.passwordRecoveryRefresh != nil {
		// Signin and cookie refresh require independent authorization.
		// Preserve the genuine signin policy when adding refresh.
		selectedAuthorization = referenceSessionRefreshPolicy{fallback: selectedAuthorization}
	}
	if witness := extensions.organizationMFAReadHTTP; witness != nil {
		selectedAuthorization = witness.authorize(selectedAuthorization)
	}
	var organizationCookieReadHTTP organizationCookieReadHTTPSelection
	if extensions.organizationPasskeyReadHTTP != nil {
		organizationCookieReadHTTP = extensions.organizationPasskeyReadHTTP
	} else if extensions.organizationOAuthReadHTTP != nil {
		organizationCookieReadHTTP = extensions.organizationOAuthReadHTTP
	}
	if organizationCookieReadHTTP != nil {
		selectedAuthorization = organizationCookieReadHTTP.authorize(selectedAuthorization)
	}
	if extensions.profileUpdateHTTP {
		selectedAuthorization = referenceProfileUpdatePolicy{base: selectedAuthorization}
	}
	if extensions.emailOTPReset != nil {
		selectedAuthorization = referenceEmailOTPResetPolicy{base: selectedAuthorization}
	}
	if extensions.canonicalSessionFamilyCache != nil {
		selectedAuthorization = referenceSessionFamilyCachePolicy{fallback: selectedAuthorization}
	}
	if fixture := extensions.emailOTPSendDelivery; fixture != nil && fixture.receipt != nil {
		selectedAuthorization = fixture.receipt.authorize(selectedAuthorization)
	}
	if receipt := extensions.deliveryReceipt; receipt != nil {
		selectedAuthorization = receipt.authorize(selectedAuthorization)
	}
	if receipt := f.deliveryCompletionReceipt; receipt != nil {
		selectedAuthorization = receipt.authorize(selectedAuthorization)
	}
	if fixture := extensions.emailOTPSendDelivery; fixture != nil && fixture.reconcile != nil {
		selectedAuthorization = fixture.reconcile.authorize(selectedAuthorization)
	}
	if extensions.signinOracle {
		f.signinOracle = &signinOracleToggle{base: selectedAuthorization}
		selectedAuthorization = f.signinOracle
	}
	calls := configureReferenceRegistrationWithField(t, &c, origin, field, selectedAuthorization)
	var organizationSelectionConfig *reference.StoreConfiguration
	var socialIssuer *referenceSocialOIDCIssuer
	var refreshFixture *referenceProviderRefreshFixture
	if extensions.socialProviderRefresh != "" || extensions.socialProviderUnlinkRemote != "" {
		refreshFixture = configureReferenceProviderRefresh(t, &c, origin, extensions.socialProviderRefresh, extensions.socialProviderUnlinkRemote)
		if extensions.socialProviderUnlinkRemote == "" && !extensions.socialProviderAccessToken && !extensions.socialProviderAccessTokenHTTPS &&
			(!extensions.socialProviderInfoHTTPS || extensions.socialProviderRefreshHTTPS) {
			c.SocialOAuth.Refresh = &reference.SocialOAuthRefreshConfiguration{ProviderIDs: []string{refreshFixture.provider.ID()}}
		}
		if extensions.socialProviderAccessTokenHTTPS {
			c.SocialOAuth.AccessTokenRate = referenceDenyDirectProviderAccessTokenRate{}
		} else if extensions.socialProviderAccessToken {
			c.SocialOAuth.AccessTokenRate = &referenceProviderAccessTokenRate{}
		}
		if extensions.socialProviderRefreshHTTPS || extensions.socialProviderInfoHTTPS || extensions.socialProviderAccessTokenHTTPS {
			c.HTTPSocialOAuth = &reference.HTTPSocialOAuthConfiguration{
				Refresh: extensions.socialProviderRefreshHTTPS, ProviderInfo: extensions.socialProviderInfoHTTPS, AccessToken: extensions.socialProviderAccessTokenHTTPS,
			}
		}
	}
	if extensions.socialOIDC {
		socialPolicy.actor = authorization.SubjectID(c.PasswordSignup.PreAuth.ActorID)
		socialOrigin := origin
		if extensions.socialOIDCHTTPForeignOrigin {
			socialOrigin = "https://other-origin.example"
			c.PasswordSignin.Native.Origins = append(c.PasswordSignin.Native.Origins, socialOrigin)
		}
		var registeredProxy []string
		if extensions.oauthProxyPreview {
			registeredProxy = []string{"https://production.example/oauth2/callback/proxy"}
		}
		socialIssuer = configureReferenceSocialOIDC(t, &c, socialOrigin, extensions.socialOIDCLinkOnly, extensions.socialOIDCPostAuth, registeredProxy...)
		if extensions.socialOIDCLinkToken {
			c.HTTPSocialOAuth.LinkToken = true
			rejectReferenceLinkToken(t, &c, extensions.socialOIDCLinkTokenReject)
		}
		if extensions.socialNativeTokenOptionalExpiry {
			c.SocialOAuth.RetainRefreshHistory = true
		}
		if fixture := extensions.socialDiscord; fixture != nil {
			configureReferenceSocialDiscord(t, &c, socialOrigin, fixture)
		}
		if fixture := extensions.socialOAuth2HTTP; fixture != nil {
			fixture.configure(t, &c, socialOrigin)
		}
		if socialRollbackClock != nil {
			c.SocialOAuth.Issuer.Crypto.Clock = socialRollbackClock.now
			c.PasswordSignup.Preparation.Clock = socialRollbackClock.now
		}
		if extensions.socialOIDCFailure == socialExchangeUnknown || extensions.socialOIDCFailure == socialAttachedProofExpiry || extensions.socialOIDCFailure == socialAttachedRPExpiry || extensions.socialOIDCFailure == socialProviderDenialRollback {
			c.SocialOAuth.Coordinator.LeaseDuration = 3 * time.Second
		}
		if extensions.socialOIDCFailure == socialAttachedRPExpiry {
			c.SocialOAuth.StateLifetime = time.Minute
		}
	}
	if extensions.apiKey && !extensions.apiKeyUpgrade {
		configureReferenceAPIKey(t, &c, origin)
		if extensions.organizationDeletionOrganizationKeys {
			c.APIKey.OrganizationOwned, c.HTTPAPIKey.OrganizationOwned = true, true
		}
		if extensions.apiKeyNarrowing != nil {
			configureReferenceAPIKeyNarrowing(&c)
		}
		if extensions.apiKeyQuotaReduction || extensions.apiKeyQuotaCacheReduction || extensions.apiKeyRetainedManagement {
			configureReferenceAPIKeyQuotaReduction(t, &c)
		}
		if extensions.apiKeyValkeyProjection || extensions.apiKeyValkeyRetained {
			configureReferenceAPIKeyValkeyQuota(t, &c)
		}
		if extensions.oauthUserAPIKeyExchange {
			configureReferenceOAuthUserAPIKeySource(t, &c, origin)
		}
	}
	var enforcementOrganization *reference.OrganizationConfiguration
	// The bearer MFA journeys compose organizations without the cookie
	// organization journey, which would replace their password/MFA sign-in.
	if extensions.organization || extensions.organizationBearerSelection() {
		configureReferenceOrganization(t, &c, origin)
		if extensions.organizationRecipientDetailHTTP {
			c.HTTPOrganization.RecipientInvitationDetails = true
		}
		if extensions.organizationActiveSelection || extensions.organizationActiveRoleHTTP {
			// This graph only registers the real user. The second graph selects
			// its own exact set/get endpoints with the genuine bearer profile.
			c.HTTPOrganization = nil
		}
	}
	if extensions.enforcementAdminAdmission || extensions.anonymizeSSORecoverySessions {
		enforcementOrganization = referenceEnforcementOrganizationConfiguration(t, c, origin)
	}
	if extensions.ssoProviderUpdateHTTPS || extensions.ssoProviderCredentialsHTTPS || extensions.ssoProviderCredentialsOAuth2HTTPS || extensions.ssoProviderCredentialsSAMLHTTPS || extensions.ssoProviderDeletionHTTPS || extensions.ssoProviderDisableHTTPS != "" || extensions.ssoProviderEnableHTTPS || extensions.ssoProviderRegisterOIDCHTTPS || extensions.ssoProviderRegisterOAuthHTTPS != "" || extensions.ssoProviderRegisterSAMLHTTPS != "" {
		c.Organization = referenceOrganizationCore(t, c)
	}
	if extensions.ssoProviderDeletionOrganization {
		c.Organization.Core.DynamicRoles = organization.DynamicRoleConfig{Version: 1, MaximumRoles: 10,
			Catalog: []organization.Permission{{ID: "document-read", Action: "document.read", ResourceType: "document"}}}
	}
	if extensions.ssoProviderDeletionAuthorizationCache || extensions.ssoProviderDeletionFinalization {
		c.Organization.Core.DynamicRoles = referenceAuthorizationCacheRoles()
	}
	if extensions.ssoProviderInventoryHTTPS {
		c.Organization = referenceOrganizationCore(t, c)
	}
	if extensions.ssoDomainVerificationHTTPS {
		c.Organization = referenceOrganizationCore(t, c)
	}
	var scimBulkSource *referenceDirectorySCIMSource
	if extensions.scimBulk || extensions.scimManagedCreate || extensions.scimManagedUsersList || extensions.scimManagedUsersGet || extensions.scimManagedUsersCreate || extensions.scimManagedUsersDelete || extensions.scimManagedUsersPatch || extensions.scimManagedUsersReplace || extensions.scimManagedUsersSearch || extensions.scimManagedGroupsRead || extensions.scimManagedGroupsSearch || extensions.scimManagedGroupsCreate || extensions.scimManagedGroupsReplace || extensions.scimManagedGroupsPatch || extensions.scimManagedGroupsDelete || extensions.scimManagedRootSearch {
		source := configureReferenceSCIMBulk(t, &c, deps, origin)
		scimBulkSource = &source
		if extensions.scimBulkUserAddresses != nil {
			c.SCIMBulk.UserAddresses = true
		}
		if extensions.scimBulkUserEmployment != nil {
			c.SCIMBulk.UserEmployment = true
		}
		if !extensions.scimBulk {
			c.SCIMBulk = nil
			c.HTTPOrganization = nil
		}
		if extensions.scimManagedRead || extensions.scimBulk && extensions.scimManagedCreate {
			configureReferenceSCIMManagedRead(t, &c, source)
		}
	}
	var directoryGroupSource, directoryUserSource, directorySCIMStartSource *referenceDirectorySCIMSource
	if extensions.directorySyncSCIMStart {
		source := configureReferenceDirectorySyncSCIMStart(t, &c, deps, origin)
		directorySCIMStartSource = &source
	} else if extensions.directorySync {
		configureReferenceDirectorySync(t, &c, origin, extensions.directorySyncStandalone)
		if extensions.directoryGroupApply || extensions.directoryGroupRoleApply || extensions.directoryMixedApply {
			source := configureReferenceDirectoryGroupApply(t, &c, deps)
			directoryGroupSource = &source
			if extensions.directoryGroupRoleApply || extensions.directoryMixedApply {
				configureReferenceDirectoryGroupRoles(&c)
			}
			if extensions.directoryMixedApply {
				c.DirectorySync.GroupSource.Mixed = &reference.DirectoryMixedConfiguration{}
			}
		}
		if extensions.directoryUserApply {
			source := configureReferenceDirectoryUserApply(t, &c, deps)
			directoryUserSource = &source
		}
	}
	if extensions.organizationKey && !extensions.organizationKeyUpgrade {
		configureReferenceOrganizationKey(t, &c, origin)
		if extensions.organizationAPIKeyValkeyProjection || extensions.organizationAPIKeyValkeyRetained {
			configureReferenceAPIKeyValkeyQuota(t, &c)
		}
		if extensions.oauthOrganizationAPIKeyExchange {
			configureReferenceOAuthOrganizationAPIKeySource(t, &c, origin)
		}
	}
	if extensions.organizationKey && extensions.organizationKeyUpgrade {
		configureReferenceAPIKey(t, &c, origin)
	}
	if extensions.organizationArchiveKeys != nil {
		configureReferenceOrganizationArchiveKeys(t, &c, origin)
	}
	if extensions.organizationTeams {
		c.Organization.Core.Teams = organization.TeamConfig{Version: 1, MaximumTeams: 10, MaximumMembers: 100}
		c.HTTPOrganization.TeamMemberAdd, c.HTTPOrganization.TeamMemberRemove = true, true
		c.HTTPOrganization.TeamListMine, c.HTTPOrganization.TeamMemberList = true, true
	}
	if extensions.organizationActiveTeam || extensions.organizationMFATeam {
		c.Organization.ActiveTeamSelection = true
		c.HTTPOrganization.ActiveTeamSet = true
	}
	if extensions.organizationMFATeam || extensions.organizationBearerSelection() {
		// The cookie MFA graph also composes active organization selection and
		// installs its record suffix; its cookie sessions still cannot select.
		c.Organization.ActiveSelection = true
	}
	if extensions.organizationTeamCRUD {
		c.Organization.Core.Teams.LifecycleVersion = 1
		c.HTTPOrganization.TeamCreate, c.HTTPOrganization.TeamUpdate = true, true
		c.HTTPOrganization.TeamDelete, c.HTTPOrganization.TeamList = true, true
	}
	if extensions.organizationRoles {
		c.Organization.Core.Teams = organization.TeamConfig{Version: 1, MaximumTeams: 10, MaximumMembers: 100, LifecycleVersion: 1}
		c.Organization.Core.DynamicRoles = organization.DynamicRoleConfig{Version: 1, MaximumRoles: 10, TeamBindingsVersion: 1, Catalog: []organization.Permission{{ID: "document-read", Action: "document.read", ResourceType: "document"}}}
		c.HTTPOrganization.RoleCreate, c.HTTPOrganization.RoleUpdate, c.HTTPOrganization.RoleDelete, c.HTTPOrganization.RoleGet, c.HTTPOrganization.RoleList = true, true, true, true, true
		c.Organization.DirectRoleBindings = extensions.organizationBindings
		c.Organization.TeamRoleBindings = extensions.organizationTeamBindings || extensions.organizationRoleDirectory
		c.HTTPOrganization.RoleListDirectory = extensions.organizationRoleDirectory
		if extensions.organizationRoleDirectory {
			c.Organization.MemberRoles = true
			c.HTTPOrganization.MemberUpdate, c.HTTPOrganization.MemberUpdateRoles = true, true
		}
		c.HTTPOrganization.PermissionCheck = extensions.organizationBindings || extensions.organizationTeamBindings
	}
	if extensions.organizationExpiry {
		c.Organization.Invitations.Policy.ExpirationReasons = []identity.PolicyReason{"security-withdrawal", "administrative-cleanup"}
		c.HTTPOrganization.InvitationExpire = true
	}
	if extensions.administrativeEmailQueries {
		c.Email = &reference.EmailConfiguration{Addresses: referenceEmailQueryConfiguration()}
		c.Email.Addresses.AdministrativeAudit = &reference.EmailAddressAuditConfiguration{MaximumDuration: time.Second}
		c.HTTPEmailAddresses = &reference.HTTPEmailAddressesConfiguration{Get: true, List: true, AdministrativeTargets: true}
	}
	if extensions.factorRemoval || extensions.oauthConfidentialOIDCTOTP || extensions.oauthDeviceTOTP || mfaOTPRecovery || extensions.emailRemoval || extensions.phoneRemoval != "" || extensions.phoneChange || extensions.passkeyDeletion || extensions.resetCaptcha != nil || extensions.anonymizeQueuedResetDelivery || extensions.anonymizePasswordResetCompletionOutputs || extensions.anonymizePasswordResetRequestOutputs {
		c.PasswordReset = selectedReset
		c.PasswordReset.Native.Coordinator.QueryPolicy = c.OTP.Signin.Coordinator.QueryPolicy
		c.PasswordReset.Native.Coordinator.AdmissionPolicy = c.OTP.Signin.Coordinator.QueryPolicy
		c.PasswordReset.Native.Request.RequestKeys.Policy = c.OTP.RequestKeys.Policy
		c.PasswordReset.Native.AuthorizationNamespace = c.OTP.Store.UserPolicyNamespace
		if (extensions.resetCaptcha != nil || extensions.anonymizeQueuedResetDelivery || extensions.anonymizePasswordResetCompletionOutputs || extensions.anonymizePasswordResetRequestOutputs) && c.PasswordReset.Native.CollectReset == nil {
			// These profiles always compose the real completion owner.
			var expectedScreeningCalls int32
			if extensions.anonymizePasswordResetCompletionOutputs {
				expectedScreeningCalls = 1
			}
			if extensions.anonymizePasswordResetCompletionOutputDurable != nil {
				c.PasswordReset.Native.CollectReset = referenceHIBPScreeningWithCandidates(t, c.PasswordReset.Native.Screening.Policy, f.pool,
					[]string{"synthetic-reference-intermediate-password", "synthetic-reference-new-password"}, 2)
			} else {
				c.PasswordReset.Native.CollectReset = referenceHIBPScreening(t, c.PasswordReset.Native.Screening.Policy, f.pool, expectedScreeningCalls)
			}
		}
		if f.factorRemovalResetHTTP || extensions.resetCaptcha != nil {
			c.HTTPPasswordReset = selectedResetHTTP
		}
	}
	signin := c.PasswordSignin.Native
	if extensions.verificationSignin != "" {
		c.PasswordSignup.VerificationSignin = &passwordpg.VerificationSigninConfig{Profile: sessionpg.MagicLinkAdmissionConfig{GlobalAuthorityID: signin.Profile.GlobalAuthorityID, PolicyNamespace: signin.Profile.PolicyNamespace, Audience: signin.Profile.Audience}, Issuance: signin.Issuance, CSRFKey: signin.CSRFKey}
		if extensions.verificationSignin == "upgrade-mfa-first" {
			c.PasswordSignup.VerificationSessionLineage = reference.MFABeforeVerification
		}
		if strings.HasPrefix(extensions.verificationSignin, "totp-") || extensions.verificationSignin == "empty-totp" {
			c.PasswordSignup.VerificationSessionLineage = reference.VerificationBeforeMFA
			if extensions.verificationSignin == "totp-original-expiry" {
				c.PasswordSignup.Native.Verification.Lifetime = 3 * time.Second
			}
			issuer := c.PasswordSignup.Issuer
			issuer.Audience = signin.Profile.Audience
			c.PasswordSignup.VerificationSignin.TOTP = &passwordpg.MFAChallengeConfig{Lifetime: time.Minute, MaxAttempts: 3, IssuerURL: origin, Issuer: issuer, Custody: c.PasswordSignup.Preparation}
			counters := c.PasswordSignup.Counters
			commands := *counters.CommandCounters
			commands.Policy, commands.Keys = c.Velocity.Native.Policy, c.Velocity.Native.Keys
			counters.CommandCounters = &commands
			admitted, err := commands.Policy.Admit("identity.mfa.totp-verify")
			if err != nil {
				t.Fatal(err)
			}
			counters.PolicyVersion = admitted.PolicyVersion
			c.PasswordSignup.VerificationTOTP = &reference.VerificationTOTPConfiguration{MaximumDuration: c.OTP.Timeout, ConfigurationID: "reference-verification-totp-v1", PolicyID: "verification-totp", Counters: counters, RiskKeys: c.OTP.RiskKeys, ComparisonKey: [32]byte{188}, ComparisonKeyVersion: 1, ActiveEnvelopeKeyID: "issue-envelope"}
			if strings.HasSuffix(extensions.verificationSignin, "-http") {
				c.HTTPMFA = &reference.HTTPMFAConfiguration{VerificationTOTPVerify: true, ActorID: c.HTTPPasswordSignup.ActorID, PolicyRevision: c.HTTPPasswordSignup.PolicyRevision, VerificationNamespace: "reference-verification-totp-http", VerificationKey: [32]byte{189}}
			}
		}
		if verificationExpiryClock != nil {
			c.PasswordSignup.VerificationSignin.Issuance.Clock = verificationExpiryClock
		}
		c.HTTPRegistrationVerification.Signin = strings.HasSuffix(extensions.verificationSignin, "-http")
	}
	f.removalSignin = signin
	c.Session = &reference.SessionConfiguration{Native: sessionpg.SignOutServiceConfig{Execution: sessionpg.IssueExecutorConfig{Repository: signin.Session, Profile: sessionpg.IssueAdmissionConfig(signin.Profile), Coordinator: signin.Coordinator, Authorization: c.OTP.RequestKeys.Policy.Authorization, Clock: clock.System{}, PolicyID: "session-signout", PolicyVersion: 9, AuditRetentionVersion: 1}, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: signin.Profile.Audience, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{signin.Issuance.LookupKey}}, Cookie: signin.Issuance.Cookie, MaximumDuration: 3 * time.Second}, CSRFKeys: []session.CSRFKey{signin.CSRFKey}}
	if extensions.socialProviderAccessToken {
		if rate, ok := c.SocialOAuth.AccessTokenRate.(*referenceProviderAccessTokenRate); ok {
			rate.expiry = &referencePreparationExpiryClock{caller: "(*providerAccessTokenPhase).PrepareRequestKey"}
			c.Session.Native.Execution.Clock = rate.expiry
		}
	}
	configureReferenceOrganizationPrivacyExport(t, &c)
	if extensions.passwordOTPRotation != nil || extensions.passwordRecoveryRotation != nil {
		c.Session.RotationHistory = true
	}
	c.HTTPSession = &reference.HTTPSessionConfiguration{Transport: session.CredentialCookie, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, RateNamespace: "reference-session", EmergencyMaximumKeys: 128, Degraded: func(context.Context, identityhttp.SafeRateEvent) error {
		t.Error("unexpected shared rate degradation")
		return nil
	}}
	if extensions.anonymizeOrganizationSelectionSnapshots {
		selected := referenceOrganizationSelectionBearerConfiguration(t, c)
		organizationSelectionConfig = &selected
	}
	if refreshConfigured {
		configureReferenceSessionRefresh(t, &c)
	}
	c.HTTPMagicLinkSessionRefresh = extensions.magicLinkSessionRefresh
	c.HTTPEmailOTPSessionRefresh = extensions.emailOTPSessionRefresh
	c.HTTPPasskeySessionRefresh = extensions.passkeySessionRefresh
	if extensions.sessionTransfer {
		configureReferenceSessionTransfer(t, &c)
	}
	if fixture := extensions.bearerIssuance; fixture != nil {
		fixture.configure(t, ctx, &c, &deps, f.pool)
	}
	if extensions.sessionAccountSets || extensions.oauthPublicOIDCAccountSelection || extensions.oauthPairwiseAccountSelection {
		configureReferenceAccountSets(t, &c, origin)
	}
	// MFA self revoke-one journeys select the route without the ordinary
	// single-factor inventory and revoke proofs.
	mfaSelfRevokeRoute := extensions.mfaSelfRevoke != nil || extensions.securityKeyAssertion != nil
	if extensions.sessionSelfDeviceList || mfaSelfRevokeRoute {
		c.Session.DeviceHistory = true
		c.HTTPSession.SelfDeviceInventory = true
	}
	if extensions.sessionSelfRevoke || mfaSelfRevokeRoute {
		c.HTTPSession.SelfRevoke = true
		c.HTTPRate.AtomicAdmission = true
	}
	if mfaSelfRevokeRoute {
		c.Session.RevokeSetHistory = true
		c.HTTPSession.SelfRevokeSet = &reference.HTTPSessionRevokeSetConfiguration{RevokeOther: true, RevokeAll: true, MaximumSessions: 64}
	}
	if witness := extensions.canonicalSessionLifecycle; witness != nil {
		witness.configure(t, &c)
	}
	if extensions.sessionSelfRevokeSet {
		c.Session.RevokeSetHistory = true
		c.HTTPSession.SelfRevokeSet = &reference.HTTPSessionRevokeSetConfiguration{RevokeOther: true, RevokeAll: true, MaximumSessions: 64}
		c.HTTPRate.AtomicAdmission = true
	}
	if extensions.sessionCookieLabel {
		c.Session.DeviceHistory = true
		c.HTTPSession.LabelUpdate = &reference.HTTPSessionLabelUpdateConfiguration{
			RequestKeys: c.OTP.RequestKeys, IssueKey: c.PasswordSignin.Native.CSRFKey,
		}
	}
	if proof := extensions.sessionCookieCompanion; proof != nil {
		proof.configure(t, &c)
	}
	if extensions.deploymentAuthority {
		configureReferenceDeploymentAuthority(t, &c)
	}
	var oauthDeviceSecret string
	if extensions.oauthDevice {
		configureReferenceDevice(t, &c, origin)
		c.OAuthDevice.SubjectBoundSessions = extensions.oauthDeviceSubjectBound
		c.OAuthDevice.ConsentBoundSessions = extensions.oauthDeviceConsentBound
		if extensions.oauthDeviceConfidential {
			oauthDeviceSecret = configureReferenceConfidentialDevice(t, &c)
		}
		if extensions.oauthDeviceJWT {
			configureReferenceDeviceJWT(t, &c, origin)
		}
	}
	var oidcLogout reference.OAuthConfidentialOIDCLogoutConfiguration
	var oidcPairwise oidc.SubjectPolicyConfig
	var privateSessionAccess reference.OAuthSessionAccessConfiguration
	if extensions.oauthSessionAccess {
		privateSessionAccess = configureReferenceOAuthSessionAccess(t, c, origin)
	}
	var humanExchange referenceHumanExchangeFixture
	if extensions.oauthPublicOIDCEmail {
		configureReferencePublicOIDCEmail(t, &c, origin)
	} else if extensions.oauthPublicOIDCProfile {
		configureReferencePublicOIDCProfile(t, &c, origin)
	} else if extensions.oauthPublicOIDCLogout {
		oidcLogout = configureReferencePublicRPLogout(t, &c, origin)
	} else if publicOIDCSelected {
		configureReferencePublicOIDC(t, &c, origin)
		if witness := extensions.oauthAuthorizationPrelogin; witness != nil {
			witness.configure(t, &c)
		}
	} else if issuerOIDCSelected {
		configureReferenceConfidentialOIDC(t, &c, origin)
		if extensions.oauthConfidentialOIDCJWT {
			c.OAuthConfidentialOIDC.Protocol.AccessFormat = oauth.AccessFormatJWT
			c.OAuthConfidentialOIDC.Protocol.Discovery.JWKSURI = origin + "/.well-known/jwks.json"
		}
		if witness := extensions.oauthResourceAccess; witness != nil {
			witness.configure(t, &c, origin)
		}
		if extensions.oauthConfidentialOIDCHumanExchange {
			humanExchange = configureReferenceConfidentialOIDCHumanExchange(t, &c)
		}
		if extensions.oauthConfidentialOIDCEmail || extensions.oauthConfidentialOIDCConsentUpdate {
			scopes, err := oauth.NewOIDCScopeCatalog([]string{"openid", "email"})
			if err != nil {
				t.Fatal(err)
			}
			c.OAuthConfidentialOIDC.Protocol.OIDCScopes = scopes
			c.OAuthConfidentialOIDC.Protocol.ManagedClients.ConfidentialOIDCScopes = scopes.Scopes()
		}
		if extensions.oauthConfidentialOIDCPhone {
			scopes, err := oauth.NewOIDCScopeCatalog([]string{"openid", "phone"})
			if err != nil {
				t.Fatal(err)
			}
			c.OAuthConfidentialOIDC.Protocol.OIDCScopes = scopes
			c.OAuthConfidentialOIDC.Protocol.ManagedClients.ConfidentialOIDCScopes = scopes.Scopes()
		}
		if extensions.oauthConfidentialOIDCProfile {
			scopes, err := oauth.NewOIDCScopeCatalog([]string{"openid", "profile"})
			if err != nil {
				t.Fatal(err)
			}
			c.OAuthConfidentialOIDC.Protocol.OIDCScopes = scopes
			c.OAuthConfidentialOIDC.Protocol.ManagedClients.ConfidentialOIDCScopes = scopes.Scopes()
		}
		if extensions.oauthConfidentialOIDCLogout {
			oidcLogout = configureReferenceConfidentialOIDCLogout(t, &c)
		}
		if extensions.oauthConfidentialOIDCPairwise {
			keys, ok := deps.EnvelopeKeys.(*keyring.Provider)
			if !ok {
				t.Fatal("pairwise issuer fixture requires the actual Reference keyring")
			}
			oidcPairwise = configureReferenceConfidentialOIDCPairwise(t, &c, keys)
		}
	}
	if witness := extensions.oauthDynamicRegistration; witness != nil {
		witness.configure(t, &c)
	}
	if witness := extensions.oauthOIDCClientUpdate; witness != nil {
		witness.configure(t, &c)
	}
	if witness := extensions.oauthPublicPairwiseUpdate; witness != nil {
		witness.configure(t, &c, deps)
	}
	var enterpriseIssuer *referenceEnterpriseIssuer
	var enterpriseLogoutRequests *atomic.Int32
	if extensions.enterpriseOIDC {
		enterpriseIssuer = configureReferenceEnterpriseOIDC(t, &c, origin)
		if proof := extensions.enterpriseOIDCUserInfo; proof != nil {
			proof.configure(t, &c, enterpriseIssuer)
		}
		if proof := extensions.enterpriseOIDCDynamicKeys; proof != nil {
			proof.configure(t, &c, enterpriseIssuer)
		}
		if discovery := extensions.enterpriseSSODiscovery; discovery != nil {
			discovery.configure(t, &c)
		}
		if selected := extensions.enterpriseOIDCAuthorizationOptions; selected != nil {
			selected.configure(t, &c, enterpriseIssuer)
		}
		if extensions.enterpriseOIDCLogout {
			enterpriseLogoutRequests = configureReferenceEnterpriseOIDCLogout(t, &c, enterpriseIssuer, origin)
		}
		if extensions.enterpriseOIDCJIT {
			prepareReferenceEnterpriseJITMapping(&c, enterpriseIssuer)
		}
	}
	var enterpriseOAuth2Issuer *referenceEnterpriseIssuer
	if extensions.enterpriseOAuth2 {
		enterpriseOAuth2Issuer = configureReferenceEnterpriseOAuth2(t, &c, origin)
		if extensions.enterpriseOAuth2JIT {
			enterpriseOAuth2Issuer.jitMapping = true
		}
		if extensions.enterpriseOAuth2RoleSnapshot {
			configureReferenceEnterpriseOAuth2RoleSnapshot(t, &c, enterpriseOAuth2Issuer)
		}
		if proof := extensions.enterpriseOAuth2Basic; proof != nil {
			proof.configure(&c, enterpriseOAuth2Issuer)
		}
	}
	var enterpriseSAMLIdP referenceSAMLIdPFixture
	var enterpriseSAMLReplacement referenceSAMLIdPFixture
	if extensions.enterpriseSAML {
		enterpriseSAMLIdP = configureReferenceEnterpriseSAML(t, &c, origin)
		if fixture := extensions.enterpriseSAMLJIT; fixture != nil {
			fixture.configure(&c)
		}
		if fixture := extensions.enterpriseSAMLMetadataRefresh; fixture != nil {
			fixture.configure(t, &c, enterpriseSAMLIdP)
		}
		if fixture := extensions.enterpriseSAMLNoRelay; fixture != nil {
			fixture.configure(&c)
		}
		if extensions.enterpriseSAMLIDPOrigin != "" {
			c.HTTPEnterpriseSAML.IdentityProviderOrigin = identityhttp.Origin(extensions.enterpriseSAMLIDPOrigin)
			c.HTTPEnterpriseSAML.AuthorizationEndpoint = extensions.enterpriseSAMLIDPOrigin + "/login"
		}
		if fixture := extensions.enterpriseSAMLRemember; fixture != nil {
			fixture.configure(&c)
		}
		if fixture := extensions.enterpriseSAMLNameID; fixture != nil {
			fixture.configure(t, &c)
		}
		if fixture := extensions.enterpriseSAMLAuthenticationContext; fixture != nil {
			fixture.configure(&c)
		}
		if extensions.enterpriseSAMLIDPPins {
			enterpriseSAMLReplacement = newReferenceSAMLIdPFixture(t, time.Now().UTC())
		}
		if extensions.enterpriseSAMLRoles {
			roleID, err := identity.NewSubjectID()
			if err != nil {
				t.Fatal(err)
			}
			c.Organization.Core.DynamicRoles = organization.DynamicRoleConfig{Version: 1, MaximumRoles: 10,
				Catalog: []organization.Permission{{ID: "document-read", Action: "document.read", ResourceType: "document"}}}
			c.HTTPOrganization.RoleCreate, c.HTTPOrganization.PermissionCheck = true, true
			profile := c.EnterpriseSAML.Profile
			c.EnterpriseSAML.RoleSync = &ssopg.StaticSAMLRoleMapping{OrganizationID: profile.OrganizationID, ProviderID: profile.ProviderID,
				MappingVersion: profile.MappingVersion, Rules: []ssopg.StaticSAMLRoleRule{{ClaimName: referenceSAMLRoleClaim, RoleID: organization.ID(roleID)}}}
		}
		if extensions.enterpriseSAMLIDP {
			c.EnterpriseSAML.IDPInitiated = &reference.EnterpriseSAMLIDPConfiguration{
				MaximumAge: time.Minute, CurrentConfirmationKey: 1, ConfirmationKeys: map[uint32][32]byte{1: {0xd4}},
			}
		}
		remoteSAMLLogout := extensions.enterpriseSAMLSPLogout == "redirect" || extensions.enterpriseSAMLSPLogout == "redirect-relay"
		if extensions.enterpriseSAMLIDPLogout || remoteSAMLLogout {
			logoutKeys, err := kernel.NewRequestKeyConfig("reference-enterprise-saml-inbound-logout", [32]byte{0xdf}, c.EnterpriseSAML.Login.RequestKeys.Policy)
			if err != nil {
				t.Fatal(err)
			}
			c.EnterpriseSAML.Logout = &reference.EnterpriseSAMLLogoutConfiguration{
				IdentityProviderEntityID: referenceSAMLIdPEntity, ResponseEndpoint: "https://idp.example/slo/response",
				CurrentMatchKey: 1, MatchKeys: map[uint32][32]byte{1: {0xdd}}, RequestKeys: &logoutKeys,
			}
		}
		if extensions.enterpriseSAMLSPLogout != "" {
			logoutKeys, err := kernel.NewRequestKeyConfig("reference-enterprise-saml-outbound-logout", [32]byte{0xda}, c.EnterpriseSAML.Login.RequestKeys.Policy)
			if err != nil {
				t.Fatal(err)
			}
			c.EnterpriseSAML.LogoutStart = &reference.EnterpriseSAMLLogoutStartConfiguration{
				FinalRedirectAllowlist: []string{origin + "/enterprise/signed-out"},
				RequestKeys:            logoutKeys,
			}
			if remoteSAMLLogout {
				c.EnterpriseSAML.LogoutStart.RedirectEndpoint = "https://idp.example/slo/start"
			}
			if extensions.enterpriseSAMLSPLogout == "redirect-relay" {
				relayKeys, err := kernel.NewRequestKeyConfig("reference-enterprise-saml-logout-relay", [32]byte{0xd9}, c.EnterpriseSAML.Login.RequestKeys.Policy)
				if err != nil {
					t.Fatal(err)
				}
				c.EnterpriseSAML.LogoutStart.RelayStateRequestKeys = &relayKeys
			}
		}
	}
	var changeScreens *atomic.Int32
	if len(protected) != 0 && protected[0] {
		changeScreens = configureReferencePasswordProtection(t, &c, origin)
		if extensions.passwordChangeRevokeOther != nil {
			c.PasswordChange.Native.SessionDisposition = sessionpg.PasswordChangeRevokeOtherSessions
		}
	}
	if fixture := extensions.passwordVerificationPublicLocale; fixture != nil {
		fixture.configureStores(t, &c)
	}
	if extensions.socialOIDCUnlink != "" || extensions.socialOIDCUnlinkHTTPS {
		configureReferenceNativeUnlink(&c)
	}
	if extensions.socialOIDCUnlinkHTTPS {
		c.SocialOAuth.Unlink.HTTP = true
		f.freshLoginKeepsDevice = true
	}
	if extensions.socialProviderUnlinkRemote != "" {
		c.SocialOAuth.Unlink.ProviderRevocation = &oauthpg.UnlinkProviderRevocationConfig{
			Endpoints:      map[string]string{refreshFixture.provider.ID(): refreshFixture.provider.Profile().Issuer + "/revoke"},
			MaximumAttempt: 2 * time.Second,
		}
	}
	if extensions.linkedAccountList {
		configureReferenceLinkedAccountList(&c)
	}
	if extensions.profileUpdateHTTP {
		configureReferenceProfileUpdate(&c)
	}
	if extensions.organizationTransfer {
		configureReferenceOrganizationTransfer(t, &c, origin)
	}
	if extensions.organizationLifecycle {
		configureReferenceOrganizationLifecycle(t, &c, origin)
		if extensions.organizationDeletion {
			if extensions.organizationDeletionSCIM {
				// Compose the SCIM owner without its journey: keep the
				// organization identity allocation the deletion journey uses.
				selectID := c.Organization.SelectOrganizationID
				configureReferenceSCIMBulk(t, &c, deps, origin)
				c.Organization.SelectOrganizationID = selectID
			}
			configureReferenceOrganizationDeletion(t, &c)
		}
	}
	if extensions.organizationDeletion && (extensions.organizationMFAOwner || extensions.organizationMFAOTPOwner || extensions.securityKeyAssertion != nil && extensions.securityKeyAssertion.organizationStepUp) {
		// The TOTP, OTP or security-key owner profiles select the lifecycle
		// and its proofs.
		configureReferenceOrganizationDeletion(t, &c)
	}
	if extensions.anonymizeOneTap {
		// Select the One Tap OAuth provider discovery before any factor binds
		// its counters, so the durable admission policy copied from it later
		// is the one every counter shares.
		c.Velocity.Native.Policy = referenceOneTapDiscoveryPolicy(t, c.Velocity.Native.Policy)
	}
	if extensions.anonymizeOAuthProxy {
		// Select OAuth provider discovery and the Lax browser session cookies
		// the proxied sign-in needs before any factor binds its counters and
		// session issuance, so they share one policy and one cookie profile.
		admitted, err := c.Velocity.Native.Policy.Admit("identity.session.get")
		if err != nil {
			t.Fatal(err)
		}
		discovery := registrationRiskPolicyConfig(admitted.PolicyVersion, false)
		discovery.OAuthProviderDiscovery = true
		if c.Velocity.Native.Policy, err = risk.NewPolicy(discovery); err != nil {
			t.Fatal("explicit reference OAuth provider discovery policy", err)
		}
		previous, err := c.PasswordSignin.Native.Issuance.Cookie.DeletionAttributes()
		if err != nil {
			t.Fatal(err)
		}
		lax, err := session.NewCookiePolicy(session.CookieConfig{Name: previous.Name, SameSite: http.SameSiteLaxMode})
		if err != nil {
			t.Fatal(err)
		}
		c.PasswordSignin.Native.Issuance.Cookie, c.OTP.Signin.Issuer.Cookie, c.Session.Native.Cookie = lax, lax, lax
	}
	if extensions.passkey {
		configureReferencePasskey(t, &c)
		if extensions.passkeyKeyed {
			configureReferencePasskeyKeyed(t, &c)
		}
		if extensions.passkeySignup {
			flow := c.Passkey.Flow
			flow.Action = "identity.passkey.register-verify"
			c.Passkey.Signup = &reference.PasskeySignupConfiguration{Flow: flow, Risk: risk.ProtectedProviderAdmissionCustodyConfig{ConfigurationID: "reference-passkey-signup", Keys: c.OTP.RiskKeys}}
		}
		if extensions.passkeyManagement {
			c.Passkey.Management = &reference.PasskeyManagementConfiguration{Primary: passwordpg.ActionPrimaryConfig{Action: "identity.passkey.update", Audience: "reference-passkey", MaximumAge: time.Minute, Transport: session.CredentialCookie}}
			c.PasswordVerification.Native.Targets = append(c.PasswordVerification.Native.Targets, passwordpg.ReauthenticationTarget{Purpose: "identity.password.verify", Action: "identity.passkey.update", Audience: "reference-passkey"})
		}
		if extensions.passkeyDeletion {
			c.Passkey.Deletion = &reference.PasskeyDeletionConfiguration{Primary: passwordpg.ActionPrimaryConfig{Action: "identity.passkey.delete", Audience: "reference-passkey", MaximumAge: time.Minute, Transport: session.CredentialCookie}}
			c.PasswordVerification.Native.Targets = append(c.PasswordVerification.Native.Targets, passwordpg.ReauthenticationTarget{Purpose: "identity.password.verify", Action: "identity.passkey.delete", Audience: "reference-passkey"})
		}
		if extensions.passkeyHTTP {
			c.Passkey.Flow.FlowTTL = 5 * time.Minute
			c.HTTPPasskey = &reference.HTTPPasskeyConfiguration{Registration: true, Signin: true, Inventory: true, Discoverable: extensions.passkeyDiscovery, Update: extensions.passkeyManagement, Delete: extensions.passkeyDeletion}
			if extensions.passkeyRenameToolkit {
				c.Passkey.SessionManagement = &reference.PasskeySessionManagementConfiguration{Transport: session.CredentialCookie}
				c.HTTPPasskey.SessionUpdate = true
			}
			if extensions.passkeyRemovalToolkit {
				c.Passkey.SessionDeletion = &reference.PasskeySessionDeletionConfiguration{Transport: session.CredentialCookie}
				c.HTTPPasskey.SessionDeletion = true
			}
			if extensions.passkeySignupHTTP {
				c.HTTPPasskey.Signup = true
				c.Passkey.Signup.Flow.FlowTTL = 5 * time.Minute
			}
		}
		c.Session.Passkey = extensions.passkeySessionHTTP
		if extensions.passkeyDiscovery {
			policy := registrationRiskPolicyConfig(3, false)
			policy.PasskeyDiscovery = true
			discoveryPolicy, err := risk.NewPolicy(policy)
			if err != nil {
				t.Fatal("explicit reference passkey discovery policy", err)
			}
			c.Velocity.Native.Policy = discoveryPolicy
		}
	}
	// Several genuine TOTP completions of one user exceed the native
	// five-command credential-mutation budget; let them expire on its
	// supported short window, as the recovery-issue fixture does.
	if extensions.adminMFARecoveryIssueGo || extensions.mfaSelfRevoke != nil || securityKeyAdminReset {
		configureReferenceAdminMFARecoveryIssueSetupBudget(t, &c)
	}
	if extensions.mfaEnrollment || extensions.passkeyTOTP {
		configureReferenceMFAEnrollment(t, &c, origin)
		f.identitytestTOTPEnrollment = extensions.identitytestTOTPEnrollment
	}
	if extensions.passkeyTOTP {
		configureReferencePasskeyTOTP(t, &c)
		if extensions.anonymizePhoneResetCompletionOutputs {
			c.Passkey.SessionPredecessor = "session_issuances_purpose_phone_password_v1"
		}
		if extensions.anonymizeOTPOrigins {
			// The phone OTP sign-in's issuance purpose precedes passkey's.
			c.Passkey.SessionPredecessor = "session_issuances_purpose_phone_otp_v1"
		}
		if extensions.passkeyTOTPManagement {
			c.Passkey.SessionManagement = &reference.PasskeySessionManagementConfiguration{Transport: session.CredentialCookie, TOTP: true}
			if c.HTTPPasskey != nil {
				c.HTTPPasskey.SessionUpdate = true
			}
		}
		if extensions.passkeyTOTPEnrollment {
			c.Passkey.SessionEnrollment = &reference.PasskeySessionEnrollmentConfiguration{Transport: session.CredentialCookie, TOTP: true}
			if c.HTTPPasskey != nil {
				c.HTTPPasskey.Registration = false
				c.HTTPPasskey.SessionEnrollment = true
			}
		}
		if extensions.passkeyTOTPDeletion {
			c.Passkey.SessionEnrollment = &reference.PasskeySessionEnrollmentConfiguration{Transport: session.CredentialCookie, TOTP: true}
			c.Passkey.SessionDeletion = &reference.PasskeySessionDeletionConfiguration{Transport: session.CredentialCookie, TOTP: true}
			if c.HTTPPasskey != nil {
				c.HTTPPasskey.Registration = false
				c.HTTPPasskey.SessionEnrollment, c.HTTPPasskey.SessionDeletion = true, true
			}
		}
	}
	var organizationMFAInvitationWriter reference.StoreConfiguration
	if extensions.organizationMFAInvitationMine != nil {
		organizationMFAInvitationWriter = snapshotReferenceOrganizationMFAInvitationWriter(t, c, origin)
	}
	if extensions.mfaOTPEnrollment {
		maximumSends := uint32(3)
		if extensions.organizationMFAOTPOwner {
			// The owner journey's three action challenges are six credential
			// mutations (send and verify) in one session, above the fixture
			// policy's five per window. Keep the limit, but let earlier
			// charges expire across the journey's 31-second resend waits.
			admitted, err := c.Velocity.Native.Policy.Admit("identity.mfa.otp-send")
			if err != nil {
				t.Fatal(err)
			}
			fixturePolicy := registrationRiskPolicyConfig(admitted.PolicyVersion, false)
			for i := range fixturePolicy.Profiles {
				if p := &fixturePolicy.Profiles[i]; p.Class == risk.CredentialMutation {
					p.Window, p.EvidenceTTL = 15*time.Second, 15*time.Second
				}
			}
			c.Velocity.Native.Policy, err = risk.NewPolicy(fixturePolicy)
			if err != nil {
				t.Fatal(err)
			}
		}
		if extensions.mfaOTPReplacement != nil {
			// Setup, original sign-in, replacement, and successor sign-in
			// deliberately share a single native per-recipient MFA budget.
			maximumSends = 4
			// The replacement witness spans multiple complete verification
			// ceremonies. Keep the five-attempt ceiling, but let prior setup
			// charges expire during the real OTP resend interval.
			admitted, err := c.Velocity.Native.Policy.Admit("identity.mfa.otp-verify")
			if err != nil {
				t.Fatal(err)
			}
			fixturePolicy := registrationRiskPolicyConfig(admitted.PolicyVersion, false)
			for i := range fixturePolicy.Profiles {
				if p := &fixturePolicy.Profiles[i]; p.Class == risk.CredentialMutation {
					p.Window, p.EvidenceTTL = 15*time.Second, 15*time.Second
				}
			}
			c.Velocity.Native.Policy, err = risk.NewPolicy(fixturePolicy)
			if err != nil {
				t.Fatal(err)
			}
		}
		configureReferenceMFAOTPEnrollment(t, &c, origin, extensions.mfaOTPEnrollmentOnly, maximumSends)
		if fixture := extensions.mfaOTPFactorsExport; fixture != nil {
			fixture.configure(t, &c)
		}
		if proof := extensions.mfaOTPEnrollmentLocale; proof != nil {
			proof.configure(t, &c)
		}
		c.MFAOTPEnrollment.Listing = extensions.mfaOTPListing
		if extensions.mfaOTPActive {
			configureReferenceMFAOTPActive(t, &c, origin)
			if strings.HasPrefix(extensions.mfaOTPActiveCase, "recovery-regeneration") {
				configureReferenceMFAOTPRegeneration(&c)
			}
			if extensions.mfaOTPActiveCase == "stored-locale" {
				configureReferenceMFAOTPActiveStoredLocale(&c)
			}
			if extensions.mfaOTPActiveCase == "challenge-expiry" {
				c.MFAOTPEnrollment.ActiveStepUp.Native.TTL = 1500 * time.Millisecond
			}
			if extensions.mfaOTPManage {
				c.MFAOTPEnrollment.Listing = true
				c.MFAOTPEnrollment.ActiveStepUp.FactorManagement = &mfapg.FactorUpdateConfig{MaximumAge: time.Minute, PrimaryMaximumAge: 5 * time.Minute}
				if extensions.mfaOTPReplacement != nil {
					c.MFAOTPEnrollment.ActiveStepUp.FactorManagement.Replacement = &mfapg.TOTPReplacementConfig{RecoveryCodes: referenceOTPReplacementRecoveryCodes}
				}
				if extensions.mfaOTPRemoval {
					c.MFAOTPEnrollment.ActiveStepUp.FactorManagement.RemovalRecoveryPath = auth.RecoveryPathEmail
				}
			}
			if extensions.mfaOTPDisable {
				c.MFAOTPEnrollment.Listing = true
				c.MFAOTPEnrollment.ActiveStepUp.Native.AllowedPurposes = []auth.Purpose{"identity.mfa.factor-update", "identity.mfa.disable"}
				c.MFAOTPEnrollment.ActiveStepUp.Disable = &mfapg.DisableConfig{MaximumAge: time.Minute, PrimaryMaximumAge: 5 * time.Minute, RecoveryPath: auth.RecoveryPathEmail}
			}
		}
		if extensions.mfaOTPListingHTTP {
			c.HTTPMFAList = &reference.HTTPMFAListConfiguration{}
		}
	}
	if extensions.anonymizeNativeOTPEnrollmentConfirmationOutput || extensions.anonymizeNativeOTPFactorErasure || extensions.anonymizeNativeOTPEnrollmentOutput || extensions.anonymizeNativeOTPEnrollmentSendOutput != nil || extensions.anonymizeNativeMFAOTPInput || otpReplacementPrivacy || replacementCleanup {
		selected := c
		signin := *c.PasswordSignin
		verification := *c.PasswordVerification
		verification.Native.Targets = slices.Clone(verification.Native.Targets)
		selected.PasswordSignin, selected.PasswordVerification = &signin, &verification
		// The shared OTP selector replaces TOTP login/enrollment. Derive only
		// its native enrollment owner, preserving this graph's real TOTP admin.
		maximumSends := uint32(3)
		if extensions.mfaOTPNonissuedInput != nil {
			// The native send-family quota spans one hour, not code TTL.
			// This witness needs enrollment, committed login, priming child
			// and the correct-code counter-denied child's genuine sends.
			maximumSends = 4
		}
		configureReferenceMFAOTPEnrollment(t, &selected, origin, !(extensions.anonymizeNativeMFAOTPInput || otpActiveOutput || otpReplacementPrivacy || replacementCleanup), maximumSends)
		if otpActiveOutput {
			configureReferenceMFAOTPActive(t, &selected, origin)
		}
		if otpReplacementPrivacy || replacementCleanup {
			configureReferenceMFAOTPActive(t, &selected, origin)
			selected.MFAOTPEnrollment.Listing = true
			selected.MFAOTPEnrollment.ActiveStepUp.FactorManagement = &mfapg.FactorUpdateConfig{
				MaximumAge: time.Minute, PrimaryMaximumAge: 5 * time.Minute,
				Replacement: &mfapg.TOTPReplacementConfig{RecoveryCodes: referenceOTPReplacementRecoveryCodes},
			}
			c.PasswordSignin.OTP = selected.PasswordSignin.OTP
		}
		if extensions.anonymizeNativeMFAOTPInput || otpActiveOutput {
			c.PasswordSignin.OTP = selected.PasswordSignin.OTP
		}
		c.MFAOTPEnrollment = selected.MFAOTPEnrollment
	}
	if extensions.anonymizeMFAMaterialCleanup {
		selected := c
		signin, verification := *c.PasswordSignin, *c.PasswordVerification
		verification.Native.Targets = slices.Clone(verification.Native.Targets)
		selected.PasswordSignin, selected.PasswordVerification = &signin, &verification
		configureReferenceMFAOTPEnrollment(t, &selected, origin, false, 3)
		configureReferenceMFAOTPActive(t, &selected, origin)
		c.MFAOTPEnrollment = selected.MFAOTPEnrollment
		c.PasswordSignin.OTP = selected.PasswordSignin.OTP
	}
	if extensions.anonymizeGenuineMFAEstate != nil {
		selected := c
		signin, verification := *c.PasswordSignin, *c.PasswordVerification
		verification.Native.Targets = slices.Clone(verification.Native.Targets)
		selected.PasswordSignin, selected.PasswordVerification = &signin, &verification
		// MFAOTPEnrollmentConfiguration permits pending enrollment without OTP
		// login or active step-up; this estate keeps its actual TOTP login owner.
		configureReferenceMFAOTPEnrollment(t, &selected, origin, true, 3)
		c.MFAOTPEnrollment = selected.MFAOTPEnrollment
	}
	if extensions.mfaListing {
		c.MFAEnrollment.Listing = true
		f.mfaListing = true
	}
	if extensions.mfaListHTTP {
		c.HTTPMFAList = &reference.HTTPMFAListConfiguration{}
		f.mfaListHTTP = true
	}
	if extensions.mfaListStandalone {
		c.HTTPSession = nil
		c.HTTPMFAList.StandaloneRate = &reference.MFAListStandaloneRateConfiguration{Namespace: "reference-mfa-list", EmergencyMaximumKeys: 128, Degraded: func(context.Context, identityhttp.SafeRateEvent) error {
			t.Error("unexpected standalone rate degradation")
			return nil
		}}
		f.mfaListStandalone = true
	}
	if extensions.activeStepUp || replacementCleanup {
		configureReferenceActiveStepUp(t, &c, origin)
		if witness := extensions.totpPreparationAttribution; witness != nil {
			c.MFAEnrollment.Native.Coordinator.TrackMFAActiveTOTPPreparationSubjects = witness.selected
		}
		c.MFAEnrollment.ActiveStepUp.TrustedDeviceRevoke = extensions.trustedDeviceRevokeStepUp
		f.activeStepUp = true
		f.trustedDeviceRevokeStepUp = extensions.trustedDeviceRevokeStepUp
	}
	if extensions.organizationMFAOwner {
		configureReferenceOrganizationMFAOwner(&c)
	}
	if extensions.organizationMFAOTPOwner {
		configureReferenceOrganizationMFAOTPOwner(&c)
		f.organizationOTPOwner = proveReferenceOrganizationMFAOTPOwnerHTTPS
		f.organizationOTPOwnerCalled = extensions.organizationOTPOwnerCalled
		f.organizationOTPOwnerDeps = &deps
	}
	if extensions.activeStepUpHTTP {
		c.HTTPMFAActiveStepUp = &reference.HTTPMFAActiveStepUpConfiguration{TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, VerificationNamespace: "reference-mfa-step-up-http", VerificationKey: [32]byte{195}}
		f.activeStepUpHTTP = true
	}
	if extensions.regeneration {
		c.MFAEnrollment.Regeneration = &mfapg.RecoveryRegenerationConfig{CodeCount: 10, MaximumAge: time.Minute}
		f.regeneration = true
	}
	if extensions.factorManagement || replacementCleanup {
		c.MFAEnrollment.FactorManagement = &mfapg.FactorUpdateConfig{MaximumAge: time.Minute, PrimaryMaximumAge: 2 * time.Minute}
		if extensions.factorReplacement || replacementCleanup {
			c.MFAEnrollment.FactorManagement.Replacement = &mfapg.TOTPReplacementConfig{RecoveryCodes: 10}
			if extensions.replacementContinuationDenial == "uri-expired-proof" {
				c.MFAEnrollment.FactorManagement.MaximumAge = 10 * time.Second
			}
		}
		if extensions.factorRemoval {
			c.MFAEnrollment.FactorManagement.RemovalRecoveryPath = auth.RecoveryPathEmail
		}
		f.factorManagement = true
	}
	if extensions.disable {
		c.MFAEnrollment.Disable = &mfapg.DisableConfig{RecoveryPath: auth.RecoveryPathEmail, MaximumAge: time.Minute, PrimaryMaximumAge: 2 * time.Minute}
	}
	if extensions.oauthConfidentialOIDCTOTP || extensions.oauthDeviceTOTP {
		// The issuer proof disables the session's TOTP through the genuine
		// step-up and disable owners, without entering their own journeys.
		// PrimaryMaximumAge is the owner's maximum, 5 minutes; the native
		// owners judge it on the database clock, so no test clock can drive it.
		configureReferenceActiveStepUp(t, &c, origin)
		c.MFAEnrollment.Disable = &mfapg.DisableConfig{RecoveryPath: auth.RecoveryPathEmail, MaximumAge: time.Minute, PrimaryMaximumAge: 5 * time.Minute}
	}
	if extensions.disableHTTP {
		c.HTTPMFADisable = &reference.HTTPMFADisableConfiguration{TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, RateNamespace: c.HTTPMFAEnrollment.RateNamespace, RateKey: c.HTTPMFAEnrollment.RateKey}
		if extensions.activeStepUpHTTP {
			c.HTTPMFAActiveStepUp.Purposes = []auth.Purpose{"identity.mfa.disable"}
		}
	}
	if extensions.factorManagementHTTP {
		c.HTTPMFAFactorUpdate = &reference.HTTPMFAFactorUpdateConfiguration{TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, RateNamespace: c.HTTPMFAEnrollment.RateNamespace, RateKey: c.HTTPMFAEnrollment.RateKey}
		if extensions.factorRemoval {
			c.HTTPMFAFactorUpdate.Actions = []mfa.FactorUpdateAction{mfa.Remove}
		}
		if extensions.factorReplacement {
			c.HTTPMFAFactorUpdate.Actions = []mfa.FactorUpdateAction{mfa.Replace}
		}
		f.factorManagementHTTP = true
		if c.HTTPMFAActiveStepUp != nil {
			c.HTTPMFAActiveStepUp.Purposes = []auth.Purpose{"identity.mfa.factor-update"}
		}
	}
	if extensions.regenerationHTTP {
		c.HTTPMFARecoveryRegeneration = &reference.HTTPMFARecoveryRegenerationConfiguration{TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, RateNamespace: c.HTTPMFAEnrollment.RateNamespace, RateKey: c.HTTPMFAEnrollment.RateKey}
		f.regenerationHTTP = true
	}
	if extensions.passwordMFA || extensions.phoneTOTP || extensions.phoneOTPTOTP {
		configureReferencePasswordMFA(t, &c, origin)
		if extensions.mfaSelfRevoke != nil {
			// Sibling TOTP completions wait out the code step and the short
			// credential-mutation window; keep the journey's own MFA
			// authentication valid across them.
			c.PasswordSignin.MFA.Lifetime = 5 * time.Minute
			c.PasswordSignin.Native.ProofTTL = 5 * time.Minute
		}
		if extensions.anonymizeMFAMaterialCleanup || extensions.anonymizeNativeMFAOTPInput || otpActiveOutput || otpReplacementPrivacy || replacementCleanup {
			c.PasswordSignin.MFA.AllowedMethods = []string{"otp", "totp"}
		}
		if extensions.anonymizeNativeMFAOTPInput {
			c.HTTPMFA.PasswordOTPSend, c.HTTPMFA.PasswordOTPVerify = true, true
		}
		if extensions.mfaDirectOriginAttribution != nil {
			c.PasswordSignin.Native.Coordinator.TrackMFAOTPLoginPreparationSubjects = true
		}
	}
	if extensions.passwordTOTPTrustedDevice != nil {
		extensions.passwordTOTPTrustedDevice.configure(t, &c)
		ctx = context.WithValue(ctx, referencePasswordTOTPTrustedDeviceContextKey{}, extensions.passwordTOTPTrustedDevice)
	}
	if fixture := extensions.trustedDeviceUse; fixture != nil {
		fixture.configure(t, ctx, &c, &deps, worker, origin)
	}
	if extensions.anonymizeNativeTrustedDeviceRevokeOutput {
		fixture := &referenceTrustedDeviceRevokeFixture{}
		fixture.configure(t, &c, deps, worker)
	}
	if fixture := extensions.trustedDeviceRevocation; fixture != nil {
		fixture.configure(t, &c, deps, worker)
		ctx = context.WithValue(ctx, referenceTrustedDeviceRevokeContextKey{}, fixture)
	}
	if fixture := extensions.trustedDeviceListing; fixture != nil {
		fixture.configure(t, &c)
		ctx = context.WithValue(ctx, referenceTrustedDeviceListingContextKey{}, fixture)
	}
	if extensions.passwordMFALatePolicy != nil {
		c.PasswordSignin.Native.SigninPolicy = extensions.passwordMFALatePolicy
		f.passwordMFALatePolicy = extensions.passwordMFALatePolicy
	}
	if extensions.adminSessionListHTTP {
		configureReferenceAdminSessionListHTTP(t, &c)
	}
	if fixture := extensions.adminPasswordSetHTTP; fixture != nil {
		fixture.configure(t, &c)
	}
	if extensions.adminSessionRevokeHTTP {
		configureReferenceAdminSessionRevokeHTTP(t, &c)
	}
	var adminAuthorizationPolicy *referenceAdminAuthorizationPolicy
	if extensions.adminAuthorizationHTTP {
		adminAuthorizationPolicy = &referenceAdminAuthorizationPolicy{}
		configureReferenceAdminAuthorizationHTTP(t, &c, adminAuthorizationPolicy)
		if extensions.adminUserDeleteHTTP {
			configureReferenceAdminUserDeleteHTTP(t, &c, extensions.adminUserDeleteAbsentOrganizations)
		}
	}
	if extensions.adminSessionRevokeAllHTTP {
		configureReferenceAdminSessionRevokeAllHTTP(t, &c)
	}
	if extensions.adminMFARecoveryIssueGo {
		configureReferenceAdminMFARecoveryIssueGo(t, &c, origin)
	} else if securityKeyAdminReset {
		configureReferenceAdminMFAResetGo(t, &c)
	}
	if extensions.securityKeys {
		c.SecurityKeys = &reference.SecurityKeyConfiguration{PolicyID: "reference-security-keys", PolicyVersion: c.OTP.RequestKeys.Policy.PolicyVersion}
	}
	if extensions.anonymizeSecurityKeyStepUp != "" {
		configureReferenceAnonymizationSecurityKeyStepUp(t, &c)
	}
	if extensions.securityKeyEnrollment != nil {
		configureReferenceSecurityKeyEnrollment(t, &c, origin)
		if extensions.securityKeyEnrollment.export != nil {
			extensions.securityKeyEnrollment.export.configure(t, &c)
		}
	}
	if fixture := extensions.identifierLastLogin; fixture != nil {
		fixture.configure(t, &c)
	}
	if fixture := extensions.deviceLastLogin; fixture != nil {
		fixture.configure(t, &c)
	}
	if fixture := extensions.signinCaptcha; fixture != nil && (fixture.lastLoginTOTP || fixture.recovery) {
		// TOTP is enrolled for real from the CAPTCHA-verified session.
		configureReferenceMFAEnrollment(t, &c, origin)
		configureReferencePasswordMFA(t, &c, origin)
	}
	if fixture := extensions.signinCaptcha; fixture != nil && fixture.mfa {
		// The CAPTCHA-verified enrolled account completes with its security
		// key; a short continuation lets the journey expire one.
		configureReferenceSecurityKeyAssertion(t, &c, origin)
		c.PasswordSignin.MFA.Lifetime = 3 * time.Second
	}
	if fixture := extensions.securityKeyAssertion; fixture != nil {
		if fixture.username {
			// Configured with the username owner below.
		} else if fixture.phone {
			// The verified-phone owner offers the key; email login keeps TOTP.
			configureReferenceSecurityKeyOwners(t, &c, origin, c.PasswordSignin.TOTP)
		} else if fixture.adminReset || fixture.removal && !fixture.removalKeysOnly || fixture.disable && !fixture.disableKeysOnly {
			// The key owner signs in with its key; the reset's administrator
			// and approver sign in with TOTP, which administrative reset needs.
			configureReferencePasswordMFA(t, &c, origin)
			c.PasswordSignin.MFA.AllowedMethods = []string{"totp", "security-key"}
			configureReferenceSecurityKeyOwners(t, &c, origin, c.PasswordSignin.TOTP)
		} else {
			configureReferenceSecurityKeyAssertion(t, &c, origin)
		}
		if fixture.organizationStepUp {
			configureReferenceOrganizationSecurityKeyStepUp(t, &c, origin)
		}
		if fixture.removal {
			configureReferenceSecurityKeyRemoval(t, &c, origin, fixture.removalKeysOnly)
		}
		if fixture.disable {
			configureReferenceSecurityKeyDisable(t, &c, origin, fixture.disableKeysOnly)
		}
	}
	if extensions.adminMFARecoveryIssueHTTP {
		configureReferenceAdminMFARecoveryIssueHTTPS(t, &c, origin)
	}
	if extensions.adminMFAResetHTTP {
		configureReferenceAdminMFAResetHTTPS(t, &c, origin)
	}
	if extensions.apiKeyDeleteExpiredHTTPS {
		configureReferenceAPIKeyDeleteExpired(t, &c, origin)
	}
	if extensions.userStatusAdministration {
		configureReferenceUserStatusAdministration(t, &c)
		if extensions.userStatusHTTP {
			configureReferenceUserStatusHTTP(t, &c, origin)
			if extensions.userSuspensionHTTP {
				c.HTTPUserStatusAdministration.Suspend, c.HTTPUserStatusAdministration.Restore = true, true
			}
			if extensions.userUpdateAdminHTTP {
				configureReferenceUserUpdateAdmin(&c)
			}
			if extensions.userCreateHTTP {
				configureReferenceUserCreate(&c)
			}
			if extensions.userReadHTTP {
				configureReferenceUserRead(&c)
			}
		}
	}
	if extensions.userAnonymization {
		configureReferenceUserAnonymization(&c)
		if extensions.selfDeletionHTTP {
			configureReferenceSelfDeletion(t, &c, origin)
		}
		c.UserAnonymization.EnablePendingStatus = extensions.anonymizePendingStatus
		c.UserAnonymization.EnableSignupOutputErasure = extensions.anonymizeSignupOutput
		c.UserAnonymization.EnableSignupInputErasure = extensions.anonymizeSignupInput
		c.UserAnonymization.PreparePasswordMaterialErasureHistory = extensions.anonymizePasswordMaterial
		c.UserAnonymization.PreparePasswordSigninRecordSweepHistory = extensions.anonymizePasswordSigninRecords
		c.UserAnonymization.PreparePasswordReauthenticationRecordSweepHistory = extensions.anonymizePasswordReauthenticationRecords
		c.UserAnonymization.PreparePasswordMFAPrimarySweepHistory = extensions.anonymizePasswordMFAPrimaries
		if extensions.anonymizePasswordCompletion {
			// Password completion implies all four cutovers, so the starting
			// graph commits every staged preparation first.
			preparePasswordCompletionCutovers(c.UserAnonymization)
		}
		c.UserAnonymization.EnablePasswordChangeOutputSweep = extensions.anonymizePasswordChangeOutputs
		if fixture := extensions.passwordChangePreparationRecovery; fixture != nil {
			c.UserAnonymization.EnablePasswordChangeAbortedCustodyErasure = fixture.eraseAfterAdmission
			c.UserAnonymization.EnablePasswordChangeAbortedCustodyDiscovery = fixture.discoverAfterAdmission
		}
		c.UserAnonymization.EnablePasswordChangeOutputDurableProgress = extensions.anonymizePasswordChangeOutputDurable
		c.UserAnonymization.EnablePasswordChangeInputSweep = extensions.anonymizePasswordChangeInputs
		c.UserAnonymization.EnablePasswordChangeUnclaimedInputRetirement = extensions.anonymizePasswordChangeUnclaimedInput != nil
		c.UserAnonymization.EnablePasswordChangeUnclaimedInputDiscovery = extensions.anonymizePasswordChangeUnclaimedInput != nil
		c.UserAnonymization.EnablePasswordResetCompletionOutputSweep = extensions.anonymizePasswordResetCompletionOutputs
		c.UserAnonymization.EnablePasswordResetCompletionOutputDurableProgress = extensions.anonymizePasswordResetCompletionOutputDurable != nil
		c.UserAnonymization.EnablePasswordResetRequestOutputSweep = extensions.anonymizePasswordResetRequestOutputs
		c.UserAnonymization.EnablePasswordResetRequestOutputDurableProgress = extensions.anonymizePasswordResetRequestOutputDurable != nil
		c.UserAnonymization.EnablePhonePasswordResetCompletionOutputSweep = extensions.anonymizePhoneResetCompletionOutputs
		c.UserAnonymization.EnablePhoneResetCompletionOutputDurableProgress = extensions.anonymizePhoneResetCompletionOutputDurable != nil
		if fixture := extensions.phoneResetRequestOutputs; fixture != nil {
			fixture.configure(&c)
			c.UserAnonymization.EnablePhoneResetRequestOutputDurableProgress = extensions.anonymizePhoneResetRequestOutputDurable != nil
			f.phoneResetRequestOutputs = !fixture.retainsModernHistories()
			f.phoneResetRequestInputs = fixture.includeInputs && !fixture.retainsModernHistories()
		}
		if extensions.anonymizePasswordChangeOutputs || extensions.anonymizePasswordChangeInputs || c.UserAnonymization.EnablePasswordChangeAbortedCustodyErasure {
			c.PasswordChange.Native.SessionDisposition = sessionpg.PasswordChangePreserveSessions
		}
		if extensions.anonymizeLocalePreferences {
			configureReferenceLocaleAnonymization(t, &c)
		}
		if extensions.anonymizeImpersonationReasons {
			configureReferenceImpersonationAnonymization(t, &c)
		}
		if extensions.anonymizeAPIKey {
			configureReferenceAPIKeyAnonymization(t, &c)
		}
		if extensions.anonymizeSSO {
			userAnonymizationPolicy.enterprise = &referenceEnterpriseOIDCPolicy{}
			anonymizeSSOIssuer = configureReferenceEnterpriseOIDC(t, &c, origin)
			// The enterprise callback needs the Lax session cookie; every other
			// selected issuer must issue that same cookie.
			alignReferenceSessionCookie(&c)
			configureReferenceSSOAnonymization(t, &c)
			f.anonymizeSSO = &referenceSSOAnonymizationFixture{}
		}
		if extensions.anonymizeOAuthServer {
			configureReferenceOAuthServerAnonymization(t, &c)
		}
		if extensions.anonymizeOAuth {
			userAnonymizationPolicy.socialLink = &referenceSocialOIDCPolicy{actor: authorization.SubjectID(c.PasswordSignup.PreAuth.ActorID)}
			if extensions.anonymizeOAuthProxy {
				f.anonymizeOAuthIssuer = configureReferenceSocialOIDC(t, &c, origin, true, false, "https://production.example/oauth2/callback/proxy")
			} else {
				f.anonymizeOAuthIssuer = configureReferenceSocialOIDC(t, &c, origin, true, false)
			}
			configureReferenceOAuthAnonymization(t, &c)
			if extensions.anonymizeOAuthProxy {
				configureReferenceOAuthProxyAnonymization(t, &c)
			}
		}
		if extensions.anonymizeExpiredDelivery || extensions.anonymizeDeliveryCompletion {
			configureReferenceExpiredDeliveryAnonymization(&c)
			if extensions.anonymizeDeliveryCompletion {
				configureReferenceDeliveryCompletion(t, &c)
			}
		} else if extensions.anonymizeQueuedSignupDelivery {
			configureReferenceSignupDeliveryAnonymization(&c)
		} else if extensions.anonymizeQueuedResetDelivery {
			configureReferenceResetDeliveryAnonymization(&c)
		} else if extensions.anonymizeQueuedMagicLinkDelivery {
			configureReferenceQueuedDeliveryAnonymization(&c)
			c.UserAnonymization.QueuedDelivery.EnableMagicLink = true
		} else if extensions.anonymizeQueuedDelivery {
			configureReferenceQueuedDeliveryAnonymization(&c)
		}
		if extensions.anonymizeOTPCompletion {
			configureReferenceOTPCompletion(t, &c)
		}
		if extensions.userAnonymizationPayloads {
			c.UserAnonymization.EnableSessionPayloadSweep = true
			c.Session.RotationHistory = true
		}
		if extensions.anonymizeAccountMembers {
			c.Session.AccountSetHistory = true
			c.Session.AccountSetAnonymizationHistory = true
			c.UserAnonymization.EnableAccountMemberSweep = true
		}
		if extensions.anonymizeLastLogin {
			c.Session.LastLoginMethodHistory = true
			c.UserAnonymization.EnableLastLoginMethodSweep = true
		}
		if extensions.anonymizeUpdateSnapshots {
			c.Session.DeviceHistory = true
			c.Session.UpdateSnapshotAnonymizationHistory = true
			c.UserAnonymization.EnableUpdateSnapshotSweep = true
		}
		if extensions.anonymizeRotationSnapshots {
			c.Session.RotationHistory = true
			c.Session.RotationSnapshotAnonymizationHistory = true
			c.UserAnonymization.EnableRotationSnapshotSweep = true
		}
		if extensions.anonymizeOrganizationSelectionSnapshots {
			c.Session.OrganizationSelectionHistory = true
			c.Session.OrganizationSelectionAnonymizationHistory = true
			c.UserAnonymization.EnableOrganizationSelectionSweep = true
		}
		if extensions.anonymizeSSORecoverySessions {
			c.Session.SSORecoverySessionHistory = true
			c.Session.SSORecoverySessionAnonymizationHistory = true
			c.UserAnonymization.EnableSSORecoverySessionSweep = true
			c.Session.SSORecoveryPreAuthAnonymizationHistory = true
			c.UserAnonymization.EnableSSOPreAuthSweep = true
		}
		if extensions.anonymizeSessionCompletion {
			configureReferenceSessionAnonymizationCompletion(t, &c)
		}
		c.UserAnonymization.EnableSessionCacheInvalidation = extensions.anonymizeSessionCache
		if extensions.anonymizeSessionCache {
			configureReferenceSessionCacheAcknowledgement(t, &c)
		}
		if extensions.userAnonymizationHTTP {
			configureReferenceUserAnonymizationHTTP(t, &c, origin)
		}
	}
	if extensions.webauthnDevicePrivacyExport {
		c.OTP.Coordinator.TrackLifecyclePositions = true
		c.PasswordSignup.Native.Coordinator.TrackLifecyclePositions = true
		c.PasswordSignin.Native.Coordinator.TrackLifecyclePositions = true
		c.Session.Native.Execution.Coordinator.TrackLifecyclePositions = true
	}
	if extensions.privacyArchiveHolds {
		configureReferencePrivacyArchiveHoldAdministration(t, &c)
		if extensions.privacyArchiveHoldHTTP {
			configureReferencePrivacyArchiveHoldHTTP(&c, origin)
		}
		if extensions.privacyArchiveErasure {
			c.PrivacyArchiveHoldAdministration.EnableErasure = true
			c.OTP.Coordinator.TrackLifecyclePositions = true
			c.PasswordSignup.Native.Coordinator.TrackLifecyclePositions = true
			c.PasswordSignin.Native.Coordinator.TrackLifecyclePositions = true
			c.Session.Native.Execution.Coordinator.TrackLifecyclePositions = true
		}
	}
	if extensions.impersonation {
		configureReferenceImpersonation(t, &c, origin)
		if extensions.impersonationDirect {
			configureReferenceDirectImpersonation(t, &c)
		}
	}
	if extensions.impersonationDenial {
		configureReferenceImpersonationDenial(t, &c, origin)
	}
	if extensions.impersonationQuorum {
		configureReferenceImpersonationDenial(t, &c, origin)
		quorum := &reference.HTTPImpersonationQuorumConfiguration{}
		if extensions.impersonationQuorumStandalone {
			deny := c.HTTPImpersonationDenial
			quorum.AdminNamespace, quorum.AdminKey, quorum.Denied = deny.AdminNamespace, deny.AdminKey, deny.Denied
			c.HTTPImpersonationDenial = nil
		}
		c.HTTPImpersonationQuorum = quorum
	}
	if extensions.impersonationConfigurable {
		configureReferenceImpersonationConfigurable(t, &c, origin)
	}
	if extensions.impersonationRevocation {
		configureReferenceImpersonationRevocation(t, &c, origin)
	}
	if extensions.impersonationKeyedRequest || extensions.impersonationKeyedApproval {
		configureReferenceImpersonationKeyedRequest(t, &c, origin)
	}
	if extensions.impersonationKeyedApproval {
		c.HTTPImpersonationApproval = &reference.HTTPImpersonationApprovalConfiguration{
			KeyedApproval: impersonationpg.KeyedApprovalCustody{
				ConfigurationID: "reference-impersonation-approval-v1", ActiveKey: "approval-binding-v1",
				Keys: map[string][]byte{"approval-binding-v1": bytes.Repeat([]byte{0xd6}, 32)},
			},
		}
	}
	if extensions.impersonationTyped {
		configureReferenceImpersonationTyped(t, &c, origin, impersonationTypedDisclosure)
	}
	if extensions.oauthConfidentialOIDCTOTP || extensions.oauthDeviceTOTP {
		// Recovery-code sign-in is composed beside TOTP, after password MFA
		// created it, so the issuer's refusal of a recovery-code-completed
		// session is proven in HTTPS.
		totp := c.PasswordSignin.TOTP
		if totp == nil {
			t.Fatal("password TOTP must be composed before recovery-code sign-in")
		}
		c.PasswordSignin.Recovery = &reference.PasswordRecoveryConfiguration{MaximumDuration: totp.MaximumDuration, ConfigurationID: "reference-password-recovery-v1", PolicyID: "password-recovery", Counters: totp.Counters, RiskKeys: totp.RiskKeys, VerificationKeys: map[uint32][32]byte{1: {182}}, ActiveEnvelopeKeyID: totp.ActiveEnvelopeKeyID}
		c.PasswordSignin.MFA.AllowedMethods = []string{"totp", "recovery-code"}
		c.HTTPMFA.PasswordRecoveryUse = true
	}
	if extensions.passwordRecovery {
		totp := c.PasswordSignin.TOTP
		configureReferencePasswordRecovery(t, &c, origin)
		if extensions.passwordMFA {
			c.PasswordSignin.TOTP = totp
			c.HTTPMFA.PasswordTOTPVerify = true
		}
	}
	magic := len(protected) > 1 && protected[1]
	if magic {
		configureReferenceMagicLink(t, &c, origin)
		if fixture := extensions.magicLinkExpiry; fixture != nil {
			fixture.configureStore(&c)
		}
		if extensions.magicLinkLocale != nil {
			configureReferenceMagicLinkDeliveryLocale(t, &c)
		}
		if len(protected) > 4 && protected[4] {
			domain := c.PasswordSignup.Native.RegistrationDomain
			c.MagicLink.Request.Signup = &magicpg.SignupConfig{SchemaID: "signup-fields", SchemaVersion: 1, Domain: kernel.MagicLinkRegistrationDomainConfig{ComparisonProfile: domain.ComparisonProfile, EmailPossessionPolicyVersion: 9, CurrentIdentifierKeyVersion: domain.CurrentIdentifierKeyVersion, RetainedIdentifierKeys: domain.RetainedIdentifierKeys}}
			var err error
			c.MagicLink.Request.Possession, err = email.NewMagicLinkPossessionPolicy(email.MagicLinkPossessionConfig{Address: c.PasswordSignin.Native.Address, Issuer: origin, Audience: c.MagicLink.Request.Issuer.Audience, MaximumLifetime: c.MagicLink.Request.Lifetime, Callbacks: c.MagicLink.Request.Callbacks, Version: 9})
			if err != nil {
				t.Fatal(err)
			}
			c.MagicLink.Request.Issuer.Crypto.Limits.MaxCaveats = 18
		}
		if len(protected) > 2 && protected[2] {
			c.MagicLink.Request.MFAContinuation = true
			c.MagicLink.Consume.MFA = &magicpg.MFAChallengeConfig{Lifetime: time.Minute, MaxAttempts: 3}
			counters := c.PasswordSignup.Counters
			counterPolicy := *counters.CommandCounters
			counterPolicy.Policy, counterPolicy.Keys = c.Velocity.Native.Policy, c.Velocity.Native.Keys
			counters.CommandCounters = &counterPolicy
			admitted, err := counterPolicy.Policy.Admit("identity.mfa.totp-verify")
			if err != nil {
				t.Fatal(err)
			}
			counters.PolicyVersion = admitted.PolicyVersion
			c.MagicLink.TOTP = &reference.MagicLinkTOTPConfiguration{MaximumDuration: c.OTP.Timeout, ConfigurationID: "reference-totp-v1", PolicyID: "magic-totp", Counters: counters, RiskKeys: c.OTP.RiskKeys, ComparisonKey: [32]byte{188}, ComparisonKeyVersion: 1, ActiveEnvelopeKeyID: "issue-envelope"}
			if len(protected) > 3 && protected[3] {
				c.HTTPMFA = &reference.HTTPMFAConfiguration{TOTPVerify: true, ActorID: c.HTTPMagicLink.ActorID, PolicyRevision: c.HTTPMagicLink.PolicyRevision, VerificationNamespace: c.HTTPMagicLink.VerificationNamespace, VerificationKey: c.HTTPMagicLink.VerificationKey}
			}
		}
	}
	messages := make(chan string, 4)
	deps.DeliverySender = nativeBrowserCodeSender{codes: messages}
	if fixture := extensions.emailOTPSendDelivery; fixture != nil && fixture.reconcile != nil {
		deps.DeliverySender = fixture.reconcile.sender(deps.DeliverySender)
	}
	if extensions.adminMFARecoveryIssueGo {
		ctx = selectReferenceAdminMFARecoveryDeliveryCapture(ctx, &deps)
	}
	if extensions.mfaOTPActiveCase == "stored-locale" {
		deps.DeliverySender = mfaOTPActiveLocaleSender{Sender: deps.DeliverySender}
	}
	if fixture := extensions.mfaOTPEnrollmentLocale; fixture != nil && fixture.sms {
		deps.DeliverySender = mfaOTPEnrollmentSMSSender{Sender: deps.DeliverySender}
	}
	if toolkit := extensions.magicLinkToolkit; toolkit != nil {
		toolkit.origin, toolkit.fallback = origin, deps.DeliverySender
		deps.DeliverySender = toolkit
	}
	if localized := extensions.magicLinkLocale; localized != nil {
		deps.DeliverySender = referenceMagicLinkLocaleSender{
			endpoint:  c.MagicLink.Request.Delivery.Endpoint,
			localized: referenceSignupDeliverySender{messages: localized.messages},
			other:     nativeBrowserCodeSender{codes: messages},
		}
	}
	managedEmailChangeLocale := extensions.emailChangeCase == managedEmailChangeLocaleMode ||
		extensions.emailChangeCase == managedEmailChangeConfiguredLocaleMode
	var noticeRecipients chan string
	var changeDeliveries chan emailChangeDelivery
	if extensions.emailManagementChange {
		noticeRecipients = make(chan string, 4)
		if managedEmailChangeLocale || strings.HasPrefix(extensions.emailChangeCase, "otp-change") || strings.HasPrefix(extensions.emailChangeCase, "totp-change") || strings.HasPrefix(extensions.emailChangeCase, emailCurrentAddressHTTPMode) {
			changeDeliveries = make(chan emailChangeDelivery, 16)
		}
		deps.DeliverySender = emailChangeCaptureSender{messages: messages, recipients: noticeRecipients, deliveries: changeDeliveries}
	}
	if extensions.username {
		configureReferenceUsername(t, &c, origin, extensions.usernameTOTP)
		if fixture := extensions.securityKeyAssertion; fixture != nil && fixture.username {
			c.Username.TOTP.Challenge.AllowedMethods = []string{"totp", "security-key"}
			configureReferenceSecurityKeyOwners(t, &c, origin, c.PasswordSignin.TOTP)
		}
		if journey := extensions.usernameSigninCaptcha; journey != nil && journey.mfa {
			// The CAPTCHA-verified enrolled account completes with its key; a
			// short continuation lets the journey expire one.
			c.Username.TOTP.Challenge.AllowedMethods = []string{"totp", "security-key"}
			c.Username.TOTP.Challenge.Lifetime = 3 * time.Second
			configureReferenceSecurityKeyOwners(t, &c, origin, c.PasswordSignin.TOTP)
		}
		if extensions.usernameTOTPOnly {
			c.PasswordSignin.MFA, c.PasswordSignin.TOTP, c.PasswordSignin.Recovery, c.PasswordSignin.OTP = nil, nil, nil, nil
			c.HTTPMFA.PasswordTOTPVerify = false
		}
	}
	if extensions.emailSignin != "" || extensions.firstPasswordSource != nil {
		c.HTTPEmailSignin = &reference.HTTPEmailSigninConfiguration{ActorID: "AAAAAAAAAAAAAAAAAAAAAw", PolicyRevision: 9, TargetID: "login", Address: c.PasswordSignin.Native.Address, Check: extensions.emailSignin == "check"}
	}
	if fixture := extensions.emailOTPSendDelivery; fixture != nil {
		fixture.configure(t, &c)
	}
	if extensions.postgresBaseline {
		selectDurableReferenceAdmission(&c)
		if extensions.organizationMFAInvitationMine != nil {
			selectDurableReferenceAdmission(&organizationMFAInvitationWriter)
		}
	}
	if extensions.phoneEnrollment {
		configureReferencePhone(t, &c, origin)
		if fixture := extensions.contactPrivacyExport; fixture != nil {
			fixture.configure(t, &c)
		}
		if fixture := extensions.phoneHistoryPrivacyExport; fixture != nil {
			fixture.configure(t, &c)
		}
		if fixture := extensions.emailGenericDeliveryExport; fixture != nil {
			fixture.configure(t, &c)
		}
		if fixture := extensions.anonymizeOTPOriginExport; fixture != nil {
			fixture.configure(t, &c)
		}
		if extensions.phoneVerificationLocale != nil {
			extensions.phoneVerificationLocale.configure(&c)
		}
	}
	if extensions.phonePassword {
		c.PhoneSignin = &reference.PhoneSigninConfiguration{Policy: c.Phone.Policy}
		if extensions.phoneTOTP {
			c.PhoneSignin.TOTP = &reference.PhoneTOTPConfiguration{Challenge: *c.PasswordSignin.MFA, Completion: *c.PasswordSignin.TOTP}
			if journey := extensions.phoneSigninCaptcha; journey != nil && journey.mfa {
				// The CAPTCHA-verified enrolled account completes with its key;
				// a short continuation lets the journey expire one.
				c.PhoneSignin.TOTP.Challenge.AllowedMethods = []string{"totp", "security-key"}
				c.PhoneSignin.TOTP.Challenge.Lifetime = 3 * time.Second
				configureReferenceSecurityKeyOwners(t, &c, origin, c.PasswordSignin.TOTP)
			}
			if fixture := extensions.securityKeyAssertion; fixture != nil && fixture.phone {
				c.PhoneSignin.TOTP.Challenge.AllowedMethods = []string{"totp", "security-key"}
				// The no-usable-factor account enrolls a real email OTP factor.
				c.MFAOTPEnrollment = referenceMFAOTPEnrollmentConfig(t, &c, 3)
			}
			if fixture := extensions.trustedDeviceUse; fixture != nil && fixture.phone {
				c.PhoneSignin.TrustedDeviceUse = c.PasswordSignin.TrustedDeviceUse
			}
			if extensions.phoneTOTPOnly {
				c.PasswordSignin.MFA, c.PasswordSignin.TOTP, c.HTTPMFA = nil, nil, nil
			}
			if extensions.phoneTOTPHTTP {
				c.HTTPMFA.PhonePasswordTOTPVerify = true
				if extensions.passwordTOTPTrustedDevice != nil {
					// The phone-password completion issues the remembered
					// device the shared password policy describes.
					c.PhoneSignin.TOTP.EnableTrustedDeviceIssuance = true
				}
			}
			if fixture := extensions.phoneTrustedDeviceIssuance; fixture != nil {
				fixture.configure(t)
				if fixture.selected {
					c.PasswordSignin.TrustedDevice = &fixture.configuration
					c.PhoneSignin.TOTP.EnableTrustedDeviceIssuance = true
				}
			}
		}
		if extensions.phoneTrustedDeviceIssuance == nil {
			c.HTTPPhoneSignin = &reference.HTTPPasswordSigninConfiguration{ActorID: c.HTTPPasswordSignin.ActorID, PolicyRevision: c.HTTPPasswordSignin.PolicyRevision}
		}
	}
	if extensions.phoneOTP != "" {
		configureReferencePhoneOTPSignin(t, &c)
		if extensions.phoneOTPTOTP {
			// Only the phone SMS-code primary selects MFA; password login does not.
			m := *c.PasswordSignin.MFA
			c.PhoneOTPSignin.TOTP = &reference.PhoneOTPTOTPConfiguration{Challenge: otppg.PhoneMFAChallengeConfig{Lifetime: m.Lifetime, MaxAttempts: m.MaxAttempts, IssuerURL: m.IssuerURL, Issuer: m.Issuer}, Completion: reference.MagicLinkTOTPConfiguration(*c.PasswordSignin.TOTP)}
			// The phone-only completion route shares the strict verification quota.
			quota := c.HTTPMFA
			// TOTP completion admits through the OTP signin coordinator, so it
			// needs the deployment's admission policy, not only its query policy.
			c.OTP.Signin.Coordinator.AdmissionPolicy = c.OTP.Signin.Coordinator.QueryPolicy
			c.OTP.PreAuth.CallbackURL = origin + "/reset"
			c.PasswordSignin.MFA, c.PasswordSignin.TOTP = nil, nil
			c.HTTPMFA = &reference.HTTPMFAConfiguration{PhoneOTPTOTPVerify: true, ActorID: c.HTTPPhoneOTPSignin.ActorID, PolicyRevision: authorization.Revision(c.OTP.Signin.Coordinator.QueryPolicy.PolicyVersion), VerificationNamespace: quota.VerificationNamespace, VerificationKey: quota.VerificationKey}
		}
		if journey := extensions.phoneOTPCaptcha; journey != nil {
			journey.configure(t, &c)
		}
		if fixture := extensions.phoneOTPSendLocalization; fixture != nil {
			fixture.configure(t, &c)
		}
		if fixture := extensions.phoneOTPSigninLocalization; fixture != nil {
			fixture.configure(t, &c)
		}
	}
	var phoneResetScreeningCalls *atomic.Int32
	if extensions.phonePasswordReset {
		calls, phoneResetScreeningCalls = configureReferencePhonePasswordReset(t, &c, origin)
		if fixture := extensions.phoneResetRequestOutputs; fixture != nil && fixture.retainsModernHistories() {
			c.PhonePasswordReset.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance = true
		}
		if fixture := extensions.phoneResetRequestOutputs; fixture != nil && fixture.suppression != nil {
			fixture.suppression.configure(&c)
		}
		if extensions.phoneResetDeliveryLocales {
			configureReferencePhonePasswordResetLocales(t, &c)
		}
	}
	if extensions.phoneRemoval != "" {
		calls = configureReferencePhoneRemoval(t, &c, extensions.phoneRemoval)
	}
	if extensions.phoneChange {
		calls = configureReferencePhoneChange(t, &c)
		if locale := extensions.phoneChangeLocale; locale != nil {
			locale.configureIssuance(&c, &c.PhoneChange.Issuance)
		}
	}
	var emailUpgrade *reference.StoreConfiguration
	var passkeyGuardBase *reference.StoreConfiguration
	managedEmailLinkLocale := extensions.emailChangeCase == managedEmailLinkLocaleMode
	if managedEmailLinkLocale || managedEmailChangeLocale || extensions.emailRemoval || extensions.emailChangeCase == "graph" || extensions.emailChangeCase == "graph-upgrade" || extensions.emailChangeCase == "shared-http" || extensions.emailChangeCase == "keyed-graph" || extensions.emailChangeCase == "request-http" || strings.HasPrefix(extensions.emailChangeCase, emailCurrentAddressHTTPMode) || extensions.emailChangeCase == "change-origin-graph" || strings.HasPrefix(extensions.emailChangeCase, "totp-change") || strings.HasPrefix(extensions.emailChangeCase, "otp-change") || strings.HasPrefix(extensions.emailChangeCase, "otp-verification") {
		var retainedTargets []passwordpg.ReauthenticationTarget
		if strings.HasPrefix(extensions.emailChangeCase, "totp-change") || selectedReferenceEmailLifecycleCheckpoint(t) || extensions.emailLifecycleDeletion != nil || extensions.emailHistoryPrivacyExport != nil || extensions.emailDeliveryMetadataExport != nil {
			retainedTargets = append(retainedTargets, c.PasswordVerification.Native.Targets...)
		}
		if settlementGraph(t) {
			// The settlement graph's passkey self-check below guards the
			// graph's own composition. configureReferenceEmailGraph swaps in
			// the email graph's own PasswordVerification, which the check's
			// isolations (it removes user anonymization) do not reach, so
			// the check runs on the configuration as it was before.
			beforeEmailGraph := c
			passkeyGuardBase = &beforeEmailGraph
		}
		calls = configureReferenceEmailGraph(t, &c, origin, extensions.emailManagementChange)
		if strings.HasPrefix(extensions.emailChangeCase, "totp-change") || selectedReferenceEmailLifecycleCheckpoint(t) || extensions.emailLifecycleDeletion != nil || extensions.emailHistoryPrivacyExport != nil || extensions.emailDeliveryMetadataExport != nil {
			// Email graph supplies its own proof configuration. Add the genuine
			// enrollment target to that final configuration, not its predecessor.
			c.PasswordVerification.Native.Targets = append(c.PasswordVerification.Native.Targets, retainedTargets...)
		}
		if selectedReferenceEmailLifecycleCheckpoint(t) {
			configureReferenceEmailLifecycleCheckpointCounters(t, &c)
		}
		if fixture := extensions.emailHistoryPrivacyExport; fixture != nil {
			fixture.configure(t, &c)
		}
		if fixture := extensions.emailDeliveryMetadataExport; fixture != nil {
			fixture.configure(t, &c)
		}
		if strings.HasPrefix(extensions.emailChangeCase, "totp-change") {
			// This selected graph has one durable risk policy. MFA counters must
			// bind that policy too, not the superseded velocity-only fixture.
			counter := *c.PasswordSignup.Counters.CommandCounters
			owners := []struct {
				config *riskpg.Config
				action risk.Action
			}{{&c.MFAEnrollment.Native.Counters, "identity.mfa.enable"}, {&c.PasswordSignin.Recovery.Counters, "identity.mfa.recovery-use"}}
			if c.PasswordSignin.TOTP != nil {
				owners = append(owners, struct {
					config *riskpg.Config
					action risk.Action
				}{&c.PasswordSignin.TOTP.Counters, "identity.mfa.totp-verify"})
			}
			for _, selected := range owners {
				admitted, err := counter.Policy.Admit(selected.action)
				if err != nil {
					t.Fatal("selected email MFA policy", err)
				}
				selected.config.CommandCounters, selected.config.PolicyVersion = &counter, admitted.PolicyVersion
			}
		}
		if strings.HasPrefix(extensions.emailChangeCase, "otp-change") {
			configureReferenceEmailOTPChange(t, &c)
			c.Email.OTPChangeInitialPrimary = extensions.emailOTPInitialPrimary && extensions.emailChangeCase != "otp-change-initial-unselected"
			if extensions.emailChangeCase == "otp-change-generic" {
				verification := *c.Email.Change
				verification.Native.Change = nil
				verification.Native.ChangeNotification = nil
				c.Email.Verification = &verification
				target := c.PasswordVerification.Native.Targets[0]
				target.Action = "identity.email.verification-send"
				c.PasswordVerification.Native.Targets = append(c.PasswordVerification.Native.Targets, target)
			}
			if extensions.emailChangeCase == "otp-change-expiry" || extensions.emailChangeCase == "otp-change-final-expiry" {
				c.Email.Change.Native.Lifetime = 3 * time.Second
			}
			if extensions.emailChangeCase == "otp-change-final-expiry" {
				// Leave the real command/risk/current-session budgets longer than
				// original change validity so only the final original fence denies.
				c.OTP.Timeout = 5 * time.Second
				c.OTP.Coordinator.MaximumDuration = 5 * time.Second
				c.OTP.Coordinator.LeaseDuration = 6 * time.Second
			}
			if extensions.emailChangeCase == "otp-change-reference-https" || extensions.emailChangeCase == localizedEmailOTPChangeMode || extensions.emailChangeCase == emailOTPChangeToolkitMode {
				c.HTTPEmailOTPChange = &reference.HTTPEmailOTPChangeConfiguration{Origin: origin, Device: *c.HTTPPreAuth.Device, PolicyRevision: 9}
			}
		}
		if strings.HasPrefix(extensions.emailChangeCase, "otp-verification") {
			configureReferenceEmailOTP(t, &c)
			if extensions.emailChangeCase == "otp-verification-no-otp-signin" {
				c.OTP.Signin = nil
			}
			if extensions.emailChangeCase == emailOTPStaleSessionMode {
				// A short freshness limit lets the original session go stale.
				c.Email.OTPVerification.FreshnessLimit = time.Second
			}
			if extensions.emailChangeCase == "otp-verification-reference-https" || extensions.emailChangeCase == emailOTPStaleSessionMode || extensions.emailChangeCase == localizedEmailOTPMode {
				c.HTTPEmailOTPVerification = &reference.HTTPEmailOTPVerificationConfiguration{Origin: origin, Device: *c.HTTPPreAuth.Device, PolicyRevision: 9}
			}
		}
		if extensions.emailRemoval {
			configureReferenceEmailRemoval(t, &c)
			c.Email.Removal.Primary.AdministrativeTargets = extensions.administrativeEmailRemoval
			if extensions.emailChangeCase == "removal-admin-output-unknown" {
				// Exercise real lease expiry after a lost preparation-output
				// acknowledgement, without editing durable clock/provenance rows.
				c.PasswordVerification.Native.Coordinator.LeaseDuration = time.Second
			}
			if emailRemovalCreatesPrimary(extensions.emailChangeCase) {
				configureReferenceEmailRemovalPrimary(&c)
			}
			if extensions.emailChangeCase == "removal-http" || extensions.emailChangeCase == "removal-only-http" || extensions.emailChangeCase == "removal-replace-http" || extensions.emailChangeCase == "removal-admin-http" {
				c.HTTPEmailRequests = &reference.HTTPEmailRequestsConfiguration{AddressRemove: true, AdministrativeRemovalTargets: extensions.administrativeEmailRemoval, Origin: origin, PolicyRevision: 9}
			}
		}
		if managedEmailLinkLocale || managedEmailChangeLocale || extensions.emailChangeCase == "keyed-graph" || extensions.emailChangeCase == "request-http" || strings.HasPrefix(extensions.emailChangeCase, emailCurrentAddressHTTPMode) || extensions.emailChangeCase == "change-origin-graph" || strings.HasPrefix(extensions.emailChangeCase, "otp-change") {
			keys, err := kernel.NewRequestKeyConfig("reference-managed-email", [32]byte{219}, c.OTP.RequestKeys.Policy)
			if err != nil {
				t.Fatal(err)
			}
			keyed, err := passwordpg.NewKeyedEmailManagementConfig(keys, [32]byte{220})
			if err != nil {
				t.Fatal(err)
			}
			if extensions.emailManagementChange {
				c.Email.Change.Keyed = &keyed
			} else {
				c.Email.Verification.Keyed = &keyed
			}
		}
		if extensions.emailChangeCase == "request-http" {
			c.HTTPEmailAddresses = &reference.HTTPEmailAddressesConfiguration{Get: true, List: true}
			c.HTTPEmailRequests = &reference.HTTPEmailRequestsConfiguration{VerificationSend: !extensions.emailManagementChange, ChangeRequest: extensions.emailManagementChange, ChangeConfirm: extensions.emailManagementChange, Origin: origin, ActorID: c.HTTPRegistrationVerification.ActorID, PolicyRevision: c.HTTPRegistrationVerification.PolicyRevision}
			if !extensions.emailManagementChange {
				c.HTTPRegistrationVerification.ManagedAddresses = true
			}
		}
		if strings.HasPrefix(extensions.emailChangeCase, emailCurrentAddressHTTPMode) {
			configureReferenceEmailCurrentAddress(t, &c, origin, extensions.emailChangeCase)
		}
		if extensions.emailChangeCase == "shared-http" {
			c.HTTPRegistrationVerification.ManagedAddresses = true
			c.HTTPEmailAddresses = &reference.HTTPEmailAddressesConfiguration{Get: true, List: true}
		}
		if extensions.emailChangeCase == "graph-upgrade" || extensions.emailChangeCase == "removal-upgrade" {
			selected := c
			emailUpgrade = &selected
			c.Email, c.PasswordVerification = nil, nil
		}
	} else if extensions.emailChangeCase == "queries-graph" || extensions.emailChangeCase == "queries-http" || extensions.emailChangeCase == "queries-standalone-http" || extensions.emailChangeCase == "queries-get-http" {
		c.Email = &reference.EmailConfiguration{Addresses: referenceEmailQueryConfiguration()}
		if extensions.emailChangeCase != "queries-graph" {
			c.HTTPEmailAddresses = &reference.HTTPEmailAddressesConfiguration{Get: true, List: extensions.emailChangeCase != "queries-get-http"}
			if extensions.emailChangeCase == "queries-standalone-http" {
				c.HTTPSession = nil
				c.HTTPEmailAddresses.StandaloneRate = &reference.EmailAddressStandaloneRateConfiguration{Namespace: "reference-email-reads", EmergencyMaximumKeys: 128, Degraded: func(context.Context, identityhttp.SafeRateEvent) error {
					t.Error("unexpected read-rate degradation")
					return nil
				}}
				f.emailQueriesStandalone = true
			}
		}
	}
	if extensions.administrativeEmailQueries {
		for _, mode := range []string{"missing", "zero", "over-budget"} {
			invalid, selectedEmail, selectedAddresses := c, *c.Email, *c.Email.Addresses
			selectedEmail.Addresses, invalid.Email = &selectedAddresses, &selectedEmail
			switch mode {
			case "missing":
				selectedAddresses.AdministrativeAudit = nil
			case "zero":
				selectedAddresses.AdministrativeAudit = &reference.EmailAddressAuditConfiguration{}
			case "over-budget":
				selectedAddresses.AdministrativeAudit = &reference.EmailAddressAuditConfiguration{MaximumDuration: time.Minute}
			}
			if graph, err := reference.ComposeStores(invalid, deps); err == nil {
				bounded, stop := context.WithTimeout(context.Background(), time.Second)
				_ = graph.Close(bounded)
				stop()
				t.Fatal("administrative HTTP accepted missing or unbounded required audit", mode)
			}
		}
	}
	for _, namespace := range []string{"", "other-users"} {
		invalid, selected := c, *c.PasswordSignup
		selected.Native.AuthorizationNamespace = namespace
		invalid.PasswordSignup = &selected
		if graph, err := reference.ComposeStores(invalid, deps); err == nil {
			bounded, stop := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			stop()
			t.Fatal("registration accepted absent or mismatched signin authority namespace")
		}
	}
	if c.HTTPRegistrationVerification != nil && c.HTTPRegistrationVerification.ManagedAddresses {
		invalid, selectedEmail := c, *c.Email
		selectedVerification := *selectedEmail.Verification
		selectedVerification.Native.Issuer.Crypto.Issuer = "https://foreign-issuer.example"
		selectedEmail.Verification = &selectedVerification
		invalid.Email = &selectedEmail
		if graph, err := reference.ComposeStores(invalid, deps); err == nil {
			bounded, stop := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			stop()
			t.Fatal("shared confirmation accepted mismatched trusted issuer namespaces")
		}
	}
	var verificationHooks *referenceVerificationHooks
	if extensions.confirmationHooks != "" {
		f.confirmationHooks = configureRemainingConfirmationHooks(t, &c, f, extensions.confirmationHooks)
	}
	if fixture := extensions.operationHooks; fixture != nil {
		fixture.configure(t, &c)
		f.operationHooks = fixture
	}
	if fixture := extensions.methodLastLogin; fixture != nil {
		fixture.configure(t, &c)
		f.methodLastLogin = fixture
	}
	// After every provider profile is configured (phone adds its own).
	if receipt := extensions.deliveryReceipt; receipt != nil {
		receipt.configure(&c)
	}
	if receipt := f.deliveryCompletionReceipt; receipt != nil {
		receipt.configure(&c)
	}
	if extensions.verificationHooks != "" {
		verificationHooks = configureReferenceVerificationHooks(t, &c, f, extensions.verificationHooks)
	}
	var phoneRemovalUpgrade *reference.StoreConfiguration
	var passkeyUpgrade *reference.StoreConfiguration
	if extensions.passkeyUpgrade {
		selected := c
		passkeyUpgrade, c.Passkey = &selected, nil
		// HTTP transport is enabled with the real successor owner, not on the
		// baseline graph used to create and verify the existing account.
		c.HTTPPasskey = nil
		if extensions.passkeyTOTP && extensions.passkeyHTTP {
			c.HTTPMFA = nil
		}
		baselineSession := *c.Session
		baselineSession.Passkey = false
		c.Session = &baselineSession
	}
	if extensions.phoneRemoval == "upgrade" {
		selected := c
		phoneRemovalUpgrade, c.PhoneRemoval = &selected, nil
	}
	var phoneChangeUpgrade *reference.StoreConfiguration
	if extensions.phoneChange {
		selected := c
		phoneChangeUpgrade, c.PhoneChange = &selected, nil
	}
	if extensions.phonePasswordReset && !extensions.phoneResetRollback && !extensions.completionCommitFault && !extensions.anonymizePhoneResetCompletionOutputs {
		proveReferencePhoneResetMixedSchemaRejected(t, c, deps, selectedReset)
	}
	if extensions.passkeySessionHTTP {
		invalid := c
		if passkeyGuardBase != nil {
			invalid = *passkeyGuardBase
		}
		if passkeyUpgrade != nil {
			invalid = *passkeyUpgrade
		}
		invalid.Passkey = nil
		// Isolate common-session selection from the separately selected owners
		// that also reject a graph without native passkeys.
		invalid.HTTPPasskey = nil
		invalid.UserAnonymization = nil
		if invalid.PhonePasswordReset != nil && invalid.PhonePasswordReset.Request.Suppression {
			// Suppression requires the anonymization histories removed above;
			// isolate the passkey guard from that separate requirement.
			reset := *invalid.PhonePasswordReset
			reset.Request.Suppression, reset.Request.RequestKeys.PhonePasswordResetRequestSuppression, reset.Request.Risk.Store.SuppressedInitiation = false, false, false
			invalid.PhonePasswordReset = &reset
			if invalid.HTTPPhonePasswordReset != nil {
				http := *invalid.HTTPPhonePasswordReset
				http.ReportSendLimited = false
				invalid.HTTPPhonePasswordReset = &http
			}
		}
		invalid.HTTPUserAnonymization = nil
		if a := invalid.AdminAuthorization; a != nil && a.UserDelete != nil {
			// Admin user deletion requires user anonymization too.
			copied, routes := *a, *a.HTTP
			copied.UserDelete, routes.UserDelete = nil, false
			copied.HTTP = &routes
			invalid.AdminAuthorization = &copied
		}
		if extensions.passkeyTOTP && extensions.passkeyHTTP {
			invalid.HTTPMFA = nil
		}
		if invalid.HTTPPasskeySessionRefresh {
			graph, err := reference.ComposeStores(invalid, deps)
			if err == nil {
				bounded, stop := context.WithTimeout(context.Background(), time.Second)
				_ = graph.Close(bounded)
				stop()
				t.Fatal("passkey refresh selected without a native passkey owner")
			}
			var input identity.InvalidInputError
			if !errors.As(err, &input) || input.Field != "reference_http_session_refresh" {
				t.Fatal("missing passkey owner did not reach the refresh selection guard", err)
			}
			invalid.HTTPPasskeySessionRefresh = false
		}
		graph, err := reference.ComposeStores(invalid, deps)
		if err == nil {
			bounded, stop := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			stop()
			t.Fatal("common passkey selection invented an unconfigured native issuer")
		}
		var input identity.InvalidInputError
		if !errors.As(err, &input) || input.Field != "reference_session" {
			t.Fatal("missing common passkey owner did not reach its selection guard", input.Field, err)
		}
	}
	if extensions.passkeyHTTP {
		selected := c
		if passkeyUpgrade != nil {
			selected = *passkeyUpgrade
		}
		proveReferencePasskeyHTTPPrimarySelection(t, selected, deps)
	}
	if extensions.passkeyTOTPManagement || extensions.passkeyTOTPEnrollment || extensions.passkeyTOTPDeletion {
		invalid := c
		if passkeyUpgrade != nil {
			invalid = *passkeyUpgrade
		}
		selected := *invalid.Passkey
		selected.TOTP = nil
		if extensions.passkeyTOTPDeletion {
			// Isolate removal's dependency rather than failing first on the
			// additional-enrollment profile used to create the second key.
			selected.SessionEnrollment = nil
		}
		invalid.Passkey = &selected
		if graph, err := reference.ComposeStores(invalid, deps); err == nil {
			bounded, stop := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			stop()
			t.Fatal("completed-MFA credential workflow accepted missing native TOTP owner")
		}
	}
	if extensions.passkeyDeletion {
		selected := c
		if passkeyUpgrade != nil {
			selected = *passkeyUpgrade
		}
		proveReferencePasskeyDeletionSelection(t, selected, deps)
	}
	var organizationUpgrade *reference.StoreConfiguration
	if extensions.organizationTeams {
		proveReferenceOrganizationTeamsSelection(t, c, deps)
	}
	if extensions.organizationTeamCRUD {
		proveReferenceOrganizationTeamCRUDSelection(t, c, deps)
	}
	if extensions.organizationRoles {
		proveReferenceOrganizationRolesSelection(t, c, deps)
	}
	// The single-factor selection rows assume no MFA graph; the TOTP owner
	// proof checks its own selection.
	if extensions.organizationTransfer && !extensions.organizationMFAOwner {
		proveReferenceOrganizationTransferSelection(t, c, deps)
	}
	if extensions.organizationLifecycle && !extensions.organizationMFAOwner {
		proveReferenceOrganizationLifecycleSelection(t, c, deps)
	}
	if extensions.organizationDeletion {
		proveReferenceOrganizationDeletionSelection(t, c, deps)
		if !extensions.organizationMFAOwner && !extensions.organizationMFAOTPOwner && (extensions.securityKeyAssertion == nil || !extensions.securityKeyAssertion.organizationStepUp) {
			proveReferenceOrganizationDeletionEntryPointManifest(t, c, deps, origin)
		}
	}
	if extensions.organizationArchiveKeys != nil {
		proveReferenceOrganizationArchiveKeysSelection(t, c, deps)
	}
	if extensions.organizationUpgrade {
		successor := c
		organizationUpgrade = &successor
		if extensions.organizationRoles {
			org, transport := *c.Organization, *c.HTTPOrganization
			c.Organization, c.HTTPOrganization = &org, &transport
			if !extensions.organizationTeamBindings {
				org.Core.DynamicRoles = organization.DynamicRoleConfig{}
			}
			org.DirectRoleBindings = false
			org.TeamRoleBindings = false
			transport.PermissionCheck = false
			transport.RoleCreate, transport.RoleUpdate, transport.RoleDelete, transport.RoleGet, transport.RoleList = false, false, false, false, false
		} else if extensions.organizationTeamCRUD {
			// Upgrade actual installed team membership, preserving its histories,
			// live binding and original command custody under lifecycle steps3/4.
			org, transport := *c.Organization, *c.HTTPOrganization
			c.Organization, c.HTTPOrganization = &org, &transport
			org.Core.Teams.LifecycleVersion = 0
			transport.TeamCreate, transport.TeamUpdate = false, false
			transport.TeamDelete, transport.TeamList = false, false
		} else {
			c.Organization, c.HTTPOrganization = nil, nil
		}
	}
	if extensions.socialOIDCHTTPSignin || extensions.socialOIDCHTTPSigninToken || extensions.socialOIDCHTTPPopup || extensions.oauthProxyPreview {
		configureReferenceSocialSigninHTTP(t, &c)
	}
	if extensions.anonymizeOAuthProxy {
		// Keep the policy and cookies the factors already bound.
		policy, signin, otp, native := c.DurableAdmission.Policy, c.PasswordSignin.Native.Issuance.Cookie, c.OTP.Signin.Issuer.Cookie, c.Session.Native.Cookie
		configureReferenceSocialSigninHTTP(t, &c)
		c.DurableAdmission.Policy, c.PasswordSignin.Native.Issuance.Cookie, c.OTP.Signin.Issuer.Cookie, c.Session.Native.Cookie = policy, signin, otp, native
		// The anonymization target's preview retains account associations,
		// so the applied proxy consumer is selected.
		f.anonymizeOAuthProxy = configureReferenceOAuthProxyPreview(t, &c, origin, f.anonymizeOAuthIssuer)
		f.anonymizeOAuthProxy.previewPool = deps.PostgreSQL
		c.OAuthProxyPreview.Native.RetainAccountAssociation = true
	}
	if extensions.socialOIDCHTTPPopup {
		c.HTTPSocialOAuth.Popup = true
		rejectReferenceSigninToken(t, &c, extensions.socialOIDCPopupReject)
	}
	if extensions.socialOIDCLogout {
		configureReferenceSocialLogout(t, &c, socialIssuer)
	}
	if extensions.socialOIDCHTTPSigninToken {
		c.HTTPSocialOAuth.SigninToken = true
		rejectReferenceSigninToken(t, &c, extensions.socialOIDCSigninTokenReject)
		if extensions.socialOIDCSigninTokenMFA {
			configureReferenceSocialMFA(t, &c)
		}
	}
	if extensions.socialOIDCSignup != "" {
		configureReferenceSocialSignup(t, &c, socialIssuer, extensions.socialOIDCSignup)
		rejectReferenceFormPost(t, &c, extensions.socialOIDCFormPostReject)
	}
	if extensions.socialOIDCFormPostLinkHTTP {
		configureReferenceSocialFormPostLink(t, &c, socialIssuer)
		if extensions.socialOIDCFormPostMFA {
			configureReferenceSocialMFA(t, &c)
		}
	}
	var proxyPreview *referenceOAuthProxyPreviewProof
	if extensions.oauthProxyPreview {
		proxyPreview = configureReferenceOAuthProxyPreview(t, &c, origin, socialIssuer)
		proxyPreview.previewPool = deps.PostgreSQL
		proxyPreview.maintenance = extensions.oauthProxyMaintenance
		if extensions.oauthProxyProviderAuthority {
			proxyPreview.prepareProviderAuthority(t, ctx)
		}
		if extensions.oauthProxyRetirement {
			proxyPreview.prepareRetirementAuthority(t)
		}
	}
	var oneTapSigning *rsa.PrivateKey
	if extensions.oneTapRedirect {
		oneTapSigning = configureReferenceOneTapRedirect(t, &c, origin)
	} else if extensions.oneTapSignup {
		oneTapSigning = configureReferenceOneTapSignup(t, &c, origin, extensions.oneTapSignupReadiness)
	} else if extensions.oneTapAssertion && extensions.anonymizeOneTap {
		oneTapSigning = configureReferenceOneTapProfileWithPolicy(t, &c, origin, true)
	} else if extensions.oneTapAssertion {
		oneTapSigning = configureReferenceOneTapAssertion(t, &c, origin)
	} else if extensions.oneTapPopup {
		oneTapSigning = configureReferenceOneTapPopup(t, &c, origin)
	}
	if extensions.anonymizeOneTap {
		configureReferenceOneTapAnonymization(t, &c)
	}
	if fixture := extensions.oneTapProviderEpoch; fixture != nil {
		fixture.configure(t, &c, deps)
	}
	if fixture := extensions.oneTapGlobal; fixture != nil {
		fixture.configure(t, &c)
	}
	if fixture := extensions.oneTapLink; fixture != nil {
		fixture.configure(t, &c)
	}
	if extensions.sessionCache != nil {
		extensions.sessionCache.configure(t, &c)
	}
	if witness := extensions.canonicalSessionCache; witness != nil {
		witness.configure(t, &c)
	}
	if witness := extensions.canonicalSessionFamilyCache; witness != nil {
		witness.configure(t, &c)
	}
	if extensions.sessionEnrichment != nil {
		extensions.sessionEnrichment.configure(t, &c)
	}
	if extensions.sessionLastLoginMethod != nil {
		extensions.sessionLastLoginMethod.configure(t, &c)
	}
	if extensions.sessionDurableLastLogin {
		configureReferenceDurableLastLogin(t, &c)
	}
	if witness := extensions.passwordTOTPLastLogin; witness != nil {
		witness.configure(t, &c)
	}
	if witness := extensions.mfaLastLogin; witness != nil {
		witness.configure(t, &c)
	}
	if witness := extensions.emailOTPReset; witness != nil {
		witness.configure(t, &c, selectedReset, origin)
	}
	if extensions.sessionDurableLastLoginHTTP {
		c.HTTPSession.DurableLastLoginMethod = &reference.HTTPSessionDurableLastLoginMethodConfiguration{RequestKeys: c.OTP.RequestKeys}
	}
	if extensions.localePreferences {
		configureReferenceLocalePreferences(t, &c)
		if fixture := extensions.localePreferenceDeletion; fixture != nil {
			fixture.configure(t, &c)
		}
		if fixture := extensions.localePreferenceReadOnly; fixture != nil {
			fixture.configure(t, &c)
		}
		if fixture := extensions.localePreferenceMagicLinkRead; fixture != nil {
			fixture.configure(t, &c)
		}
		if fixture := extensions.localePreferenceTrustedDeviceRead; fixture != nil {
			fixture.configure(t, &c)
		}
		if phoneChangeUpgrade != nil && extensions.phoneChangeLocale != nil {
			phoneChangeUpgrade.LocalePreferences = c.LocalePreferences
		}
		if extensions.localePreferencesHTTP {
			c.HTTPLocalePreferences = &reference.HTTPLocalePreferencesConfiguration{
				Get: true, Set: true, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
			}
		}
		if fixture := extensions.localePreferenceOTPWrite; fixture != nil {
			fixture.configure(t, &c, origin)
		}
		if fixture := extensions.localePasskeyWrite; fixture != nil {
			fixture.configure(t, &c, origin)
		}
		if fixture := extensions.localePasswordTOTPWrite; fixture != nil {
			fixture.configure(t, &c, origin)
			ctx = context.WithValue(ctx, referencePasswordTOTPLocaleContextKey{}, fixture)
		}
		if fixture := extensions.localeMagicLinkWrite; fixture != nil {
			fixture.configure(t, &c, origin)
		}
		if extensions.localeEmailDenial {
			configureReferenceLocalizedEmailGet(t, &c)
			if extensions.localeEmailHints {
				configureReferenceLocaleHints(t, &c, &deps)
			}
		}
		if extensions.emailChangeCase == localizedEmailOTPMode {
			configureReferenceLocalizedEmailOTP(&c)
		}
		if extensions.emailChangeCase == localizedEmailOTPChangeMode {
			configureReferenceLocalizedEmailOTPChange(&c)
		}
		if managedEmailLinkLocale {
			configureReferenceManagedEmailLinkLocale(t, &c)
		}
		if managedEmailChangeLocale {
			configureReferenceManagedEmailChangeLocale(t, &c, extensions.emailChangeCase)
		}
	}
	if extensions.directorySyncSCIMStart {
		configureReferenceSCIMManagedCreate(t, &c, *directorySCIMStartSource)
		configureReferenceSCIMManagedConnectionDelete(t, &c, *directorySCIMStartSource, origin)
	}
	if extensions.scimManagedCreate || extensions.scimManagedUsersList || extensions.scimManagedUsersGet || extensions.scimManagedUsersCreate || extensions.scimManagedUsersDelete || extensions.scimManagedUsersPatch || extensions.scimManagedUsersReplace || extensions.scimManagedUsersSearch || extensions.scimManagedGroupsRead || extensions.scimManagedGroupsSearch || extensions.scimManagedGroupsCreate || extensions.scimManagedGroupsReplace || extensions.scimManagedGroupsPatch || extensions.scimManagedGroupsDelete || extensions.scimManagedRootSearch {
		configureReferenceSCIMManagedCreate(t, &c, *scimBulkSource)
	}
	if extensions.scimManagedTokenRevoke {
		configureReferenceSCIMManagedTokenRevoke(t, &c, *scimBulkSource)
	}
	if extensions.scimManagedMappingUpdate {
		configureReferenceSCIMManagedMappingUpdate(t, &c, *scimBulkSource, origin)
	}
	if extensions.scimManagedConnectionReconcile {
		configureReferenceSCIMManagedConnectionReconcile(t, &c, *scimBulkSource, origin)
		if extensions.scimManagedConnectionReconcileAcceptance != "" {
			configureReferenceSCIMManagedConnectionWithdrawalAcceptance(t, &c,
				extensions.scimManagedConnectionReconcileAcceptance == "membership-withdrawal")
		}
		if extensions.scimGroupWithdrawal {
			configureReferenceSCIMGroupWithdrawal(t, &c)
		}
		if extensions.scimGroupRepair {
			configureReferenceSCIMGroupRepair(t, &c)
		}
	}
	if extensions.scimManagedConnectionDelete {
		configureReferenceSCIMManagedConnectionDelete(t, &c, *scimBulkSource, origin)
	}
	if extensions.scimFinalization != nil {
		extensions.scimFinalization.configure(t, &c, deps, origin)
	}
	if extensions.scimStandalonePatchWriterRollout {
		c.SCIMDeletionHistory = reference.SCIMDeletionHistoryPrepare
	}
	if extensions.scimManagedRotation {
		configureReferenceSCIMManagedRotation(t, &c, *scimBulkSource, origin)
	}
	if extensions.scimConnectionService {
		configureReferenceSCIMConnectionService(t, &c, *scimBulkSource)
	}
	if extensions.scimManagedUsersList {
		configureReferenceSCIMManagedUsersList(&c, extensions.scimManagedCreate)
		proveReferenceSCIMUsersListRejectsCompetingOwners(t, c, deps)
	}
	if extensions.scimManagedUsersGet {
		configureReferenceSCIMManagedUsersGet(&c)
		proveReferenceSCIMUsersGetRejectsCompetingOwners(t, c, deps)
	}
	if extensions.scimManagedUsersCreate {
		configureReferenceSCIMManagedUsersCreate(&c, extensions.scimManagedCreate)
		proveReferenceSCIMUsersCreateRejectsCompetingOwners(t, c, deps)
	}
	if extensions.scimManagedUsersDelete {
		configureReferenceSCIMManagedUsersDelete(&c, extensions.scimManagedCreate)
	}
	if extensions.scimManagedUsersPatch {
		configureReferenceSCIMManagedUsersPatch(&c, extensions.scimManagedCreate)
	}
	if extensions.scimManagedUsersReplace {
		configureReferenceSCIMManagedUsersReplace(&c, extensions.scimManagedCreate)
	}
	if extensions.scimManagedUsersSearch {
		configureReferenceSCIMManagedUsersSearch(&c)
		proveReferenceSCIMUsersSearchRejectsCompetingOwners(t, c, deps)
	}
	if extensions.scimManagedGroupsRead {
		configureReferenceSCIMManagedGroupsRead(&c)
	}
	if extensions.scimManagedGroupBulk || extensions.scimManagedBulkUserDelete {
		configureReferenceSCIMManagedGroupBulk(&c, extensions.scimManagedBulkUserDelete)
	}
	if extensions.scimManagedBulkUserCreate {
		configureReferenceSCIMManagedBulkUserCreate(&c)
	}
	if extensions.scimManagedBulkUserReplace {
		configureReferenceSCIMManagedBulkUserReplace(&c)
	}
	if extensions.scimManagedBulkUserPatch {
		configureReferenceSCIMManagedBulkUserPatch(&c)
	}
	if extensions.scimManagedGroupsCreate {
		configureReferenceSCIMManagedGroupsCreate(&c)
	}
	if extensions.scimManagedGroupsReplace {
		configureReferenceSCIMManagedGroupsReplace(&c)
	}
	if extensions.scimManagedGroupsPatch {
		configureReferenceSCIMManagedGroupsPatch(&c)
	}
	if extensions.scimManagedGroupsDelete {
		configureReferenceSCIMManagedGroupsDelete(&c)
	}
	if extensions.scimManagedGroupsSearch {
		configureReferenceSCIMManagedGroupsSearch(&c)
	}
	if extensions.scimManagedRootSearch {
		configureReferenceSCIMManagedRootSearch(&c)
	}
	c.HTTPManagedSCIMDiscovery = extensions.scimManagedDiscovery
	c.HTTPManagedSCIMServiceProviderConfig = extensions.scimManagedServiceProviderConfig
	if extensions.enforcementActivation || extensions.ssoBreakGlassIssueHTTPS {
		if c.PasswordSignin == nil {
			t.Fatal("required SSO fixture has no actual password owner")
		}
		c.PasswordSignin.Native.SigninPolicy = ssopg.EnforcementSigninPolicy{}
		c.OTP.Signin, c.HTTPEmailSignin = nil, nil
	}
	if c.UserAnonymization != nil && (c.Passkey != nil || c.SecurityKeys != nil) && c.UserAnonymization.WebAuthn == nil {
		// The short-lease composition below needs the required webauthn worker too.
		configureReferenceWebAuthnAnonymization(t, &c)
	}
	if c.UserAnonymization != nil && c.Passkey != nil && c.UserAnonymization.Passkey == nil {
		// A composed passkey store requires the passkey anonymization worker.
		configureReferencePasskeyAnonymization(t, &c)
	}
	if extensions.privacyArchiveErasure {
		shortLeaseConfig := c
		shortOTP := *c.OTP
		shortOTP.Coordinator.LeaseDuration = 500 * time.Millisecond
		shortLeaseConfig.OTP = &shortOTP
		shortLeaseStores, err := reference.ComposeStores(shortLeaseConfig, deps)
		if err != nil {
			t.Fatal("erasure selection rejected a valid short OTP command lease", err)
		}
		if err := shortLeaseStores.Close(ctx); err != nil {
			t.Fatal("close short-lease stores without closing the borrowed pool", err)
		}
	}
	var auditRetentionPolicy *referenceAuditRetentionAdministrationPolicy
	if extensions.auditRetentionPolicyAdmin {
		keys := c.OTP.RequestKeys
		keys.Namespace = referenceAuditPolicyKeyNamespace
		auditRetentionPolicy = &referenceAuditRetentionAdministrationPolicy{revision: authorization.Revision(keys.Policy.PolicyVersion)}
		keys.Policy.Authorization = auditRetentionPolicy
		c.AuditRetentionPolicyAdministration = &reference.AuditRetentionPolicyAdministrationConfiguration{
			RequestKeys: keys, Reasons: []string{"retention_alignment", "reviewed"},
		}
	}
	if extensions.auditRetentionPolicyHTTP {
		configureReferenceAuditRetentionPolicyHTTP(t, &c, origin)
	}
	var auditLegalHold *referenceAuditLegalHoldPolicy
	if extensions.auditLegalHoldHTTP {
		auditLegalHold = configureReferenceAuditLegalHoldHTTP(t, &c, origin)
	}
	var auditGetPolicy *referenceAuditGetPolicy
	if extensions.auditGet || extensions.auditList || extensions.auditSearch {
		auditGetPolicy = configureReferenceAuditGet(t, ctx, f, &c, &deps)
	}
	var auditRetentionRoles *referenceAuditRetentionRoles
	if extensions.auditRetentionDeletion {
		auditRetentionRoles = configureReferenceAuditRetentionDeletion(t, ctx, f, &c, &deps)
	}
	var auditListPolicy *referenceAuditListPolicy
	if extensions.auditList {
		auditListPolicy = &referenceAuditListPolicy{}
		c.AuditInvestigation.Authorization = auditListPolicy
	}
	var auditSearchPolicy *referenceAuditSearchPolicy
	if extensions.auditSearch {
		auditSearchPolicy = &referenceAuditSearchPolicy{}
		c.AuditInvestigation.Authorization = auditSearchPolicy
		c.AuditInvestigation.RetainInvestigationIntents = extensions.auditInvestigationIntents
		if extensions.auditExport {
			keys := c.OTP.RequestKeys
			keys.Namespace = "reference-test-audit-export"
			keys.Policy.Authorization = auditSearchPolicy
			coord, policy := c.OTP.Coordinator, keys.Policy
			coord.MaximumDuration = c.AuditInvestigation.MaximumDuration
			coord.QueryPolicy, coord.AdmissionPolicy = &policy, &policy
			c.AuditInvestigation.Export = &reference.AuditExportConfiguration{PolicyID: "reference-audit-export", Coordinator: coord,
				RequestKeys: keys, RetentionPolicyVersion: c.Session.Native.Execution.AuditRetentionVersion, Reasons: []string{"reviewed"}}
		}
	}
	if extensions.auditGetHTTP {
		c.HTTPAuditGet = &reference.HTTPAuditGetConfiguration{}
		if !extensions.auditRetentionPolicyHTTP {
			c.HTTPAuditGet.AdminNamespace = "reference-test-admin"
			c.HTTPAuditGet.AdminKey = [32]byte{0x72}
			c.HTTPAuditGet.Denied = func(context.Context, organizationhttp.AdminRateEvent) error { return nil }
		}
	}
	if extensions.auditListHTTP {
		c.HTTPAuditList = &reference.HTTPAuditListConfiguration{}
		if !extensions.auditGetHTTP && !extensions.auditRetentionPolicyHTTP {
			c.HTTPAuditList.AdminNamespace = "reference-test-admin"
			c.HTTPAuditList.AdminKey = [32]byte{0x73}
			c.HTTPAuditList.Denied = func(context.Context, organizationhttp.AdminRateEvent) error { return nil }
		}
	}
	if extensions.auditSearchHTTP {
		c.HTTPAuditSearch = &reference.HTTPAuditSearchConfiguration{}
		if !extensions.auditListHTTP && !extensions.auditGetHTTP && !extensions.auditRetentionPolicyHTTP {
			c.HTTPAuditSearch.AdminNamespace = "reference-test-admin"
			c.HTTPAuditSearch.AdminKey = [32]byte{0x75}
			c.HTTPAuditSearch.Denied = func(context.Context, organizationhttp.AdminRateEvent) error { return nil }
		}
	}
	if extensions.auditExportHTTPS {
		c.HTTPAuditExport = &reference.HTTPAuditExportConfiguration{
			TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
		}
		if c.HTTPOrganization == nil && c.HTTPAuditGet == nil && c.HTTPAuditList == nil && c.HTTPAuditSearch == nil && c.HTTPAuditRetentionPolicyUpdate == nil {
			c.HTTPAuditExport.AdminNamespace = "reference-test-admin"
			c.HTTPAuditExport.AdminKey = [32]byte{0x76}
			c.HTTPAuditExport.Denied = func(context.Context, organizationhttp.AdminRateEvent) error { return nil }
		}
	}
	if fixture := extensions.phoneTrustedDeviceIssuance; fixture != nil && fixture.selected && fixture.trustRequested {
		raw := c
		signin := *c.PasswordSignin
		signin.Native.Phone = c.PhoneSignin.Policy
		signin.MFA, signin.TOTP = &c.PhoneSignin.TOTP.Challenge, &c.PhoneSignin.TOTP.Completion
		raw.PasswordSignin, raw.PhoneSignin, raw.HTTPPasswordSignin = &signin, nil, nil
		rawStores, err := reference.ComposeStores(raw, deps)
		if err == nil {
			_ = rawStores.Close(ctx)
			t.Fatal("embedded native phone TOTP enabled device issuance without the explicit phone selection")
		}
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != "reference_password_totp" {
			t.Fatal("embedded native phone configuration did not reach the device-issuance selection guard", err)
		}
	}
	if fixture := extensions.firstPasswordSource; fixture != nil && fixture.configure != nil {
		fixture.configure(t, &c, &deps)
	}
	if fixture := extensions.oauthFirstPassword; fixture != nil {
		fixture.configure(t, &c, &deps)
	}
	if fixture := extensions.localePreferenceOAuthWrite; fixture != nil {
		fixture.configure(t, &c, origin)
	}
	if fixture := extensions.mfaDevicePrivacyExport; fixture != nil {
		fixture.configure(t, &c, deps, worker, origin)
	}
	if extensions.anonymizeReferenceTOTPUnattachedOutputs {
		if !extensions.anonymizeNativeTOTPUnattachedEnrollmentRecovery || c.UserAnonymization == nil {
			t.Fatal("the selected output fixture requires the genuine unattached producer and anonymization")
		}
		c.UserAnonymization.TOTPUnattachedEnrollmentOutputs = &reference.TOTPUnattachedEnrollmentOutputCleanupConfiguration{Enable: true}
	}
	configureReferenceLocalePreferencePrivacyExport(t, &c)
	if extensions.enterpriseOAuth2RefreshComposition {
		proveReferenceEnterpriseOAuth2GrantRefreshComposition(t, ctx, c, deps, worker, enterpriseOAuth2Issuer)
		return
	}
	if extensions.enterpriseOAuth2RevokeComposition {
		proveReferenceEnterpriseOAuth2GrantRevocationComposition(t, ctx, c, deps, worker, enterpriseOAuth2Issuer)
		return
	}
	if witness := extensions.emailOTPReset; witness != nil {
		witness.expand(t, ctx, c, deps)
	}
	if c.UserAnonymization != nil && (c.Passkey != nil || c.SecurityKeys != nil) && c.UserAnonymization.WebAuthn == nil {
		// A composed WebAuthn store requires the webauthn anonymization worker.
		configureReferenceWebAuthnAnonymization(t, &c)
	}
	if c.UserAnonymization != nil && c.Passkey != nil && c.UserAnonymization.Passkey == nil {
		// A composed passkey store requires the passkey anonymization worker.
		configureReferencePasskeyAnonymization(t, &c)
	}
	var stores reference.StoreSet
	var err error
	publicSilent := reference.OAuthPublicOIDCSilentConfiguration{ConsentReuseTTL: time.Minute}
	publicBrowser := reference.OAuthPublicOIDCBrowserConfiguration{FreshAuthentication: true, ConsentReuseTTL: time.Minute}
	if witness := extensions.oauthAuthorizationPrelogin; witness != nil {
		stores, err = witness.compose(c, deps)
	} else if witness := extensions.oauthPublicPairwiseUpdate; witness != nil {
		stores, err = witness.compose(c, deps)
	} else if witness := extensions.oauthDynamicRegistration; witness != nil {
		stores, err = witness.compose(c, deps)
	} else if extensions.oauthOIDCClientRotateSecret {
		stores, err = reference.ComposeStoresWithOAuthOIDCClientRotation(c, deps, reference.OAuthOIDCClientRotationConfiguration{Enable: true})
	} else if updateClient && extensions.oauthConfidentialOIDCEmail {
		stores, err = reference.ComposeStoresWithOAuthServerConfidentialEmailClientUpdates(c, deps, reference.OAuthOIDCClientCreateConfiguration{
			AdminNamespace: "reference-oidc-client-mutations", AdminKey: [32]byte{0xa6},
			Denied: func(context.Context, organizationhttp.AdminRateEvent) error { return identity.UnavailableError{} },
		})
	} else if updateClient || deleteClient {
		stores, err = reference.ComposeStoresWithOAuthOIDCClientMutations(c, deps, reference.OAuthOIDCClientMutationsConfiguration{
			OAuthOIDCClientCreateConfiguration: reference.OAuthOIDCClientCreateConfiguration{
				AdminNamespace: "reference-oidc-client-mutations",
				AdminKey:       [32]byte{0xa6},
				Denied: func(context.Context, organizationhttp.AdminRateEvent) error {
					return identity.UnavailableError{}
				},
			},
			Update: updateClient, Delete: deleteClient,
		})
	} else if witness := extensions.oauthOIDCClientCreate; witness != nil && witness.selected {
		stores, err = reference.ComposeStoresWithOAuthOIDCClientCreate(c, deps, reference.OAuthOIDCClientCreateConfiguration{
			AdminNamespace: "reference-oidc-client-create",
			AdminKey:       [32]byte{0xa6},
			Denied: func(context.Context, organizationhttp.AdminRateEvent) error {
				// This fixture does not test quota denial. Fail closed if reached.
				return identity.UnavailableError{}
			},
		})
	} else if extensions.oauthServerDiscovery {
		stores, err = reference.ComposeStoresWithOAuthServerDiscovery(c, deps)
	} else if witness := extensions.oauthResourceAccess; witness != nil {
		stores, err = reference.ComposeStoresWithOAuthResourceVerification(c, deps, referenceHumanExchangeNamespace, witness.selection(t))
	} else if extensions.oauthOIDCAuthenticatedPublicClient {
		stores, err = reference.ComposeStoresWithOAuthOIDCAuthenticatedPublicClientRead(c, deps)
	} else if extensions.oauthPublicOIDCEmail {
		unselected, defaultErr := reference.ComposeStores(c, deps)
		var invalid identity.InvalidInputError
		if defaultErr == nil {
			_ = unselected.Close(ctx)
			t.Fatal("default public issuer enabled an unselected email profile")
		}
		if !errors.As(defaultErr, &invalid) || invalid.Field != "reference_oauth_public_oidc" {
			t.Fatal("default public issuer did not reject email at its profile boundary", defaultErr)
		}
		stores, err = reference.ComposeStoresWithOAuthPublicOIDCEmail(c, deps)
	} else if extensions.oauthPublicOIDCProfile {
		unselected, defaultErr := reference.ComposeStores(c, deps)
		var invalid identity.InvalidInputError
		if defaultErr == nil {
			_ = unselected.Close(ctx)
			t.Fatal("default public issuer enabled an unselected profile")
		}
		if !errors.As(defaultErr, &invalid) || invalid.Field != "reference_oauth_public_oidc" {
			t.Fatal("default public issuer did not reject profile at its profile boundary", defaultErr)
		}
		stores, err = composeReferencePublicOIDCProfile(c, deps)
	} else if extensions.oauthPublicOIDCLogout {
		stores, err = reference.ComposeStoresWithOAuthPublicOIDCLogout(c, deps, oidcLogout)
	} else if extensions.oauthPublicOIDCAccountSelection {
		stores, err = selectionComposer(c, deps, reference.OAuthPublicOIDCBrowserConfiguration{FreshAuthentication: true})
	} else if extensions.oauthPublicOIDCFresh {
		stores, err = reference.ComposeStoresWithOAuthPublicOIDCBrowser(c, deps, publicBrowser)
	} else if extensions.oauthPublicOIDCSilent {
		stores, err = reference.ComposeStoresWithOAuthPublicOIDCSilent(c, deps, publicSilent)
	} else if extensions.oauthConfidentialOIDCHumanExchange {
		stores, err = composeReferenceConfidentialOIDCHumanExchange(c, deps)
	} else if extensions.oauthConfidentialOIDCLogout {
		stores, err = reference.ComposeStoresWithOAuthConfidentialOIDCLogout(c, deps, oidcLogout)
	} else if extensions.oauthConfidentialOIDCPairwise {
		if extensions.oauthPairwiseAccountSelection {
			stores, err = pairwiseSelectionComposer(c, deps, oidcPairwise)
		} else {
			stores, err = reference.ComposeStoresWithOAuthConfidentialOIDCPairwise(c, deps, oidcPairwise)
		}
	} else if extensions.oauthConfidentialOIDCPhone {
		stores, err = reference.ComposeStoresWithOAuthConfidentialOIDCPhone(c, deps)
	} else if extensions.oauthConfidentialOIDCEmail {
		stores, err = reference.ComposeStoresWithOAuthConfidentialOIDCEmail(c, deps)
	} else if extensions.oauthConfidentialOIDCProfile {
		stores, err = composeReferenceConfidentialOIDCProfile(c, deps)
	} else if extensions.oauthConfidentialOIDCConsentUpdate {
		stores, err = reference.ComposeStoresWithOAuthConfidentialOIDCConsentUpdate(c, deps)
	} else if extensions.oauthConfidentialOIDCConsentDelete {
		stores, err = reference.ComposeStoresWithOAuthConfidentialOIDCConsentDelete(c, deps)
	} else if extensions.oauthConfidentialOIDCConsentReads {
		stores, err = reference.ComposeStoresWithOAuthConfidentialOIDCConsentReads(c, deps)
	} else if extensions.oauthConfidentialOIDCClientReads {
		stores, err = reference.ComposeStoresWithOAuthConfidentialOIDCClientReads(c, deps)
	} else if extensions.oauthSessionAccess {
		stores, err = reference.ComposeStoresWithOAuthSessionAccess(c, deps, privateSessionAccess)
	} else if extensions.sessionRefreshComposer != nil {
		stores, err = extensions.sessionRefreshComposer(c, deps)
	} else if extensions.phoneOTPSessionRefresh {
		stores, err = reference.ComposeStoresWithPhoneOTPSessionRefresh(c, deps)
	} else if extensions.passwordTOTPSessionRefresh {
		stores, err = reference.ComposeStoresWithPasswordTOTPSessionRefresh(c, deps)
	} else if extensions.passwordSecurityKeySessionRefresh {
		stores, err = reference.ComposeStoresWithPasswordSecurityKeySessionRefresh(c, deps)
	} else if witness := extensions.passwordOTPRefresh; witness != nil && witness.selected {
		stores, err = reference.ComposeStoresWithPasswordOTPSessionRefresh(c, deps)
	} else if extensions.phoneSigninCaptcha != nil {
		captcha := extensions.phoneSigninCaptcha.configure(t, &c)
		stores, err = reference.ComposeStoresWithPhoneSigninCaptcha(c, deps, captcha)
	} else if extensions.usernameSignupCaptcha != nil {
		captcha := extensions.usernameSignupCaptcha.configure(t, &c)
		stores, err = reference.ComposeStoresWithUsernameSignupCaptcha(c, deps, captcha)
	} else if extensions.usernameSigninCaptcha != nil {
		captcha := extensions.usernameSigninCaptcha.configure(t, &c)
		stores, err = reference.ComposeStoresWithUsernameSigninCaptcha(c, deps, captcha)
	} else if extensions.scimManagedTokenRevokeCookie {
		stores, err = reference.ComposeStoresWithManagedSCIMTokenRevokeCookie(c, deps, []identityhttp.Origin{identityhttp.Origin(origin)})
	} else if extensions.organizationMFAReadHTTP != nil {
		compose := reference.ComposeStoresWithOrganizationMFAReads
		if extensions.organizationMFATeamListHTTP {
			compose = reference.ComposeStoresWithOrganizationMFATeamListReads
		} else if extensions.organizationMFASelfListHTTP {
			compose = reference.ComposeStoresWithOrganizationMFASelfListReads
		}
		stores, err = compose(c, deps, extensions.organizationMFAReadHTTP.selection())
	} else if organizationCookieReadHTTP != nil {
		stores, err = reference.ComposeStoresWithOrganizationCookieReads(c, deps, organizationCookieReadHTTP.selection())
	} else if journey := extensions.passkeySigninCaptcha; journey != nil {
		stores, err = reference.ComposeStoresWithPasskeySigninCaptcha(c, deps, journey.configure(t, &c))
	} else if extensions.otpSendCaptcha != nil {
		profile := extensions.otpSendCaptcha.configure(t, c)
		missing := c
		otpConfig := *c.OTP
		otpConfig.Coordinator.QueryPolicy = nil
		missing.OTP = &otpConfig
		if _, e := reference.ComposeStoresWithOTPSendCaptcha(missing, deps, profile); e == nil {
			t.Fatal("OTP send CAPTCHA composed without an explicit query policy")
		}
		query := c.OTP.RequestKeys.Policy
		otpConfig.Coordinator.QueryPolicy = &query
		c.OTP = &otpConfig
		if extensions.otpSendCaptcha.signin {
			signin := extensions.otpSendCaptcha.signinProfile(profile)
			mismatched := signin
			mismatched.EnvelopeKeys = map[string][]byte{"wrap": bytes.Repeat([]byte{0x93}, 32)}
			if _, e := reference.ComposeStoresWithOTPCaptcha(c, deps, mismatched, profile); e == nil {
				t.Fatal("OTP signin and send CAPTCHA composed on different storage")
			}
			stores, err = reference.ComposeStoresWithOTPCaptcha(c, deps, signin, profile)
		} else {
			stores, err = reference.ComposeStoresWithOTPSendCaptcha(c, deps, profile)
		}
	} else if extensions.otpSigninCaptcha != nil {
		profile := extensions.otpSigninCaptcha.configure(t, c)
		assertOTPSigninManagedSiteAllOrNone(t, ctx, c, deps, profile)
		stores, err = reference.ComposeStoresWithOTPSigninCaptcha(c, deps, profile)
	} else if extensions.managedSigninCaptcha != nil {
		stores, err = reference.ComposeStoresWithPasswordSigninCaptcha(c, deps, extensions.managedSigninCaptcha.configure(t, &c))
	} else if extensions.signinCaptcha != nil {
		captcha := extensions.signinCaptcha.configure(t, &c)
		stores, err = reference.ComposeStoresWithPasswordSigninCaptcha(c, deps, captcha)
	} else if extensions.magicLinkCaptcha != nil {
		stores, err = reference.ComposeStoresWithMagicLinkRequestCaptcha(c, deps, extensions.magicLinkCaptcha.configure(t))
	} else if extensions.resetCaptcha != nil {
		captcha := extensions.resetCaptcha.configure(t)
		stores, err = reference.ComposeStoresWithPasswordResetCaptcha(c, deps, captcha)
	} else if proxyPreview != nil && proxyPreview.maintenance {
		stores, err = reference.ComposeStoresWithOAuthProxyPreviewMaintenance(c, deps, proxyPreview.authority, reference.OAuthProxyMaintenanceExpand)
	} else if proxyPreview != nil && proxyPreview.retirement != nil {
		stores, err = reference.ComposeStoresWithOAuthProxyPreviewRetirement(c, deps, proxyPreview.authority, proxyPreview.retirement)
	} else if proxyPreview != nil && proxyPreview.authority != nil {
		stores, err = reference.ComposeStoresWithOAuthProxyPreviewProviderAuthority(c, deps, proxyPreview.authority)
	} else {
		stores, err = reference.ComposeStores(c, deps)
	}
	if extensions.socialOIDCHTTPForeignOrigin {
		var invalid identity.InvalidInputError
		if err == nil {
			_ = stores.Close(ctx)
			t.Fatal("HTTP social signin accepted an origin different from shared preauth")
		}
		if !errors.As(err, &invalid) || invalid.Field != "reference_social_signin" {
			t.Fatal("foreign-origin fixture failed before selected signin validation")
		}
		return
	}
	if extensions.socialOIDCRejectSignin || extensions.socialOIDCSigninTokenReject != "" || extensions.socialOIDCLinkTokenReject != "" || extensions.socialOIDCPopupReject != "" || extensions.socialOIDCFormPostReject != "" {
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != "reference_social_oauth" {
			if err == nil {
				_ = stores.Close(ctx)
			}
			t.Fatal("unsupported social signin was not rejected at composition")
		}
		return
	}
	if err != nil {
		var invalid identity.InvalidInputError
		if errors.As(err, &invalid) {
			t.Fatal("registration graph invalid field", invalid.Field)
		}
		t.Fatal("registration graph", err)
	}
	f.stores = stores
	originalStores := stores
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := originalStores.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	// Runs first (cleanups are LIFO), once the journey installed everything:
	// every trigger in a composed guard schema is guarded or allowlisted. CI
	// also uploads each unguarded trigger's proposal for the burn-down.
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		violations, err := originalStores.TriggerGuardViolationsForTest(bounded)
		if err != nil {
			t.Error("trigger guard coverage", err)
		}
		for _, violation := range violations {
			t.Error(violation)
		}
		if out := os.Getenv("TRIGGER_GUARD_PROPOSALS_OUT"); out != "" {
			writeTriggerGuardProposals(t, bounded, originalStores, out)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workerConfigs := []deliverypg.WorkerConfig{worker}
	if witness := extensions.totpPreparationAttribution; witness != nil {
		witness.enable = func() reference.FeatureSet {
			selected := c
			enrollment := *c.MFAEnrollment
			enrollment.Native.Coordinator.TrackMFAActiveTOTPPreparationSubjects = true
			selected.MFAEnrollment = &enrollment
			_, features := composeReferenceMFAOutputCleanup(t, workerConfigs, func() (reference.StoreSet, error) {
				return reference.ComposeStores(selected, deps)
			})
			if err := features.Initialize(ctx); err != nil {
				t.Fatal("initialize late selected active TOTP graph", err)
			}
			return features
		}
	}
	if extensions.organization || extensions.organizationBearerSelection() {
		if c.Organization != nil {
			if _, err := reference.ComposeWorkers(stores, providers, worker); err == nil {
				t.Fatal("organization graph accepted missing selected invitation worker")
			}
		}
		invitationWorker := worker
		selected := c.Organization
		if organizationUpgrade != nil {
			selected = organizationUpgrade.Organization
		}
		invitationWorker.ProviderConfigVersion = selected.Invitations.ProviderVersion
		workerConfigs = append(workerConfigs, invitationWorker)
	}
	if extensions.phoneEnrollment {
		if _, err := reference.ComposeWorkers(stores, providers, worker); err == nil {
			t.Fatal("phone graph accepted no selected SMS worker")
		}
		smsWorker := worker
		smsWorker.ProviderConfigVersion = c.Phone.Issuance.ProviderVersion
		workerConfigs = append(workerConfigs, smsWorker)
	}
	workers, err := reference.ComposeWorkers(stores, providers, workerConfigs...)
	if err != nil {
		t.Fatal(err)
	}
	if fixture := extensions.phoneResetRequestOutputs; fixture != nil && fixture.historical != nil {
		fixture.historical.capture(c, deps, workerConfigs)
	}
	if fixture := extensions.phoneResetRequestOutputs; fixture != nil && fixture.modern != nil {
		fixture.modern.capture(c, deps, workerConfigs)
	}
	if extensions.phonePasswordReset {
		f.phoneResetConsumer = &phoneResetConsumer{workers: workers, messages: messages, locales: referencePhoneResetLocaleProfile(t, c)}
		if extensions.anonymizePhoneResetCompletionOutputs {
			f.phoneResetConsumer.anonymizationPolicy = userAnonymizationPolicy
			f.phoneResetConsumer.screeningCalls = phoneResetScreeningCalls
			f.phoneResetConsumer.durableOutputs = extensions.anonymizePhoneResetCompletionOutputDurable
		}
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	modules := []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity"}
	if extensions.localePreferences || extensions.localePreferenceOAuthWrite != nil {
		modules = append(modules, "identity/i18n")
	}
	if c.SocialOAuth != nil || c.OneTap != nil {
		modules = append(modules, "identity/oauth/postgres")
	}
	if c.OAuthDevice != nil || c.OAuthConfidentialOIDC != nil || c.OAuthPublicOIDC != nil || extensions.oauthSessionAccess {
		modules = append(modules, "oauth-server/postgres")
	}
	if c.Organization != nil || extensions.organizationMFAReadHTTP != nil || organizationCookieReadHTTP != nil || extensions.enforcementActivation || extensions.ssoBreakGlassIssueHTTPS {
		modules = append(modules, "organization/postgres")
	}
	if c.Impersonation != nil {
		modules = append(modules, "identity/impersonation/postgres")
	}
	if c.EnterpriseOIDC != nil || c.EnterpriseOAuth2 != nil || c.EnterpriseSAML != nil || extensions.directorySync || extensions.enforcementActivation || extensions.ssoBreakGlassIssueHTTPS {
		modules = append(modules, "sso/postgres")
	}
	if directoryGroupSource != nil || directoryUserSource != nil || c.SCIMBulk != nil || c.HTTPManagedSCIMCreate != nil || c.HTTPManagedSCIMUsersList != nil || c.HTTPManagedSCIMUsersGet != nil || c.HTTPManagedSCIMUsersCreate != nil || c.HTTPManagedSCIMUsersDelete != nil || c.HTTPManagedSCIMUsersPatch != nil || c.HTTPManagedSCIMUsersReplace != nil || c.HTTPManagedSCIMUsersSearch != nil || c.HTTPManagedSCIMGroupsRead != nil || c.HTTPManagedSCIMGroupsSearch != nil || c.HTTPManagedSCIMGroupsCreate != nil || c.HTTPManagedSCIMGroupsReplace != nil || c.HTTPManagedSCIMGroupsPatch != nil || c.HTTPManagedSCIMGroupsDelete != nil || c.HTTPManagedSCIMRootSearch != nil {
		modules = append(modules, "scim/postgres")
	}
	if c.APIKey != nil || c.HTTPAPIKeyDeleteExpired != nil {
		modules = append(modules, "identity/apikey/postgres")
	}
	if c.Passkey != nil {
		modules = append(modules, "passkey/postgres", "webauthn/postgres")
	}
	if c.SecurityKeys != nil && c.Passkey == nil {
		modules = append(modules, "webauthn/postgres")
	}
	if extensions.apiKey && !extensions.apiKeyUpgrade && !extensions.organizationDeletion {
		proveReferenceAPIKeyOnlyRateMigrations(t, ctx, f, c, deps, workerConfigs)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := f.pool.Raw().Exec(bounded, `DO $$
DECLARE owned_role text;
BEGIN
  FOREACH owned_role IN ARRAY ARRAY['audit_writer','audit_reader','audit_retention'] LOOP
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = owned_role) THEN
      EXECUTE format('DROP OWNED BY %I', owned_role);
      EXECUTE format('DROP ROLE %I', owned_role);
    END IF;
  END LOOP;
END $$`); err != nil {
			t.Error("owned audit cleanup", err)
		}
	})
	if extensions.emailChangeCase == "removal-only-http" {
		proveIndependentRemovalRateMigrations(t, ctx, f, c, deps, workerConfigs, modules)
	}
	if extensions.phoneRemoval == "independent-http" {
		proveIndependentRemovalRateMigrations(t, ctx, f, c, deps, workerConfigs, modules)
	}
	if extensions.oauthDeviceBaseInstalled {
		installReferenceDeviceBase(t, ctx, f.pool)
	}
	if extensions.enforcementActivation || extensions.ssoBreakGlassIssueHTTPS {
		assertRequiredSSOMigrationStatus(t, ctx, stores, reference.MigrationRequired)
	}
	var selectionSnapshots *referenceAnonymizationOrganizationSelections
	if organizationSelectionConfig != nil {
		selectionSnapshots = prepareReferenceAnonymizationOrganizationSelections(t, ctx, *organizationSelectionConfig, deps, workerConfigs)
	}
	if witness := extensions.organizationMFAInvitationMine; witness != nil {
		witness.prepareWriter(t, ctx, organizationMFAInvitationWriter, deps, worker, modules)
	}
	var materialStores reference.StoreSet
	var materialFeatures reference.FeatureSet
	var materialWorkers reference.WorkerSet
	var materialConfig reference.StoreConfiguration
	privacyRollouts := 0
	for _, selected := range []bool{extensions.anonymizePasswordMaterial, extensions.anonymizePasswordSigninRecords, extensions.anonymizePasswordReauthenticationRecords, extensions.anonymizePasswordMFAPrimaries} {
		if selected {
			privacyRollouts++
		}
	}
	if privacyRollouts > 1 {
		t.Fatal("this fixture selects one password privacy rollout at a time")
	}
	if extensions.anonymizePasswordMaterial {
		materialConfig, materialStores, materialFeatures, materialWorkers = composeReferencePasswordMaterialCutover(t, c, deps, workerConfigs)
		var conflict identity.ConflictError
		if plan, err := materialStores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules}); !errors.As(err, &conflict) || len(plan.Plan.Steps) != 0 {
			t.Fatal("cold verifier cutover accepted a combined expansion and activation plan", err)
		}
	}
	if extensions.anonymizePasswordSigninRecords {
		materialConfig, materialStores, materialFeatures, materialWorkers = composeReferencePasswordPrivacyCutover(t, c, deps, workerConfigs, func(selected *reference.UserAnonymizationConfiguration) {
			selected.PreparePasswordSigninRecordSweepHistory = false
			selected.EnablePasswordSigninRecordSweep = true
		})
		var conflict identity.ConflictError
		if plan, err := materialStores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules}); !errors.As(err, &conflict) || len(plan.Plan.Steps) != 0 {
			t.Fatal("cold signed-proof cutover accepted expansion and activation together", err)
		}
	}
	if extensions.anonymizePasswordMFAPrimaries {
		materialConfig, materialStores, materialFeatures, materialWorkers = composeReferencePasswordPrivacyCutover(t, c, deps, workerConfigs, func(selected *reference.UserAnonymizationConfiguration) {
			selected.PreparePasswordMFAPrimarySweepHistory = false
			selected.EnablePasswordMFAPrimarySweep = true
		})
		var conflict identity.ConflictError
		if plan, err := materialStores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules}); !errors.As(err, &conflict) || len(plan.Plan.Steps) != 0 {
			t.Fatal("cold MFA-primary cutover accepted expansion and activation together", err)
		}
	}
	if extensions.anonymizePasswordReauthenticationRecords {
		materialConfig, materialStores, materialFeatures, materialWorkers = composeReferencePasswordPrivacyCutover(t, c, deps, workerConfigs, func(selected *reference.UserAnonymizationConfiguration) {
			selected.PreparePasswordReauthenticationRecordSweepHistory = false
			selected.EnablePasswordReauthenticationRecordSweep = true
		})
		var conflict identity.ConflictError
		if plan, err := materialStores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules}); !errors.As(err, &conflict) || len(plan.Plan.Steps) != 0 {
			t.Fatal("cold reauthentication cutover accepted expansion and activation together", err)
		}
	}
	migrationRequest := applyRequest(t, ctx, stores, modules)
	if extensions.deploymentAuthority {
		steps := 0
		for _, step := range migrationRequest.Plan.Steps {
			if step.Owner == "identity/postgres" && step.ID == "1500_identity_global_authority_cascade" {
				steps++
			}
		}
		if steps != 1 || features.Initialize(ctx) == nil {
			t.Fatal("operator startup did not require the planned authority history")
		}
	}
	if extensions.oauthDeviceBaseInstalled {
		assertReferenceDeviceSuffixPlan(t, migrationRequest.Plan)
	}
	if extensions.enforcementActivation || extensions.ssoBreakGlassIssueHTTPS {
		assertRequiredSSOMigrationPlan(t, migrationRequest.Plan)
	}
	if extensions.socialOIDCUnlink == "migration-resume" {
		failUnlinkMigrationValidation(t, ctx, deps)
	}
	if extensions.enterpriseOIDCLogout {
		interruptReferenceLogoutValidation(t, ctx, deps)
	}
	migrationResult, migrationErr := stores.ReferenceMigrationApply(ctx, migrationRequest)
	if extensions.enterpriseOIDCLogout {
		// The interrupted validation stops the original command as Pending, or as
		// Unknown when the bounded commit outcome is not observed; both resume.
		if state := migrationResult.Result.State(); migrationErr == nil || state != reference.MigrationApplyPending && state != reference.MigrationApplyUnknown {
			t.Fatal("expected interrupted logout validation after committed expansion", migrationErr, migrationResult.Result.State())
		}
		verifyReferenceLogoutValidationCanResume(t, ctx, stores, deps)
		migrationResult, migrationErr = stores.ReferenceMigrationApply(ctx, migrationRequest)
	}
	if extensions.socialOIDCUnlink == "migration-resume" {
		// The interrupted validation stops the original command as Pending, or as
		// Unknown when the bounded commit outcome is not observed; both resume.
		if state := migrationResult.Result.State(); migrationErr == nil || state != reference.MigrationApplyPending && state != reference.MigrationApplyUnknown {
			t.Fatal("expected interrupted unlink validation after committed expansion", migrationErr, migrationResult.Result.State())
		}
		resumeUnlinkMigrationValidation(t, ctx, stores, deps)
		migrationResult, migrationErr = stores.ReferenceMigrationApply(ctx, migrationRequest)
	}
	// The interrupted-validation journeys keep their own oracle: the single
	// resume above must complete the original command as Applied.
	if !extensions.enterpriseOIDCLogout && extensions.socialOIDCUnlink != "migration-resume" {
		migrationResult, migrationErr = resumeReferenceMigrationApply(t, ctx, stores, migrationRequest, migrationResult, migrationErr)
	}
	if out, err := migrationResult, migrationErr; err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("fresh selected registration migration", err, "state", out.Result.State(), "safe-cause", errors.Unwrap(err), "receipts", len(out.Result.Receipts()))
	}
	if extensions.anonymizeOTPOrigins {
		f.otpOriginStores, f.otpOriginModules = stores, modules
	}
	if fixture := extensions.oneTapProviderEpoch; fixture != nil {
		fixture.initialize(t, ctx, c, deps)
	}
	if extensions.auditRetentionDeletion {
		installReferenceAuditRetentionGrants(t, ctx, f, auditRetentionRoles)
	}
	if witness := extensions.canonicalSessionLifecycle; witness != nil {
		witness.installHistory(t, ctx, f, stores)
	}
	if witness := extensions.canonicalSessionCache; witness != nil {
		witness.installHistory(t, ctx, f, stores, features)
	}
	if witness := extensions.canonicalSessionFamilyCache; witness != nil {
		witness.installHistory(t, ctx, f, stores, features)
	}
	if extensions.adminMFARecoveryIssueGo {
		installReferenceAdminMFARecoveryIssueCapabilityHistory(t, ctx, f, stores)
	}
	if extensions.securityKeys {
		installReferenceSecurityKeyMFAHistory(t, ctx, f, stores)
		if fixture := extensions.securityKeyAssertion; fixture != nil && fixture.removal {
			proveReferenceSecurityKeyRemovalReadiness(t, ctx, f, features, fixture)
		}
		if fixture := extensions.securityKeyAssertion; fixture != nil && fixture.disable {
			proveReferenceSecurityKeyDisableReadiness(t, ctx, f, features, fixture)
		}
	}
	if witness := extensions.oauthDynamicRegistration; witness != nil {
		witness.provisionAndCheckAdmission(t, ctx, c, deps, features, workerConfigs)
	}
	installReferenceOrganizationPrivacyExport(t, ctx, f)
	if fixture := extensions.securityKeyEnrollment; fixture != nil && fixture.export != nil {
		fixture.export.install(t, ctx, f)
	}
	if fixture := extensions.mfaOTPFactorsExport; fixture != nil {
		fixture.install(t, ctx, f)
	}
	if fixture := extensions.mfaDevicePrivacyExport; fixture != nil {
		fixture.install(t, ctx, f, stores, features)
	}
	if extensions.anonymizeNativeTrustedDeviceRevokeOutput {
		fixture := &referenceTrustedDeviceRevokeFixture{}
		fixture.installIndexes(t, ctx, stores, features, f.pool)
		installReferenceTrustedDeviceRevokeProofOriginIndex(t, ctx, f)
	}
	if fixture := extensions.trustedDeviceRevocation; fixture != nil {
		fixture.installIndexes(t, ctx, stores, features, f.pool)
	}
	if fixture := extensions.trustedDeviceUse; fixture != nil && fixture.revoke {
		fixture.revocation.installIndexes(t, ctx, stores, features, f.pool)
	}
	if extensions.scimFinalization != nil || extensions.scimStandalonePatchWriterRollout {
		if err := features.Initialize(ctx); err == nil {
			t.Fatal("selected SCIM writer initialized before its native preparation histories")
		}
		applyReferenceSCIMDeletionNativeMigrations(t, ctx, f, stores)
	}
	if extensions.mfaOTPReplacement != nil || otpReplacementPrivacy || replacementCleanup {
		installReferenceOTPReplacementIndexes(t, ctx, f, stores, features)
	}
	if extensions.userAnonymization {
		installReferenceUserAnonymizationIndex(t, ctx, stores, f.pool)
		if c.UserAnonymization.WebAuthn != nil {
			installReferenceUserAnonymizationWebAuthnHistory(t, ctx, stores, f.pool)
		}
		installReferenceCapabilityAnonymizationIndex(t, ctx, stores, f.pool)
		// Operator-installed email and phone owner storage, before any
		// composition that selects their owner applications starts.
		installReferenceLaneOwnerStorage(t, ctx, f)
		installReferenceAuthorizationAnonymizationHistory(t, ctx, f, stores)
	}
	installReferenceOrganizationDeletionIndex(t, ctx, stores, f.pool)
	if extensions.adminUserDeleteHTTP && !extensions.adminUserDeleteAbsentOrganizations || extensions.selfDeletionHTTP {
		installReferenceSharedOrganizations(t, ctx, stores, f.pool)
	}
	if extensions.mfaDirectOriginAttribution != nil || extensions.totpPreparationAttribution != nil {
		installReferenceMFADirectOriginAttributionSchema(t, ctx, f)
	}
	if extensions.anonymizeNativeOTPEnrollmentConfirmationOutput || extensions.anonymizeNativeOTPFactorErasure || extensions.anonymizeNativeOTPEnrollmentOutput || extensions.anonymizeNativeOTPEnrollmentSendOutput != nil {
		installReferenceOTPFactorWitnessSchema(t, ctx, f.pool, otpActiveOutput)
	}
	if extensions.anonymizePasswordMaterial {
		activateReferencePasswordMaterial(t, ctx, stores, features, materialStores, materialFeatures)
		c, stores, features, workers = materialConfig, materialStores, materialFeatures, materialWorkers
		f.stores = stores
	}
	if extensions.anonymizePasswordSigninRecords {
		activateReferencePasswordSigninRecords(t, ctx, f, stores, features, materialStores, materialFeatures)
		c, stores, features, workers = materialConfig, materialStores, materialFeatures, materialWorkers
		f.stores = stores
	}
	if extensions.anonymizePasswordMFAPrimaries {
		activateReferencePasswordMFAPrimaries(t, ctx, f, stores, features, materialStores, materialFeatures)
		c, stores, features, workers = materialConfig, materialStores, materialFeatures, materialWorkers
		f.stores = stores
	}
	if extensions.anonymizePasswordReauthenticationRecords {
		activateReferencePasswordReauthenticationRecords(t, ctx, f, stores, features, materialStores, materialFeatures)
		c, stores, features, workers = materialConfig, materialStores, materialFeatures, materialWorkers
		f.stores = stores
	}
	if extensions.anonymizePasswordChangeOutputs || extensions.anonymizePasswordChangeInputs {
		installReferenceUserAnonymizationPasswordChangeOriginIndex(t, ctx, stores, features, f.pool, extensions.anonymizePasswordChangeInputs)
	}
	if extensions.anonymizePasswordChangeInputObservation {
		installReferencePasswordChangeInputObservation(t, ctx, f)
	}
	if fixture := extensions.anonymizePasswordChangeUnclaimedInput; fixture != nil {
		fixture.installHistory(t, ctx, f, stores, features)
	}
	if extensions.anonymizePasswordResetCompletionOutputs {
		installReferenceUserAnonymizationPasswordResetCompletionOriginIndex(t, ctx, stores, features, f.pool)
	}
	if extensions.anonymizePhoneResetCompletionOutputs {
		installReferencePasswordAnonymizationOriginIndex(t, ctx, features, f.pool, stores.UserAnonymizationPhoneResetCompletionOutputMigrationSource, reference.UserAnonymizationPhoneResetCompletionOutputIndexNamespace)
	}
	if extensions.anonymizeSessionCache {
		installReferenceSessionAnonymizationCacheIndex(t, ctx, f, stores, features, c.Session.Native.Execution.Repository.Schema)
	}
	if extensions.anonymizeOneTap {
		installReferencePasswordAnonymizationOriginIndex(t, ctx, features, f.pool, stores.UserAnonymizationOneTapIndexMigrationSource, reference.UserAnonymizationOneTapIndexNamespace)
	}
	if extensions.anonymizeAPIKey {
		installReferenceAPIKeyAnonymizationHistory(t, ctx, f, stores, features)
	}
	if extensions.anonymizeOAuthServer {
		installReferenceOAuthServerAnonymizationHistory(t, ctx, f, stores, features)
	}
	if extensions.userAnonymization && extensions.phonePasswordReset {
		proveReferenceAbortedPasswordPreparationNeedsLiveExemption(t, ctx, f, features)
	}
	if extensions.socialOIDCSigninTokenMFA {
		proveReferenceContinuationsNeedKernelSchema(t, ctx, f, features)
	}
	if extensions.anonymizeLocalePreferences {
		installReferenceLocaleAnonymizationIndex(t, ctx, f, stores, features)
		proveReferenceLocaleApplicationNeedsPhysicalConstraint(t, ctx, f, features)
	}
	if extensions.anonymizeQueuedDelivery || extensions.anonymizeExpiredDelivery || extensions.anonymizeDeliveryCompletion || extensions.anonymizeQueuedSignupDelivery || extensions.anonymizeQueuedResetDelivery || extensions.anonymizeQueuedMagicLinkDelivery {
		installReferenceQueuedDeliveryAnonymizationIndex(t, ctx, f, stores, features)
	}
	if extensions.anonymizeQueuedResetDelivery || extensions.anonymizePasswordResetRequestOutputs || extensions.anonymizeDeliveryCompletion && c.UserAnonymization.QueuedDelivery.EnableEmailReset {
		installReferenceResetDeliveryAnonymizationIndex(t, ctx, f, stores, features)
	}
	if extensions.anonymizePasswordResetRequestOutputs {
		installReferenceResetRequestOutputHistory(t, ctx, f, stores, features)
	}
	if fixture := extensions.phoneResetRequestOutputs; fixture != nil {
		fixture.install(t, ctx, f, stores, features)
	}
	if extensions.anonymizeQueuedMagicLinkDelivery || extensions.anonymizeDeliveryCompletion && c.UserAnonymization.QueuedDelivery.EnableMagicLink {
		installReferenceMagicLinkDeliveryAnonymizationIndex(t, ctx, f, stores, features)
	}
	if extensions.anonymizeExpiredDelivery || extensions.anonymizeDeliveryCompletion {
		installReferenceExpiredDeliveryAnonymizationIndex(t, ctx, f, stores, features)
	}
	if extensions.anonymizeSessionCompletion {
		installReferenceSessionCompletionNativeIndexes(t, ctx, f, stores, features)
		proveReferenceSessionCompletionRequiresPhysicalStorage(t, ctx, f, features, c.Session.Native.Execution.Repository.Schema)
	} else if extensions.userAnonymization {
		if extensions.anonymizeAccountMembers {
			installReferenceUserAnonymizationAccountMemberIndex(t, ctx, stores, features, f.pool, c.Session.Native.Execution.Repository.Schema)
		}
		if extensions.anonymizeLastLogin {
			proveReferenceLastLoginAnonymizationRequiresPhysicalTable(t, ctx, f, features, c.Session.Native.Execution.Repository.Schema)
		}
		if extensions.anonymizeUpdateSnapshots {
			installReferenceUserAnonymizationUpdateSnapshotIndex(t, ctx, stores, features, f.pool, c.Session.Native.Execution.Repository.Schema)
		}
		if extensions.anonymizeRotationSnapshots {
			installReferenceUserAnonymizationRotationSnapshotIndexes(t, ctx, stores, features, f.pool, c.Session.Native.Execution.Repository.Schema)
		}
		if extensions.anonymizeOrganizationSelectionSnapshots {
			installReferenceOrganizationSelectionSnapshotIndex(t, ctx, f, stores, features, c.Session.Native.Execution.Repository.Schema)
		}
		if extensions.anonymizeSSORecoverySessions {
			installReferenceSSORecoveryRecipientIndex(t, ctx, f, stores, features, c.Session.Native.Execution.Repository.Schema)
		}
	}
	if extensions.oauthDeviceBaseInstalled {
		proveReferenceCapabilityNativeSuffix(t, ctx, stores, f.pool)
	}
	if extensions.enforcementActivation || extensions.ssoBreakGlassIssueHTTPS {
		assertRequiredSSOMigrationStatus(t, ctx, stores, reference.MigrationCompatible)
	}
	if proxyPreview != nil && proxyPreview.maintenance {
		stores = proxyPreview.activateMaintenancePreview(t, ctx, c, deps)
		if err := originalStores.Close(ctx); err != nil {
			t.Fatal("close the superseded preview expansion graph", err)
		}
		f.stores = stores
		providers, err = reference.ComposeProviders(stores)
		if err != nil {
			t.Fatal("compose activated preview providers", err)
		}
		workers, err = reference.ComposeWorkers(stores, providers, workerConfigs...)
		if err != nil {
			t.Fatal("compose activated preview workers", err)
		}
		features, err = reference.ComposeFeatures(stores, providers, workers)
		if err != nil {
			t.Fatal("compose activated preview features", err)
		}
	}
	policies := identity.PolicySet{Authorize: c.OTP.RequestKeys.Policy.Authorization, AssessRisk: func(context.Context, identity.RiskPolicyInput) (identity.RiskPolicyDecision, error) { panic("unused") }, MapClaims: func(context.Context, identity.ClaimsPolicyInput) (identity.ClaimsPolicyDecision, error) {
		panic("unused")
	}, DecideRetention: func(context.Context, identity.RetentionPolicyInput) (identity.RetentionPolicyDecision, error) {
		panic("unused")
	}, Redact: func(context.Context, identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		panic("unused")
	}}
	config := reference.ReferenceConfig{Profile: reference.PostgresWithValkey, Policies: policies, HTTP: identityhttp.TransportPolicy{Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 4096, MaximumBodyBytes: 16384, MaximumDecodedBytes: 16384, MaximumFields: 64, MaximumDepth: 8}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "127.0.0.1", TenantID: otpTenant}}, PublicHosts: []string{"localhost"}}, HandlerTimeout: 4 * time.Second, Document: identityhttp.DocumentConfig{Title: "Registration reference", Version: "1"}}, Migration: reference.MigrationPolicy{LockTimeout: time.Second, CommandRetention: time.Hour}, Workers: reference.WorkerPolicy{MaxConcurrency: 1, LeaseDuration: time.Minute, DrainTimeout: time.Second}, Tenant: reference.TenantPolicy{Resolver: &nativeServerTenant{}}}
	if fixture := extensions.passwordVerificationPublicLocale; fixture != nil {
		fixture.configure(t, &config)
	}
	if extensions.postgresBaseline {
		config.Profile = reference.PostgresOnly
	}
	if fixture := extensions.emailSigninLocalization; fixture != nil {
		fixture.configure(t, &config)
	}
	if fixture := extensions.magicLinkErrorLocale; fixture != nil {
		fixture.configure(t, &config)
	}
	if extensions.passwordChangeLocalization != nil {
		config.PasswordChangeLocalization = referencePasswordChangeLocalization(t)
	}
	if extensions.apiKey || extensions.organizationKey || extensions.organizationArchiveKeys != nil {
		config.HTTP.Network.Limits.MaximumBodyBytes = 65536
		config.HTTP.Network.Limits.MaximumFields = 128
	}
	if extensions.passkeyHTTP || extensions.oauthProxyPreview || extensions.anonymizeOAuthProxy || extensions.sessionTransfer || extensions.bearerIssuance != nil || extensions.securityKeyEnrollment != nil || extensions.securityKeyAssertion != nil || extensions.signinCaptcha != nil && extensions.signinCaptcha.mfa || extensions.usernameSigninCaptcha != nil && extensions.usernameSigninCaptcha.mfa || extensions.phoneSigninCaptcha != nil && extensions.phoneSigninCaptcha.mfa {
		config.HTTP.Network.TenantHosts = []identityhttp.TenantHost{{Host: "identity.example", TenantID: otpTenant}}
	}
	if extensions.passkeyInventoryToolkit || extensions.passkeyRenameToolkit || extensions.passkeyRemovalToolkit || extensions.passkeyLoginToolkit {
		// The ceremony keeps its DNS relying party; the toolkit's subsequent
		// inventory and session reads use the authorized physical loopback host.
		config.HTTP.Network.TenantHosts = append(config.HTTP.Network.TenantHosts, identityhttp.TenantHost{Host: "127.0.0.1", TenantID: otpTenant})
	}
	if extensions.sessionTransfer {
		config.HTTP.Network.TenantHosts = append(config.HTTP.Network.TenantHosts, identityhttp.TenantHost{Host: "transfer-target.example", TenantID: otpTenant})
	}
	if extensions.bearerIssuance != nil {
		config.HTTP.Network.TenantHosts = append(config.HTTP.Network.TenantHosts, identityhttp.TenantHost{Host: "bearer-target.example", TenantID: otpTenant})
	}
	if extensions.oauthProxyPreview || extensions.anonymizeOAuthProxy {
		config.HTTP.Network.Limits.MaximumBodyBytes = referenceOAuthProxyPreviewBodyLimit
	}
	var server *reference.Server
	if fixture := extensions.trustedDeviceUse; fixture != nil && fixture.browser != nil && fixture.browser.selected {
		server, err = reference.NewServerWithPasswordTrustedDeviceSignin(config, deps, features)
	} else if extensions.passwordSigninLocalization {
		f.passwordSigninLocalization = true
		server, err = reference.NewServerWithPasswordSigninLocalization(config, deps, features, *referencePasswordSigninLocalization(t))
	} else if extensions.passwordSignupLocalization {
		f.passwordSignupLocalization = true
		server, err = reference.NewServerWithPasswordSignupLocalization(config, deps, features, *referencePasswordSignupLocalization(t))
	} else {
		server, err = reference.NewServer(config, deps, features)
	}
	if err != nil {
		var invalid identity.InvalidInputError
		if errors.As(err, &invalid) {
			t.Fatalf("registration HTTP server %s (cancelled=%t, deadline=%t, invalid transport=%t)", invalid.Field,
				errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), errors.Is(err, identityhttp.ErrInvalidInput))
		}
		t.Fatal("registration HTTP server", err)
	}
	if extensions.oneTapSignupReadiness {
		if err := features.Initialize(ctx); err != nil {
			t.Fatal("initialize co-enabled native signup graph", err)
		}
		proveReferenceOneTapSignupMigratedReadiness(t, ctx, server, deps.PostgreSQL)
		return
	}
	if extensions.oauthDevice || issuerOIDCSelected {
		composeNativeIssuer := reference.ComposeStores
		if witness := extensions.oauthAuthorizationPrelogin; witness != nil {
			composeNativeIssuer = witness.compose
		} else if witness := extensions.oauthPublicPairwiseUpdate; witness != nil {
			composeNativeIssuer = witness.composeNative
		} else if witness := extensions.oauthDynamicRegistration; witness != nil {
			composeNativeIssuer = witness.compose
		} else if extensions.oauthPublicOIDCEmail {
			composeNativeIssuer = reference.ComposeStoresWithOAuthPublicOIDCEmail
		} else if extensions.oauthPublicOIDCProfile {
			composeNativeIssuer = composeReferencePublicOIDCProfile
		} else if extensions.oauthPublicOIDCLogout {
			composeNativeIssuer = func(c reference.StoreConfiguration, d reference.ReferenceDependencies) (reference.StoreSet, error) {
				return reference.ComposeStoresWithOAuthPublicOIDCLogout(c, d, oidcLogout)
			}
		} else if extensions.oauthPublicOIDCAccountSelection {
			composeNativeIssuer = func(c reference.StoreConfiguration, d reference.ReferenceDependencies) (reference.StoreSet, error) {
				return selectionComposer(c, d, reference.OAuthPublicOIDCBrowserConfiguration{FreshAuthentication: true})
			}
		} else if extensions.oauthPublicOIDCFresh {
			composeNativeIssuer = func(c reference.StoreConfiguration, d reference.ReferenceDependencies) (reference.StoreSet, error) {
				return reference.ComposeStoresWithOAuthPublicOIDCBrowser(c, d, publicBrowser)
			}
		} else if extensions.oauthPublicOIDCSilent {
			composeNativeIssuer = func(c reference.StoreConfiguration, d reference.ReferenceDependencies) (reference.StoreSet, error) {
				return reference.ComposeStoresWithOAuthPublicOIDCSilent(c, d, publicSilent)
			}
		} else if extensions.oauthConfidentialOIDCHumanExchange {
			composeNativeIssuer = composeReferenceConfidentialOIDCHumanExchange
		} else if witness := extensions.oauthResourceAccess; witness != nil {
			composeNativeIssuer = func(c reference.StoreConfiguration, d reference.ReferenceDependencies) (reference.StoreSet, error) {
				return reference.ComposeStoresWithOAuthResourceVerification(c, d, referenceHumanExchangeNamespace, witness.selection(t))
			}
		} else if extensions.oauthConfidentialOIDCPairwise {
			composeNativeIssuer = func(c reference.StoreConfiguration, d reference.ReferenceDependencies) (reference.StoreSet, error) {
				if extensions.oauthPairwiseAccountSelection {
					return pairwiseSelectionComposer(c, d, oidcPairwise)
				}
				return reference.ComposeStoresWithOAuthConfidentialOIDCPairwise(c, d, oidcPairwise)
			}
		} else if extensions.oauthConfidentialOIDCPhone {
			composeNativeIssuer = reference.ComposeStoresWithOAuthConfidentialOIDCPhone
		} else if extensions.oauthConfidentialOIDCEmail || extensions.oauthConfidentialOIDCConsentUpdate {
			composeNativeIssuer = reference.ComposeStoresWithOAuthConfidentialOIDCEmail
		} else if extensions.oauthConfidentialOIDCProfile {
			composeNativeIssuer = composeReferenceConfidentialOIDCProfile
		}
		nativeIssuerConfig := c
		if updateClient {
			nativeIssuerConfig = referenceOIDCClientUpdateNativeBaseline(c)
		}
		if extensions.oauthConfidentialOIDCJWT {
			// JWT access needs its JWKS route, so the issuer refuses to compose
			// without the HTTP profile.
			withoutHTTP := nativeIssuerConfig
			withoutHTTP.HTTPOAuthConfidentialOIDC = nil
			if _, err := composeNativeIssuer(withoutHTTP, deps); err == nil {
				t.Fatal("JWT access OIDC issuer composed without the HTTP profile")
			}
			short, err := oauth.NewSigningAuthority(clock.System{}, 30*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			shortConfig := nativeIssuerConfig
			shortIssuer := *nativeIssuerConfig.OAuthConfidentialOIDC
			shortIssuer.SigningAuthority = short
			shortConfig.OAuthConfidentialOIDC = &shortIssuer
			if _, err := composeNativeIssuer(shortConfig, deps); err == nil {
				t.Fatal("JWT access OIDC issuer composed with an authority shorter than AccessTTL")
			}
		} else if extensions.oauthDeviceJWT {
			proveReferenceDeviceJWTRefusals(t, nativeIssuerConfig, deps, composeNativeIssuer)
		} else {
			proveReferenceIssuerWithoutHTTP(t, ctx, nativeIssuerConfig, deps, config, origin, workerConfigs, composeNativeIssuer)
		}
	}
	if extensions.oauthSessionAccess {
		nativeOnly := privateSessionAccess
		nativeOnly.EnableHTTP = false
		proveReferenceIssuerWithoutHTTP(t, ctx, c, deps, config, origin, workerConfigs,
			func(c reference.StoreConfiguration, d reference.ReferenceDependencies) (reference.StoreSet, error) {
				return reference.ComposeStoresWithOAuthSessionAccess(c, d, nativeOnly)
			})
	}
	seen := map[string]bool{}
	for _, op := range server.OpenAPI().Operations() {
		seen[op.Record.OperationID] = true
	}
	if extensions.impersonationTyped {
		for operation := range seen {
			if strings.HasPrefix(operation, "identity.impersonation.") {
				t.Fatal("Go-only typed selection advertised an impersonation HTTP operation", operation)
			}
		}
	}
	wantOperations := 8
	if extensions.bearerIssuance != nil {
		wantOperations += 2
	}
	if seen["identity.oauth.logout-start"] != extensions.socialOIDCLogout || seen["identity.oauth.logout-complete"] != extensions.socialOIDCLogout {
		t.Fatal("OAuth logout OpenAPI differs from explicit HTTP selection")
	}
	if extensions.socialOIDCLogout {
		wantOperations += 2
	}
	if seen["identity.account.provider-info"] != extensions.socialProviderInfoHTTPS {
		t.Fatal("provider info OpenAPI differs from explicit HTTP selection")
	}
	if extensions.socialProviderInfoHTTPS {
		wantOperations++
	}
	if seen["identity.account.refresh-token"] != extensions.socialProviderRefreshHTTPS {
		t.Fatal("stored provider refresh OpenAPI differs from explicit HTTP selection")
	}
	if extensions.socialProviderRefreshHTTPS {
		wantOperations++
	}
	if seen["identity.account.access-token"] != extensions.socialProviderAccessTokenHTTPS {
		t.Fatal("stored provider access-token OpenAPI differs from explicit HTTP selection")
	}
	if extensions.socialProviderAccessTokenHTTPS {
		wantOperations++
	}
	if seen["identity.account.list"] != extensions.linkedAccountList {
		t.Fatal("linked account list OpenAPI differs from explicit HTTP selection")
	}
	if seen["identity.profile.update"] != extensions.profileUpdateHTTP {
		t.Fatal("profile update OpenAPI differs from explicit selection")
	}
	if extensions.profileUpdateHTTP {
		wantOperations++
	}
	if extensions.linkedAccountList {
		wantOperations++
	}
	if seen["identity.account.unlink"] != extensions.socialOIDCUnlinkHTTPS {
		t.Fatal("account unlink OpenAPI differs from explicit HTTP selection")
	}
	if extensions.socialOIDCUnlinkHTTPS {
		wantOperations++
	}
	for _, operation := range []string{"read", "opt-in", "clear", "withdraw"} {
		if seen["identity.session.last-method-durable-"+operation] != extensions.sessionDurableLastLoginHTTP {
			t.Fatalf("durable last-login OpenAPI differs from explicit HTTP selection: %s", operation)
		}
	}
	if extensions.sessionDurableLastLoginHTTP {
		wantOperations += 4
	}
	if fixture := extensions.identifierLastLogin; fixture != nil && fixture.hint != nil {
		// The selected hint codec adds the three advisory last-method routes.
		wantOperations += 3
	}
	if proof := extensions.sessionLastLoginMethod; proof != nil {
		proof.document(t, server.OpenAPI().JSON())
		if proof.enabled {
			wantOperations += 3
		}
	}
	if seen["identity.session.refresh"] != refreshConfigured {
		t.Fatal("session refresh OpenAPI selection differs from configured HTTP")
	}
	if refreshConfigured {
		wantOperations++
	}
	if seen["identity.session.select-active"] != (extensions.sessionAccountSets || extensions.oauthPublicOIDCAccountSelection || extensions.oauthPairwiseAccountSelection) {
		t.Fatal("account-set selector OpenAPI selection differs from configured HTTP")
	}
	mfaSelfRevokeRoutes := extensions.mfaSelfRevoke != nil || extensions.securityKeyAssertion != nil
	if seen["identity.session.list"] != (extensions.sessionSelfDeviceList || mfaSelfRevokeRoutes) {
		t.Fatal("self-device inventory OpenAPI selection differs from configured HTTP")
	}
	if extensions.sessionSelfDeviceList || mfaSelfRevokeRoutes {
		wantOperations++
	}
	if seen["identity.session.revoke-one"] != (extensions.sessionSelfRevoke || mfaSelfRevokeRoutes) {
		t.Fatal("self revoke operation does not match opt-in selection")
	}
	if extensions.sessionSelfRevoke || mfaSelfRevokeRoutes {
		wantOperations++
	}
	for _, operation := range []string{"identity.session.revoke-other", "identity.session.revoke-all"} {
		if seen[operation] != (extensions.sessionSelfRevokeSet || mfaSelfRevokeRoutes) {
			t.Fatal("self revoke-set operation does not match opt-in selection", operation)
		}
		if extensions.sessionSelfRevokeSet || mfaSelfRevokeRoutes {
			wantOperations++
		}
	}
	if seen["identity.session.update"] != extensions.sessionCookieLabel {
		t.Fatal("cookie label OpenAPI selection differs from configured HTTP")
	}
	if extensions.sessionCookieLabel {
		wantOperations++
	}
	if extensions.postgresBaseline {
		advertised := bytes.Contains(server.OpenAPI().JSON(), []byte(referenceCompanionCookieName))
		if advertised != (extensions.sessionCookieCompanion != nil) {
			t.Fatal("companion cookie OpenAPI selection differs from configured HTTP")
		}
	}
	if seen[identity.GlobalAuthorityAdvanceOperation] {
		t.Fatal("private deployment operator appeared in the HTTP contract")
	}
	if extensions.sessionAccountSets || extensions.oauthPublicOIDCAccountSelection || extensions.oauthPairwiseAccountSelection {
		wantOperations++
	}
	enrollmentSelected := c.HTTPSession != nil && c.HTTPSession.AccountEnrollment
	if seen["identity.session.container-enroll"] != enrollmentSelected {
		t.Fatal("account-set enrollment OpenAPI selection differs from configured HTTP")
	}
	if enrollmentSelected {
		wantOperations++
	}
	rebindSelected := c.HTTPSession != nil && c.HTTPSession.AccountRebind
	if seen["identity.session.container-rebind"] != rebindSelected {
		t.Fatal("account-set rebind OpenAPI selection differs from configured HTTP")
	}
	if rebindSelected {
		wantOperations++
	}
	for _, operation := range []string{"identity.session.transfer-generate", "identity.session.transfer-consume"} {
		if seen[operation] != extensions.sessionTransfer {
			t.Fatal("transfer OpenAPI selection differs from configured HTTP", operation)
		}
		if extensions.sessionTransfer {
			wantOperations++
		}
	}
	if seen["identity.admin.session-list"] != (c.HTTPAdminSessionList != nil) {
		t.Fatal("administrator session list OpenAPI selection differs from configured HTTP")
	}
	if c.HTTPAdminSessionList != nil {
		wantOperations++
	}
	authorizationRoutes := c.AdminAuthorization != nil && c.AdminAuthorization.HTTP != nil
	if seen["identity.admin.user-role-set"] != (authorizationRoutes && c.AdminAuthorization.HTTP.RoleSet) || seen["identity.admin.permission-check"] != (authorizationRoutes && c.AdminAuthorization.HTTP.PermissionCheck) {
		t.Fatal("administrative authorization routes differ from the selection")
	}
	if authorizationRoutes && c.AdminAuthorization.HTTP.RoleSet {
		wantOperations++
	}
	if authorizationRoutes && c.AdminAuthorization.HTTP.PermissionCheck {
		wantOperations++
	}
	if seen["identity.admin.user-delete"] != (authorizationRoutes && c.AdminAuthorization.HTTP.UserDelete) {
		t.Fatal("admin user deletion route differs from the selection")
	}
	if authorizationRoutes && c.AdminAuthorization.HTTP.UserDelete {
		wantOperations++
	}
	selfDeletionRoutes := c.SelfDeletion != nil && c.SelfDeletion.HTTP != nil
	for _, operation := range []string{identity.DeletionRequestOperation, identity.DeletionConfirmOperation} {
		if seen[operation] != selfDeletionRoutes {
			t.Fatal("self-deletion routes differ from the selection", operation)
		}
		if selfDeletionRoutes {
			wantOperations++
		}
	}
	platformRoutes := authorizationRoutes && c.AdminAuthorization.HTTP.Platform
	for _, operation := range []string{"identity.platform.permission-statement.create", "identity.platform.permission-statement.update", "identity.platform.permission-statement.delete", "identity.platform.role.create", "identity.platform.role.update", "identity.platform.role.delete"} {
		if seen[operation] != platformRoutes {
			t.Fatal("platform catalog routes differ from the selection", operation)
		}
		if platformRoutes {
			wantOperations++
		}
	}
	if seen["identity.admin.session-revoke"] != (c.HTTPAdminSessionRevoke != nil) {
		t.Fatal("administrator session revoke OpenAPI selection differs from configured HTTP")
	}
	if c.HTTPAdminSessionRevoke != nil {
		wantOperations++
	}
	if seen["identity.admin.session-revoke-all"] != (c.HTTPAdminSessionRevokeAll != nil) {
		t.Fatal("administrator session revoke-all OpenAPI selection differs from configured HTTP")
	}
	if c.HTTPAdminSessionRevokeAll != nil {
		wantOperations++
	}
	adminPasswordSetSelected := c.AdminPasswordSet != nil && c.AdminPasswordSet.HTTP != nil
	if seen["identity.admin.user-password-set"] != adminPasswordSetSelected {
		t.Fatal("administrative password replacement selection mismatch")
	}
	if adminPasswordSetSelected {
		wantOperations++
	}
	if seen["identity.audit-retention.policy.update"] != extensions.auditRetentionPolicyHTTP {
		t.Fatal("Audit retention policy OpenAPI differs from explicit HTTP selection")
	}
	if extensions.auditRetentionPolicyHTTP {
		wantOperations++
	}
	for _, operation := range []string{"identity.audit-retention.legal-hold.create", "identity.audit-retention.legal-hold.update", "identity.audit-retention.legal-hold.release"} {
		if seen[operation] != extensions.auditLegalHoldHTTP {
			t.Fatal("audit legal-hold OpenAPI differs from explicit HTTPS selection", operation)
		}
		if extensions.auditLegalHoldHTTP {
			wantOperations++
		}
	}
	for _, operation := range []string{"identity.privacy-export.hold-place", "identity.privacy-export.hold-release"} {
		if seen[operation] != extensions.privacyArchiveHoldHTTP {
			t.Fatal("archive hold OpenAPI differs from explicit HTTPS selection", operation)
		}
		if extensions.privacyArchiveHoldHTTP {
			wantOperations++
		}
	}
	if seen["identity.audit.get"] != extensions.auditGetHTTP {
		t.Fatal("AuditGet OpenAPI differs from explicit HTTP selection")
	}
	if extensions.auditGetHTTP {
		wantOperations++
	}
	if seen["identity.audit.list"] != extensions.auditListHTTP {
		t.Fatal("AuditList OpenAPI differs from explicit HTTP selection")
	}
	if extensions.auditListHTTP {
		wantOperations++
	}
	if seen["identity.audit.search"] != extensions.auditSearchHTTP {
		t.Fatal("AuditSearch OpenAPI differs from explicit HTTP selection")
	}
	if extensions.auditSearchHTTP {
		wantOperations++
	}
	if seen["identity.audit.export"] != extensions.auditExportHTTPS {
		t.Fatal("audit export selection differs from the Reference OpenAPI document")
	}
	if extensions.auditExportHTTPS {
		wantOperations++
	}
	for _, op := range []string{"identity.impersonation.start", "identity.impersonation.stop"} {
		if seen[op] != (c.HTTPImpersonation != nil || c.HTTPImpersonationDirect != nil) {
			t.Fatal("impersonation OpenAPI selection differs from configured HTTP", op)
		}
		if c.HTTPImpersonation != nil || c.HTTPImpersonationDirect != nil {
			wantOperations++
		}
	}
	if seen["identity.impersonation.deny"] != (c.HTTPImpersonationDenial != nil) {
		t.Fatal("impersonation denial OpenAPI selection differs from configured HTTP")
	}
	if c.HTTPImpersonationDenial != nil {
		wantOperations++
	}
	if seen["identity.impersonation.quorum"] != (c.HTTPImpersonationQuorum != nil) {
		t.Fatal("impersonation quorum OpenAPI selection differs from configured HTTP")
	}
	if c.HTTPImpersonationQuorum != nil {
		wantOperations++
	}
	if seen["identity.impersonation.revoke"] != (c.HTTPImpersonationRevocation != nil) {
		t.Fatal("impersonation revocation OpenAPI selection differs from configured HTTP")
	}
	if c.HTTPImpersonationRevocation != nil {
		wantOperations++
	}
	if seen["identity.impersonation.request"] != (c.HTTPImpersonationRequest != nil) {
		t.Fatal("impersonation request OpenAPI selection differs from configured HTTP")
	}
	if c.HTTPImpersonationRequest != nil {
		wantOperations++
	}
	if seen["identity.impersonation.approve"] != (c.HTTPImpersonationApproval != nil) {
		t.Fatal("impersonation approval OpenAPI selection differs from configured HTTP")
	}
	if c.HTTPImpersonationApproval != nil {
		wantOperations++
	}
	if c.HTTPAPIKey != nil {
		wantOperations += 3
	}
	if c.HTTPOrganization != nil {
		for _, selected := range []struct {
			op string
			on bool
		}{
			{"create", c.HTTPOrganization.Create}, {"update", c.HTTPOrganization.Update},
			{"get", c.HTTPOrganization.Get}, {"member.list", c.HTTPOrganization.MemberList},
			{"member.add", c.HTTPOrganization.MemberAdd}, {"member.update", c.HTTPOrganization.MemberUpdate},
			{"member.remove", c.HTTPOrganization.MemberRemove}, {"invitation-send", c.HTTPOrganization.InvitationSend},
			{"invitation.get", c.HTTPOrganization.InvitationGet}, {"invitation.list-mine", c.HTTPOrganization.InvitationListMine},
			{"invitation.list", c.HTTPOrganization.InvitationList},
			{"invitation.accept", c.HTTPOrganization.InvitationAccept},
			{"invitation.resend", c.HTTPOrganization.InvitationResend},
			{"invitation.cancel", c.HTTPOrganization.InvitationCancel},
			{"invitation.expire", c.HTTPOrganization.InvitationExpire},
			{"invitation.reject", c.HTTPOrganization.InvitationReject},
			{"slug-available", c.HTTPOrganization.SlugAvailable},
			{"list", c.HTTPOrganization.List},
			{"member.leave", c.HTTPOrganization.MemberLeave},
			{"owner-transfer", c.HTTPOrganization.OwnerTransfer},
			{"archive", c.HTTPOrganization.Archive}, {"restore", c.HTTPOrganization.Restore},
			{"deletion-plan", c.HTTPOrganization.DeletionPlan}, {"delete", c.HTTPOrganization.Delete},
			{"team.member-add", c.HTTPOrganization.TeamMemberAdd}, {"team.member-remove", c.HTTPOrganization.TeamMemberRemove},
			{"team.list-mine", c.HTTPOrganization.TeamListMine}, {"team.member-list", c.HTTPOrganization.TeamMemberList},
			{"team.create", c.HTTPOrganization.TeamCreate}, {"team.update", c.HTTPOrganization.TeamUpdate},
			{"team.delete", c.HTTPOrganization.TeamDelete}, {"team.list", c.HTTPOrganization.TeamList},
			{"team.active-set", c.HTTPOrganization.ActiveTeamSet},
			{"role.create", c.HTTPOrganization.RoleCreate}, {"role.update", c.HTTPOrganization.RoleUpdate}, {"role.delete", c.HTTPOrganization.RoleDelete}, {"role.get", c.HTTPOrganization.RoleGet}, {"role.list", c.HTTPOrganization.RoleList},
			{"permission-check", c.HTTPOrganization.PermissionCheck},
		} {
			if selected.on {
				wantOperations++
			}
			if seen["identity.organization."+selected.op] != selected.on {
				t.Fatal("organization route selection mismatch", selected.op)
			}
		}
	}
	if c.HTTPPasskey != nil {
		wantOperations += 5
		for _, operation := range []string{"register-options", "register-verify", "signin-options", "signin-verify", "list"} {
			if !seen["identity.passkey."+operation] {
				t.Fatal("selected passkey operation missing", operation)
			}
		}
		if c.HTTPPasskey.Update || c.HTTPPasskey.SessionUpdate {
			wantOperations++
		}
		if c.HTTPPasskey.Delete || c.HTTPPasskey.SessionDeletion {
			wantOperations++
		}
		if seen["identity.passkey.update"] != (c.HTTPPasskey.Update || c.HTTPPasskey.SessionUpdate) || seen["identity.passkey.delete"] != (c.HTTPPasskey.Delete || c.HTTPPasskey.SessionDeletion) {
			t.Fatal("unselected passkey management advertised")
		}
	} else {
		for operation := range seen {
			if strings.HasPrefix(operation, "identity.passkey.") {
				t.Fatal("unselected passkey HTTP advertised")
			}
		}
	}
	if c.HTTPPhoneOTPSignin != nil {
		wantOperations += 3
		for _, id := range []string{"identity.phone.send-signin", "identity.phone.signin", "identity.phone.signin.recover"} {
			if !seen[id] {
				t.Fatal("selected phone OTP operation missing", id)
			}
		}
	} else if seen["identity.phone.send-signin"] || seen["identity.phone.signin"] || seen["identity.phone.signin.recover"] {
		t.Fatal("unselected phone OTP operation advertised")
	}
	if c.HTTPPhoneSignin != nil {
		wantOperations++
		if !seen["identity.phone.password-signin"] {
			t.Fatal("selected phone/password operation missing")
		}
	} else if seen["identity.phone.password-signin"] {
		t.Fatal("unselected phone/password operation advertised")
	}
	if c.HTTPPhoneVerification != nil {
		wantOperations += 3
		for _, id := range []string{"identity.phone.send-verification", "identity.phone.verify", "identity.phone.verify.recover"} {
			if !seen[id] {
				t.Fatal("selected phone operation missing", id)
			}
		}
	} else if seen["identity.phone.send-verification"] || seen["identity.phone.verify"] || seen["identity.phone.verify.recover"] {
		t.Fatal("native phone selection implicitly advertised HTTP")
	}
	if c.HTTPEmailSignin != nil {
		wantOperations += 3
		for _, id := range []string{"identity.otp.send", "identity.otp.signin", "identity.otp.signin.recover"} {
			if !seen[id] {
				t.Fatal("selected email OTP signin route missing", id)
			}
		}
		if c.HTTPEmailSignin.Check {
			wantOperations++
		}
		if seen["identity.otp.check"] != c.HTTPEmailSignin.Check {
			t.Fatal("OTP check route advertised without its opt-in flag, or missing with it")
		}
	} else if seen["identity.otp.check"] {
		t.Fatal("OTP check route advertised without email signin")
	}
	if extensions.username {
		wantOperations += 5
		for _, id := range []string{"identity.username.signup", "identity.username.signin", "identity.username.available", "identity.username.update", "identity.password.verify"} {
			if !seen[id] {
				t.Fatal("selected username route missing", id)
			}
		}
	} else if c.HTTPUsername != nil && c.HTTPUsername.Signin {
		wantOperations++
		if !seen["identity.username.signin"] {
			t.Fatal("selected username sign-in route missing")
		}
	}
	for action, selected := range map[string]bool{"identity.email.verification-send": c.HTTPEmailRequests != nil && c.HTTPEmailRequests.VerificationSend, "identity.email.change-request": c.HTTPEmailRequests != nil && (c.HTTPEmailRequests.ChangeRequest || c.HTTPEmailRequests.CurrentAddressChange), "identity.email.change-confirm": c.HTTPEmailRequests != nil && c.HTTPEmailRequests.ChangeConfirm, "identity.email.address-remove": c.HTTPEmailRequests != nil && c.HTTPEmailRequests.AddressRemove} {
		if selected {
			wantOperations++
			if !seen[action] {
				t.Fatal("selected email operation absent", action)
			}
		} else if seen[action] {
			t.Fatal("unselected email operation advertised", action)
		}
	}
	if c.HTTPEmailAddresses != nil {
		if c.HTTPEmailAddresses.Get {
			wantOperations++
			if !seen["identity.email.address-get"] {
				t.Fatal("selected address get missing")
			}
		}
		if c.HTTPEmailAddresses.List {
			wantOperations++
			if !seen["identity.email.address-list"] {
				t.Fatal("selected address list missing")
			}
		} else if seen["identity.email.address-list"] {
			t.Fatal("unselected address list advertised")
		}
	} else if seen["identity.email.address-get"] || seen["identity.email.address-list"] {
		t.Fatal("native email queries implicitly exposed HTTP")
	}
	if c.HTTPPasswordReset != nil {
		wantOperations += 2
		if !seen["identity.password.reset-request"] || !seen["identity.password.reset-complete"] {
			t.Fatal("selected recovery routes missing")
		}
	} else if seen["identity.password.reset-request"] || seen["identity.password.reset-complete"] {
		t.Fatal("unselected recovery route advertised")
	}
	if c.HTTPPhonePasswordReset != nil {
		wantOperations += 2
		if !seen["identity.phone.password-reset-request"] || !seen["identity.phone.password-reset-complete"] {
			t.Fatal("selected phone recovery routes missing")
		}
	} else if seen["identity.phone.password-reset-request"] || seen["identity.phone.password-reset-complete"] {
		t.Fatal("unselected phone recovery route advertised")
	}
	if c.HTTPEmailOTPReset != nil {
		wantOperations += 3
		if !seen["identity.otp.send"] || !seen["identity.otp.password-reset"] || !seen["identity.otp.password-reset.recover"] {
			t.Fatal("selected email-code reset routes missing")
		}
	}
	if c.HTTPSession == nil {
		wantOperations -= 2
		if seen["identity.session.get"] || seen["identity.session.signout"] {
			t.Fatal("standalone listing selected HTTP session routes")
		}
	}
	if c.HTTPEnterpriseSAML != nil {
		wantOperations += 2
		if !seen["identity.sso.saml-start"] || !seen["identity.sso.saml-acs"] {
			t.Fatal("selected SAML routes missing")
		}
	}
	if c.HTTPEnterpriseSAML != nil && c.HTTPEnterpriseSAML.Metadata {
		wantOperations++
		if !seen["identity.sso.saml-metadata"] {
			t.Fatal("selected SAML metadata route missing")
		}
	} else if seen["identity.sso.saml-metadata"] {
		t.Fatal("unselected SAML metadata route advertised")
	}
	if seen["identity.sso.saml-idp-init"] {
		t.Fatal("installing native history implicitly advertised IdP-initiated HTTP")
	}
	if c.HTTPMFAList != nil {
		wantOperations++
		if !seen["identity.mfa.list"] {
			t.Fatal("selected list route missing")
		}
	} else if seen["identity.mfa.list"] {
		t.Fatal("unselected list route advertised")
	}
	securityKeyRoutes := c.SecurityKeys != nil && c.SecurityKeys.Enrollment != nil && c.SecurityKeys.Enrollment.HTTP != nil
	if securityKeyRoutes {
		wantOperations += 2
	}
	if seen["identity.mfa.security-key-register-options"] != securityKeyRoutes || seen["identity.mfa.security-key-register-verify"] != securityKeyRoutes {
		t.Fatal("security-key registration route selection differs from the Reference document")
	}
	// The security-key step-up arms share the assertion routes, as their own
	// operations when no login arm is selected.
	securityKeyStepUpRoutes := c.HTTPMFASecurityKeyStepUp != nil
	securityKeyAssertion := c.HTTPMFA != nil && c.HTTPMFA.PasswordSecurityKeyOptions || securityKeyStepUpRoutes
	if securityKeyAssertion {
		wantOperations++
	}
	if seen["identity.mfa.security-key-assert-options"] != securityKeyAssertion {
		t.Fatal("security-key assertion route selection differs from the Reference document")
	}
	securityKeyVerify := c.HTTPMFA != nil && c.HTTPMFA.PasswordSecurityKeyVerify || securityKeyStepUpRoutes
	if securityKeyVerify {
		wantOperations++
	}
	if seen["identity.mfa.security-key-assert-verify"] != securityKeyVerify {
		t.Fatal("security-key verification route selection differs from the Reference document")
	}
	if c.HTTPMFAEnrollment != nil {
		wantOperations++
		if !seen["identity.mfa.enable"] {
			t.Fatal("selected enrollment route missing")
		}
		if c.HTTPMFAEnrollment.ProvisioningURI {
			wantOperations++
			if !seen["identity.mfa.totp-uri"] {
				t.Fatal("selected provisioning route missing")
			}
		} else if seen["identity.mfa.totp-uri"] {
			t.Fatal("unselected provisioning route advertised")
		}
	} else if seen["identity.mfa.enable"] {
		t.Fatal("unselected enrollment route advertised")
	}
	if c.HTTPMFA != nil && (c.HTTPMFA.TOTPVerify || c.HTTPMFA.PasswordTOTPVerify || c.HTTPMFA.UsernameTOTPVerify || c.HTTPMFA.VerificationTOTPVerify) || c.HTTPMFAEnrollment != nil && c.HTTPMFAEnrollment.Confirmation || c.HTTPMFAActiveStepUp != nil {
		wantOperations++
		if !seen["identity.mfa.totp-verify"] {
			t.Fatal("selected TOTP route missing")
		}
	} else if seen["identity.mfa.totp-verify"] {
		t.Fatal("unselected TOTP route advertised")
	}
	for _, selected := range []struct {
		enabled   bool
		operation string
	}{
		{c.HTTPMFA != nil && c.HTTPMFA.PasswordOTPSend, "identity.mfa.otp-send"},
		{c.HTTPMFA != nil && c.HTTPMFA.PasswordOTPVerify, "identity.mfa.otp-verify"},
	} {
		if selected.enabled {
			wantOperations++
		}
		if seen[selected.operation] != selected.enabled {
			t.Fatal("secondary OTP route selection mismatch", selected.operation)
		}
	}
	if c.HTTPAdminMFARecoveryIssue != nil {
		wantOperations++
		if !seen["identity.admin.mfa-recovery-issue"] {
			t.Fatal("selected administrative recovery issuance route missing")
		}
	} else if seen["identity.admin.mfa-recovery-issue"] {
		t.Fatal("unselected administrative recovery issuance route advertised")
	}
	if c.HTTPAdminMFAReset != nil {
		wantOperations++
		if !seen["identity.admin.mfa-reset"] {
			t.Fatal("selected administrative reset route missing")
		}
	} else if seen["identity.admin.mfa-reset"] {
		t.Fatal("unselected administrative reset route advertised")
	}
	if c.HTTPMFARecoveryRegeneration != nil {
		wantOperations++
		if !seen["identity.mfa.recovery-regenerate"] {
			t.Fatal("selected replacement route missing")
		}
	} else if seen["identity.mfa.recovery-regenerate"] {
		t.Fatal("unselected replacement route advertised")
	}
	if c.HTTPMFATrustedDeviceRevoke != nil {
		wantOperations++
	}
	if seen["identity.mfa.trusted-device-revoke"] != (c.HTTPMFATrustedDeviceRevoke != nil) {
		t.Fatal("trusted-device revocation route selection mismatch")
	}
	if c.HTTPMFAFactorUpdate != nil {
		wantOperations++
		if !seen["identity.mfa.factor-update"] {
			t.Fatal("selected factor-update route missing")
		}
	} else if seen["identity.mfa.factor-update"] {
		t.Fatal("unselected factor-update route advertised")
	}
	if magic {
		wantOperations += 2
		if !seen["identity.magic-link.request"] || !seen["identity.magic-link.consume"] {
			t.Fatal("selected magic-link routes missing")
		}
	}
	if c.HTTPMFA != nil && (c.HTTPMFA.PasswordRecoveryUse || c.HTTPMFA.OAuthRecoveryUse) {
		wantOperations++
		if !seen["identity.mfa.recovery-use"] {
			t.Fatal("selected recovery route missing")
		}
	} else if seen["identity.mfa.recovery-use"] {
		t.Fatal("unselected recovery advertised")
	}
	if changeScreens != nil {
		wantOperations += 2
		if !seen["identity.password.verify"] || !seen["identity.password.change"] {
			t.Fatal("selected protected password routes missing")
		}
	}
	if c.HTTPFirstPassword != nil || c.HTTPOAuthFirstPassword != nil {
		wantOperations++
		if !seen["identity.password.set"] {
			t.Fatal("selected first-password route missing")
		}
	} else if seen["identity.password.set"] {
		t.Fatal("native first-password implicitly exposed HTTP")
	}
	if extensions.organizationTransfer {
		wantOperations++
		if !seen["identity.password.verify"] || seen["identity.password.change"] {
			t.Fatal("transfer selected unrelated password transport")
		}
	}
	if extensions.organizationLifecycle || extensions.scimFinalization != nil && extensions.scimFinalization.organizationLifecycle {
		wantOperations++
		if !seen["identity.password.verify"] || seen["identity.password.change"] {
			t.Fatal("lifecycle selected unrelated password transport")
		}
	}
	if extensions.disableHTTP || c.HTTPMFADisable != nil && c.HTTPMFADisable.SecurityKeyDisable {
		wantOperations++
		if !seen["identity.mfa.disable"] {
			t.Fatal("selected disable HTTP route missing")
		}
	} else if seen["identity.mfa.disable"] {
		t.Fatal("native disable implicitly exposed HTTP")
	}
	if c.HTTPEmailOTPVerification != nil {
		wantOperations += 3
		for _, id := range []string{"identity.otp.send", "identity.otp.email-verify", "identity.otp.email-verify.recover"} {
			if !seen[id] {
				t.Fatal("selected native email OTP route missing")
			}
		}
	} else if seen["identity.otp.email-verify"] || seen["identity.otp.email-verify.recover"] {
		t.Fatal("unselected email OTP route advertised")
	}
	if c.HTTPEmailOTPChange != nil {
		wantOperations += 3
		for _, id := range []string{"identity.otp.email-change-request", "identity.otp.email-change-confirm", "identity.otp.email-change-confirm.recover"} {
			if !seen[id] {
				t.Fatal("selected primary-change OTP route missing", id)
			}
		}
	} else if seen["identity.otp.email-change-request"] || seen["identity.otp.email-change-confirm"] || seen["identity.otp.email-change-confirm.recover"] {
		t.Fatal("native primary-change OTP implicitly advertised HTTP")
	}
	if c.HTTPPhoneRemoval != nil {
		wantOperations++
		if !seen["identity.phone.remove"] {
			t.Fatal("selected phone removal route missing")
		}
	} else if seen["identity.phone.remove"] {
		t.Fatal("native phone removal implicitly exposed HTTP")
	}
	for _, selected := range []struct {
		id      string
		enabled bool
	}{
		{"identity.account.link-start", c.HTTPSocialOAuth != nil && c.HTTPSocialOAuth.LinkStart},
		{"identity.oauth.signin-start", c.HTTPSocialOAuth != nil && c.HTTPSocialOAuth.SigninStart},
		{"identity.oauth.signin-token", c.HTTPSocialOAuth != nil && c.HTTPSocialOAuth.SigninToken},
		{"identity.oauth.callback-form-post", c.HTTPSocialOAuth != nil && c.HTTPSocialOAuth.FormPost},
		{"identity.oauth.popup-complete", c.HTTPSocialOAuth != nil && c.HTTPSocialOAuth.Popup},
		{"identity.account.link-token", c.HTTPSocialOAuth != nil && c.HTTPSocialOAuth.LinkToken},
		{"identity.oauth.callback", c.HTTPSocialOAuth != nil && c.HTTPSocialOAuth.Callback},
		{"identity.oauth.onetap-start", c.HTTPOneTap != nil && c.HTTPOneTap.EnableStart},
		{"identity.oauth.onetap-callback", c.HTTPOneTap != nil && c.HTTPOneTap.EnableCallback},
		{"identity.sso.signin-start", c.HTTPEnterpriseOIDC != nil || c.HTTPEnterpriseOAuth2 != nil},
		{"identity.sso.discover", c.HTTPEnterpriseOIDC != nil && c.HTTPEnterpriseOIDC.Discovery},
		{"identity.sso.oidc-callback", c.HTTPEnterpriseOIDC != nil},
		{"identity.sso.oidc-logout", c.HTTPEnterpriseOIDC != nil && c.HTTPEnterpriseOIDC.ProviderLogout},
		{"identity.sso.oidc-logout-complete", c.HTTPEnterpriseOIDC != nil && c.HTTPEnterpriseOIDC.ProviderLogout},
		{"identity.sso.oauth-callback", c.HTTPEnterpriseOAuth2 != nil},
		{"identity.oauth-server.device-authorize", c.HTTPOAuthDevice != nil},
		{"identity.oauth-server.device-inspect", c.HTTPOAuthDevice != nil},
		{"identity.oauth-server.device-approve", c.HTTPOAuthDevice != nil},
		{"identity.oauth-server.device-deny", c.HTTPOAuthDevice != nil},
		{"identity.oauth-server.token", c.HTTPOAuthDevice != nil || c.HTTPOAuthConfidentialOIDC != nil || c.HTTPOAuthPublicOIDC != nil},
		{"identity.oauth-server.authorize", c.HTTPOAuthConfidentialOIDC != nil || c.HTTPOAuthPublicOIDC != nil},
		{"identity.oauth-server.continue", c.HTTPOAuthConfidentialOIDC != nil || c.HTTPOAuthPublicOIDC != nil},
		{"identity.oauth-server.revoke", c.HTTPOAuthConfidentialOIDC != nil || c.HTTPOAuthPublicOIDC != nil},
		{"identity.oauth-server.introspect", extensions.oauthConfidentialOIDCHumanExchange || extensions.oauthResourceAccess != nil},
		{"identity.oauth-server.discovery-oidc", c.HTTPOAuthConfidentialOIDC != nil || c.HTTPOAuthPublicOIDC != nil},
		{"identity.oauth-server.jwks", c.HTTPOAuthConfidentialOIDC != nil || c.HTTPOAuthPublicOIDC != nil || extensions.oauthDeviceJWT},
		{"identity.oauth-server.userinfo", c.HTTPOAuthConfidentialOIDC != nil || c.HTTPOAuthPublicOIDC != nil},
		{"identity.oauth-server.consent-get", consentReadsSelected},
		{"identity.oauth-server.consent-list", consentReadsSelected},
		{"identity.oauth-server.client-get", extensions.oauthConfidentialOIDCClientReads},
		{"identity.oauth-server.client-list", extensions.oauthConfidentialOIDCClientReads},
		{"identity.oauth-server.client-get-public", extensions.oauthOIDCAuthenticatedPublicClient},
		{"identity.oauth-server.discovery-oauth", extensions.oauthServerDiscovery},
		{"identity.oauth-server.protected-resource-metadata", extensions.oauthResourceAccess != nil},
		{"identity.oauth-server.client-get-public-prelogin", extensions.oauthAuthorizationPrelogin != nil},
		{"identity.oauth-server.client-create", extensions.oauthOIDCClientCreate != nil && extensions.oauthOIDCClientCreate.selected},
		{"identity.oauth-server.client-rotate-secret", extensions.oauthOIDCClientRotateSecret},
		{"identity.oauth-server.client-update", updateClient},
		{"identity.oauth-server.client-delete", deleteClient},
		{"identity.oauth-server.dynamic-register", extensions.oauthDynamicRegistration != nil && extensions.oauthDynamicRegistration.selected},
		{"identity.oauth-server.consent-delete", extensions.oauthConfidentialOIDCConsentDelete},
		{"identity.oauth-server.consent-update", extensions.oauthConfidentialOIDCConsentUpdate},
		{"identity.oauth-server.end-session", extensions.oauthConfidentialOIDCLogout || extensions.oauthPublicOIDCLogout},
		{"identity.oauth-server.end-session-form", extensions.oauthConfidentialOIDCLogout || extensions.oauthPublicOIDCLogout},
		{"identity.oauth-server.end-session-continue", extensions.oauthConfidentialOIDCLogout || extensions.oauthPublicOIDCLogout},
		{"identity.oauth-server.session-token-prepare", extensions.oauthSessionAccess},
		{"identity.oauth-server.session-token", extensions.oauthSessionAccess},
	} {
		if selected.enabled {
			wantOperations++
		}
		if seen[selected.id] != selected.enabled {
			t.Fatal("federation route selection diverged", selected.id)
		}
	}
	for _, operation := range []string{"identity.sso.directory-sync-start", "identity.sso.directory-sync-status", "identity.sso.directory-sync-cancel"} {
		selected := c.HTTPDirectorySync != nil
		if selected {
			wantOperations++
		}
		if seen[operation] != selected {
			t.Fatal("directory HTTP selection mismatch", operation)
		}
	}
	if seen["identity.sso.directory-sync-apply"] {
		t.Fatal("internal directory apply advertised as HTTP")
	}
	for _, operation := range []string{"identity.scim.bulk", "identity.scim.service-provider-config"} {
		selected := c.SCIMBulk != nil || operation == "identity.scim.service-provider-config" && c.HTTPManagedSCIMServiceProviderConfig ||
			operation == "identity.scim.bulk" && (c.HTTPManagedSCIMGroupBulk != nil || c.HTTPManagedSCIMGroupAndUserDeleteBulk != nil ||
				c.HTTPManagedSCIMBulk != nil || c.HTTPManagedSCIMBulkWithUserReplace != nil || c.HTTPManagedSCIMBulkWithUserMutations != nil)
		if selected {
			wantOperations++
		}
		if seen[operation] != selected {
			t.Fatal("SCIM capability/Bulk HTTP selection mismatch", operation)
		}
	}
	for _, operation := range []struct {
		id       string
		selected bool
	}{
		{"identity.admin.user-ban", c.HTTPUserStatusAdministration != nil && c.HTTPUserStatusAdministration.Ban},
		{"identity.admin.user-unban", c.HTTPUserStatusAdministration != nil && c.HTTPUserStatusAdministration.Unban},
		{"identity.user.suspend", c.HTTPUserStatusAdministration != nil && c.HTTPUserStatusAdministration.Suspend},
		{"identity.user.restore", c.HTTPUserStatusAdministration != nil && c.HTTPUserStatusAdministration.Restore},
		{"identity.user.update-admin", c.HTTPUserStatusAdministration != nil && c.HTTPUserStatusAdministration.UpdateAdmin},
		{"identity.user.create", c.HTTPUserStatusAdministration != nil && c.HTTPUserStatusAdministration.Create},
		{"identity.user.get", c.HTTPUserStatusAdministration != nil && c.HTTPUserStatusAdministration.Get},
		{"identity.user.list", c.HTTPUserStatusAdministration != nil && c.HTTPUserStatusAdministration.List},
		{"identity.user.anonymize", c.HTTPUserAnonymization != nil},
	} {
		if operation.selected {
			wantOperations++
		}
		if seen[operation.id] != operation.selected {
			t.Fatal("user status selection differs from actual Reference document", operation.id)
		}
	}
	for _, operation := range []struct {
		id       string
		selected bool
	}{
		{"identity.scim.connection-get", c.HTTPManagedSCIMRead != nil && c.HTTPManagedSCIMRead.Get},
		{"identity.scim.connection-list", c.HTTPManagedSCIMRead != nil && c.HTTPManagedSCIMRead.List},
		{"identity.scim.connection-create", extensions.scimManagedCreate || extensions.directorySyncSCIMStart},
		{"identity.scim.connection-token-revoke", extensions.scimManagedTokenRevoke || extensions.scimManagedRotation},
		{"identity.scim.connection-update", extensions.scimManagedMappingUpdate},
		{"identity.scim.connection-delete", extensions.scimManagedConnectionDelete || extensions.directorySyncSCIMStart},
		{"identity.scim.connection-rotate", extensions.scimManagedRotation},
		{"identity.scim.connection-reconcile", extensions.scimManagedConnectionReconcile},
		{"identity.scim.user-list", extensions.scimManagedUsersList},
		{"identity.scim.user-get", extensions.scimManagedUsersGet},
		{"identity.scim.user-create", extensions.scimManagedUsersCreate},
		{"identity.scim.user-delete", extensions.scimManagedUsersDelete},
		{"identity.scim.user-patch", extensions.scimManagedUsersPatch},
		{"identity.scim.user-replace", extensions.scimManagedUsersReplace},
		{"identity.scim.user-search", extensions.scimManagedUsersSearch},
		{"identity.scim.group-get", c.HTTPManagedSCIMGroupsRead != nil && c.HTTPManagedSCIMGroupsRead.EnableGet},
		{"identity.scim.group-list", c.HTTPManagedSCIMGroupsRead != nil && c.HTTPManagedSCIMGroupsRead.EnableList},
		{"identity.scim.group-search", c.HTTPManagedSCIMGroupsSearch != nil},
		{"identity.scim.search", c.HTTPManagedSCIMRootSearch != nil},
		{"identity.scim.schemas-list", c.HTTPManagedSCIMDiscovery},
		{"identity.scim.schema-get", c.HTTPManagedSCIMDiscovery},
		{"identity.scim.resource-types-list", c.HTTPManagedSCIMDiscovery},
		{"identity.scim.resource-type-get", c.HTTPManagedSCIMDiscovery},
		{"identity.scim.group-create", c.HTTPManagedSCIMGroupsCreate != nil},
		{"identity.scim.group-replace", c.HTTPManagedSCIMGroupsReplace != nil},
		{"identity.scim.group-patch", c.HTTPManagedSCIMGroupsPatch != nil},
		{"identity.scim.group-delete", c.HTTPManagedSCIMGroupsDelete != nil},
	} {
		if operation.selected {
			wantOperations++
		}
		if seen[operation.id] != operation.selected {
			t.Fatal("managed SCIM selection differs from actual Reference document", operation.id)
		}
	}
	if extensions.localePreferencesHTTP || extensions.localePreferenceOAuthWrite != nil {
		wantOperations += 2
		if !seen["identity.i18n.get"] || !seen["identity.i18n.set"] {
			t.Fatal("selected locale preference operations missing")
		}
	} else if extensions.localePreferenceReadOnly != nil || extensions.localePreferenceMagicLinkRead != nil || extensions.localePreferenceTrustedDeviceRead != nil {
		wantOperations++
		if !seen["identity.i18n.get"] || seen["identity.i18n.set"] {
			t.Fatal("native locale selection must expose only the existing GET operation")
		}
	}
	if extensions.apiKeyDeleteExpiredHTTPS {
		wantOperations++
	}
	if seen["identity.apikey.delete-expired"] != extensions.apiKeyDeleteExpiredHTTPS {
		t.Fatal("API-key expiry selection differs from the Reference document")
	}
	if witness := extensions.organizationMFAReadHTTP; witness != nil {
		selected := witness.selection()
		for operation, enabled := range map[string]bool{
			"identity.organization.get": selected.Get, "identity.organization.member.list": selected.MemberList,
			"identity.organization.list":           extensions.organizationMFASelfListHTTP,
			"identity.organization.team.list-mine": extensions.organizationMFATeamListHTTP,
		} {
			if seen[operation] != enabled {
				t.Fatal("MFA organization read selection differs from the Reference document", operation)
			}
			if enabled {
				wantOperations++
			}
		}
	}
	if organizationCookieReadHTTP != nil {
		selected := organizationCookieReadHTTP.selection()
		for operation, enabled := range map[string]bool{
			"identity.organization.get": selected.Get, "identity.organization.member.list": selected.MemberList,
			"identity.organization.list": selected.ListOrganizations,
		} {
			if seen[operation] != enabled {
				t.Fatal("cookie organization read selection differs from the Reference document", operation)
			}
			if enabled {
				wantOperations++
			}
		}
	}
	if !seen["identity.password.signup"] || !seen["identity.email.verification-confirm"] || !seen["identity.password.signin"] || (c.HTTPSession != nil && (!seen["identity.session.get"] || !seen["identity.session.signout"])) || len(seen) != wantOperations {
		t.Fatal("selected public registration routes missing")
	}
	if extensions.socialOIDCStartupSnapshot {
		// Configuration storage is caller-owned after construction. Mutating its
		// containers must not rewrite already selected execution or replay policy.
		c.SocialOAuth.Coordinator.AdmissionPolicy.PolicyVersion++
		c.SocialOAuth.Coordinator.QueryPolicy.PolicyVersion++
		for version := range c.SocialOAuth.Coordinator.RetainedFingerprintKeys {
			c.SocialOAuth.Coordinator.RetainedFingerprintKeys[version] = [32]byte{247}
		}
		for version := range c.SocialOAuth.Issuer.RetainedReplayKeys {
			c.SocialOAuth.Issuer.RetainedReplayKeys[version] = [32]byte{248}
		}
	}
	network.Config.Handler = server.Handler()
	var socialHandler atomic.Pointer[http.Handler]
	if extensions.socialOIDCRotateCounters {
		initial := server.Handler()
		socialHandler.Store(&initial)
		network.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*socialHandler.Load()).ServeHTTP(w, r) })
	}
	var userCreateHandler atomic.Pointer[http.Handler]
	if extensions.userCreateHTTP {
		initial := server.Handler()
		userCreateHandler.Store(&initial)
		network.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*userCreateHandler.Load()).ServeHTTP(w, r) })
	}
	var managedCaptchaHandler atomic.Pointer[http.Handler]
	if extensions.managedSigninCaptcha != nil {
		initial := server.Handler()
		managedCaptchaHandler.Store(&initial)
		network.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			(*managedCaptchaHandler.Load()).ServeHTTP(w, r)
		})
	}
	var organizationHandler atomic.Pointer[http.Handler]
	if extensions.organization || extensions.organizationBearerSelection() || extensions.organizationMFAInvitationMine != nil {
		initial := server.Handler()
		organizationHandler.Store(&initial)
		network.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			(*organizationHandler.Load()).ServeHTTP(w, r)
		})
	}
	var phoneChangeHandler atomic.Pointer[http.Handler]
	if extensions.phoneChange {
		initial := server.Handler()
		phoneChangeHandler.Store(&initial)
		// Test-only deployment handoff keeps the configured HTTPS origin stable;
		// production servers remain immutable after construction.
		network.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			(*phoneChangeHandler.Load()).ServeHTTP(w, r)
		})
	}
	if toolkit := extensions.magicLinkToolkit; toolkit != nil {
		network.Config.Handler = toolkit.observe(network.Config.Handler)
	}
	if fixture := extensions.magicLinkPolicyRefusal; fixture != nil {
		network.Config.Handler = fixture.bind(t, ctx, c, deps, config, workerConfigs, network.Config.Handler)
	}
	network.StartTLS()
	client := network.Client()
	// network.Close closes idle connections only through this client's own
	// transport, and fixtures below replace it with wrappers that hide it,
	// so close the original transport's idle connections directly.
	t.Cleanup(client.Transport.(*http.Transport).CloseIdleConnections)
	if fixture := extensions.trustedDeviceUse; fixture != nil {
		client.Transport = fixture.transport(client.Transport)
	}
	var transferSource, transferTarget referenceTransferTLSEndpoint
	var transferSourceCertificate, transferTargetCertificate []byte
	if extensions.sessionTransfer {
		sourceClient := *client
		transferSource = referenceTransferTLSEndpoint{Client: &sourceClient, Base: network.URL, Origin: origin}
		target := httptest.NewTLSServer(server.Handler())
		t.Cleanup(target.Close)
		transferTarget = referenceTransferTLSEndpoint{Client: target.Client(), Base: target.URL, Origin: referenceTransferTarget}
		transferSourceCertificate = network.Certificate().Raw
		transferTargetCertificate = target.Certificate().Raw
	}
	var bearerSource, bearerTarget referenceBearerHTTPSEndpoint
	if extensions.bearerIssuance != nil {
		sourceClient := *client
		bearerSource = referenceBearerHTTPSEndpoint{client: &sourceClient, base: network.URL, origin: origin}
		target := httptest.NewTLSServer(server.Handler())
		t.Cleanup(target.Close)
		bearerTarget = referenceBearerHTTPSEndpoint{client: target.Client(), base: target.URL, origin: referenceBearerTargetOrigin}
	}
	if extensions.passkeyHTTP || extensions.oauthProxyPreview || extensions.anonymizeOAuthProxy || extensions.sessionTransfer || extensions.bearerIssuance != nil || extensions.securityKeyEnrollment != nil || extensions.securityKeyAssertion != nil || extensions.signinCaptcha != nil && extensions.signinCaptcha.mfa || extensions.usernameSigninCaptcha != nil && extensions.usernameSigninCaptcha.mfa || extensions.phoneSigninCaptcha != nil && extensions.phoneSigninCaptcha.mfa {
		if extensions.oauthProxyPreviewConsumer != nil {
			client.Transport = referenceOAuthProxyPreviewConsumerTransport{next: client.Transport, host: strings.TrimPrefix(origin, "https://")}
		} else {
			client.Transport = passkeyFixtureHostTransport{next: client.Transport}
		}
	}
	client.Timeout = 5 * time.Second
	if extensions.webauthnDevicePrivacyExport {
		installReferenceWebAuthnDevicePrivacyHistory(t, ctx, f)
	}
	if extensions.privacyArchiveErasure {
		installReferenceLocalErasureArchiveHistory(t, ctx, f)
	}
	if t.Name() == referenceUsernamePrivacyExportTest {
		installReferenceUsernamePrivacyExportHistory(t, ctx, f)
	}
	if t.Name() == referenceLocalePreferencePrivacyExportTest {
		installReferenceUsernamePrivacyExportHistory(t, ctx, f)
	}
	if fixture := extensions.contactPrivacyExport; fixture != nil {
		fixture.install(t, ctx, f)
	}
	if fixture := extensions.emailHistoryPrivacyExport; fixture != nil {
		fixture.install(t, ctx, f)
	}
	if fixture := extensions.emailDeliveryMetadataExport; fixture != nil {
		fixture.install(t, ctx, f)
	}
	if fixture := extensions.phoneHistoryPrivacyExport; fixture != nil {
		fixture.install(t, ctx, f)
	}
	if fixture := extensions.emailGenericDeliveryExport; fixture != nil {
		fixture.install(t, ctx, f)
	}
	if fixture := extensions.anonymizeOTPOriginExport; fixture != nil {
		fixture.install(t, ctx, f)
	}
	if fixture := extensions.passwordChangePreparationRecovery; fixture != nil && fixture.eraseAfterAdmission {
		installReferenceAbortedPasswordChangeCustodyHistory(t, ctx, f, stores, features, fixture.discoverAfterAdmission)
	}
	if f.anonymizeOAuthProxy != nil {
		// The retaining preview's association table is operator-owned; the
		// applied proxy consumer refuses startup until it exists.
		if err := features.Initialize(ctx); !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("the applied OAuth proxy consumer initialized without the association table", err)
		}
		applyReferenceProxyMaintenanceSource(t, ctx, deps.PostgreSQL, oauthpg.ProxyPreviewAssociationMigrationSource{Schema: c.SocialOAuth.Schema, Version: 100})
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	// With user anonymization composed, the reset reconciler runs on the
	// coordinator that has aborted preparation erasure selected.
	if extensions.userAnonymization && c.PasswordReset != nil {
		if settled, page, err := workers.ReconcileAbandonedResetCompletions(ctx, kernel.AbandonedFeatureCursor{}, 64); err != nil || settled.Settled != 0 || page.More {
			t.Fatal("the abandoned reset reconciler failed with anonymization composed", err, settled)
		}
	}
	if witness := extensions.organizationMFAInvitationMine; witness != nil {
		f.organizationMFARead = func(t *testing.T, ctx context.Context, current liveStores, credential session.Credential, actor identity.UserID) {
			witness.proveWithWriter(t, ctx, current, deps, config, &organizationHandler,
				client, network.URL, origin, messages, credential, actor)
		}
	}
	if extensions.mfaOTPReplacement != nil {
		proveReferenceOTPReplacementLateDisable(t, ctx, c, deps, workerConfigs)
	}
	if extensions.otpSigninCaptcha != nil {
		extensions.otpSigninCaptcha.prove(t, ctx, f, features, workers, client, network.URL, origin, messages, server)
		return
	}
	if extensions.otpSendCaptcha != nil {
		extensions.otpSendCaptcha.prove(t, ctx, f, workers, client, network.URL, origin, messages, server)
		return
	}
	if j := extensions.managedSigninCaptcha; j != nil {
		// Each served verifier is a separate deployment: recompose the graph with
		// the committed verifier and hand the same HTTPS origin to it.
		served := server
		j.ready = func(t *testing.T) {
			t.Helper()
			if plan := applyRequest(t, ctx, stores, modules); len(plan.Plan.Steps) != 0 {
				t.Fatal("managed CAPTCHA left pending Reference migration steps", len(plan.Plan.Steps))
			}
			if readiness := served.Readiness(ctx); !readiness.Ready {
				t.Fatal("managed CAPTCHA HTTPS server not ready", readiness.Failures)
			}
		}
		j.rebind = func(t *testing.T, host string) {
			t.Helper()
			selectedConfig, captcha := j.withHost(c, host)
			graph, err := reference.ComposeStoresWithPasswordSigninCaptcha(selectedConfig, deps, captcha)
			if err != nil {
				t.Fatal("managed CAPTCHA recomposition", err)
			}
			t.Cleanup(func() {
				bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
				defer stop()
				if err := graph.Close(bounded); err != nil {
					t.Error("managed CAPTCHA recomposition cleanup", err)
				}
			})
			providers, err := reference.ComposeProviders(graph)
			if err != nil {
				t.Fatal(err)
			}
			rebound, err := reference.ComposeWorkers(graph, providers, workerConfigs...)
			if err != nil {
				t.Fatal(err)
			}
			selected, err := reference.ComposeFeatures(graph, providers, rebound)
			if err != nil {
				t.Fatal(err)
			}
			if err := selected.Initialize(ctx); err != nil {
				t.Fatal("initialize managed CAPTCHA recomposition", err)
			}
			next, err := reference.NewServer(config, deps, selected)
			if err != nil {
				t.Fatal("managed CAPTCHA recomposed HTTPS server", err)
			}
			served = next
			handler := next.Handler()
			managedCaptchaHandler.Store(&handler)
		}
		j.prove(t, ctx, f, workers, client, network.URL, origin, messages)
		return
	}
	if extensions.signinCaptcha != nil {
		assertReferenceSigninCaptchaWire(t, server, extensions.signinCaptcha.localized)
		if extensions.signinCaptcha.otp {
			// OTP enrollment reads the selected graph's enrollment policy.
			f.config = c
		}
		extensions.signinCaptcha.prove(t, ctx, f, features, workers, client, network.URL, origin, messages)
		return
	}
	if extensions.resetCaptcha != nil {
		assertReferenceResetCaptchaWire(t, server)
		extensions.resetCaptcha.prove(t, ctx, f, features, workers, client, network.URL, origin, messages)
		return
	}
	if extensions.enterpriseSAML {
		if readiness := server.Readiness(ctx); !readiness.Ready {
			t.Fatal("selected SAML graph did not report ready after migrating", readiness.Failures)
		}
		var replacements []referenceSAMLIdPFixture
		if extensions.enterpriseSAMLIDPPins {
			replacements = append(replacements, enterpriseSAMLReplacement)
		}
		var selected enterpriseProvisioned
		if fixture := extensions.enterpriseSAMLMetadataRefresh; fixture != nil {
			selected = provisionReferenceEnterpriseSAMLWithCredentials(t, ctx, c, deps, client, origin, enterpriseSAMLIdP, fixture.captureOwner, replacements...)
		} else {
			selected = provisionReferenceEnterpriseSAML(t, ctx, c, deps, client, origin, enterpriseSAMLIdP, replacements...)
		}
		c.EnterpriseSAML.Profile.OrganizationID, c.EnterpriseSAML.Profile.ProviderID = selected.organization, selected.provider
		installedIdP := enterpriseSAMLIdP
		if extensions.enterpriseSAMLIDPPins {
			c.EnterpriseSAML.Profile.ProviderVersion = 4
			installedIdP = enterpriseSAMLReplacement
		}
		var roleEpoch uint64
		if extensions.enterpriseSAMLRoles {
			mapping := c.EnterpriseSAML.RoleSync
			mapping.OrganizationID, mapping.ProviderID = selected.organization, selected.provider
			roleEpoch = createReferenceEnterpriseDocumentRole(t, ctx, client, origin, mapping.Rules[0].RoleID, selected)
		}
		if extensions.enterpriseSAMLJIT == nil {
			proveReferenceSAMLIDPAdmission(t, ctx, c, deps, installedIdP)
		}
		if extensions.enterpriseSAMLIDP {
			c.HTTPEnterpriseSAML.IDPInitiated = true
		}
		c.HTTPEnterpriseSAML.Logout = extensions.enterpriseSAMLIDPLogout ||
			c.EnterpriseSAML.LogoutStart != nil && c.EnterpriseSAML.LogoutStart.RedirectEndpoint != ""
		c.HTTPEnterpriseSAML.LogoutStart = extensions.enterpriseSAMLSPLogout != ""
		restarted, features := startProvisionedEnterprise(t, ctx, c, deps, config, workerConfigs, nil)
		handler := restarted.Handler()
		organizationHandler.Store(&handler)
		if fixture := extensions.enterpriseSAMLJIT; fixture != nil {
			fixture.prove(t, ctx, client, origin, c, deps, selected, installedIdP, features, func(next *reference.EnterpriseSAMLConfiguration) reference.FeatureSet {
				successor := c
				successor.EnterpriseSAML = next
				server, features := startProvisionedEnterprise(t, ctx, successor, deps, config, workerConfigs, nil)
				handler := server.Handler()
				organizationHandler.Store(&handler)
				return features
			})
			return
		}
		if fixture := extensions.enterpriseSAMLMetadataRefresh; fixture != nil {
			fixture.prove(t, ctx, client, origin, c, deps, selected, func(next *reference.EnterpriseSAMLConfiguration) reference.FeatureSet {
				successor := c
				successor.EnterpriseSAML = next
				server, features := startProvisionedEnterprise(t, ctx, successor, deps, config, workerConfigs, nil)
				handler := server.Handler()
				organizationHandler.Store(&handler)
				return features
			})
			return
		}
		if fixture := extensions.enterpriseSAMLNameID; fixture != nil {
			fixture.prove(t, ctx, client, origin, features, deps, c.HTTPEnterpriseSAML, selected, installedIdP)
			return
		}
		if fixture := extensions.enterpriseSAMLAuthenticationContext; fixture != nil {
			fixture.prove(t, ctx, client, origin, features, deps, c.HTTPEnterpriseSAML, selected, installedIdP)
			return
		}
		if fixture := extensions.enterpriseSAMLNoRelay; fixture != nil {
			fixture.prove(t, ctx, client, origin, deps, c.HTTPEnterpriseSAML, selected, installedIdP)
			return
		}
		if extensions.enterpriseSAMLIDPPins {
			proveReferenceEnterpriseSAMLIDPPinRotation(t, ctx, client, origin, features, deps, c.HTTPEnterpriseSAML, selected, enterpriseSAMLIdP, enterpriseSAMLReplacement)
			return
		}
		if extensions.enterpriseSAMLRoles {
			proveReferenceEnterpriseSAMLRoleSyncJourney(t, ctx, client, origin, c.HTTPEnterpriseSAML, selected, enterpriseSAMLIdP, roleEpoch, c.EnterpriseSAML.LogoutStart)
			return
		}
		if extensions.enterpriseSAMLIDP {
			if consume := extensions.enterpriseSAMLIDPConsumer; consume != nil {
				consume(t, ctx, client, origin, network, c.HTTPEnterpriseSAML, selected, installedIdP)
				return
			}
			var logoutResponseEndpoint string
			if extensions.enterpriseSAMLIDPLogout {
				logoutResponseEndpoint = c.EnterpriseSAML.Logout.ResponseEndpoint
				provedLogoutOperation := false
				for _, operation := range restarted.OpenAPI().Operations() {
					if operation.Record.OperationID != "identity.sso.saml-slo" {
						continue
					}
					provedLogoutOperation = operation.Wire != nil &&
						bytes.Contains(operation.Wire.Definition, []byte(`"SAMLRequest"`)) &&
						!bytes.Contains(operation.Wire.Definition, []byte(`"SAMLResponse"`))
				}
				if !provedLogoutOperation {
					t.Fatal("selected SAML logout did not expose the request-only OpenAPI operation")
				}
			}
			proveReferenceEnterpriseSAMLIDPJourney(t, ctx, client, origin, features, c.HTTPEnterpriseSAML, selected, enterpriseSAMLIdP, logoutResponseEndpoint)
			c.HTTPEnterpriseSAML.IDPInitiated = false
			c.HTTPEnterpriseSAML.Logout = false
			disabled, _ := startProvisionedEnterprise(t, ctx, c, deps, config, workerConfigs, nil)
			if readiness := disabled.Readiness(ctx); !readiness.Ready {
				t.Fatal("disabling IdP HTTP selection made the installed SP profile unready", readiness.Failures)
			}
			for _, operation := range disabled.OpenAPI().Operations() {
				if operation.Record.OperationID == "identity.sso.saml-idp-init" || operation.Record.OperationID == "identity.sso.saml-slo" {
					t.Fatal("disabling IdP HTTP selection left a route advertised")
				}
			}
			if extensions.enterpriseSAMLIDPLogout {
				disabledHandler := disabled.Handler()
				organizationHandler.Store(&disabledHandler)
				checkReferenceSAMLLogoutUnselected(t, ctx, client, origin, "/saml2/"+string(selected.provider))
			}
			return
		}
		if fixture := extensions.enterpriseSAMLRemember; fixture != nil {
			fixture.prove(t, ctx, client, origin, c.HTTPEnterpriseSAML, selected, enterpriseSAMLIdP)
			return
		}
		proveReferenceEnterpriseSAMLJourney(t, ctx, client, origin, features, deps, c.HTTPEnterpriseSAML, selected, enterpriseSAMLIdP, c.EnterpriseSAML.LogoutStart, extensions.enterpriseSAMLSignedAudienceRestrictions)
		c.HTTPEnterpriseSAML = nil
		nativeOnly, _ := startProvisionedEnterprise(t, ctx, c, deps, config, workerConfigs, nil)
		for _, operation := range nativeOnly.OpenAPI().Operations() {
			switch operation.Record.OperationID {
			case "identity.sso.saml-start", "identity.sso.saml-acs", "identity.sso.saml-metadata", "identity.sso.saml-logout-start", "identity.sso.saml-slo":
				t.Fatal("native-only SAML advertised browser routes")
			}
		}
		handler = nativeOnly.Handler()
		organizationHandler.Store(&handler)
		for _, suffix := range []string{"/login", "/metadata"} {
			response, err := client.Get(origin + "/saml2/" + string(selected.provider) + suffix)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusNotFound || len(response.Cookies()) != 0 {
				t.Fatal("native-only SAML exposed an HTTP route", suffix, response.StatusCode)
			}
		}
		return
	}
	if extensions.enterpriseOAuth2 {
		if readiness := server.Readiness(ctx); !readiness.Ready {
			t.Fatal("selected OAuth2 graph did not report ready after migrating", readiness.Failures)
		}
		selected := provisionReferenceEnterprise(t, ctx, c, deps, client, origin, enterpriseOAuth2Issuer, enterpriseProvisioned{})
		if extensions.enterpriseOAuth2RoleSnapshot {
			roleEpoch := createReferenceEnterpriseDocumentRole(t, ctx, client, origin, c.EnterpriseOAuth2.RoleSnapshot.Rules[0].RoleID, selected)
			selectedServer, features := selectProvisionedEnterprise(t, ctx, c, deps, config, selected, workerConfigs, nil)
			handler := selectedServer.Handler()
			organizationHandler.Store(&handler)
			granted := proveReferenceEnterpriseOAuth2RoleSnapshotGrant(t, ctx, client, origin, features, enterpriseOAuth2Issuer, selected, roleEpoch, deps)
			c.EnterpriseOAuth2.RoleSnapshot, c.EnterpriseOAuth2.RetainRoleSnapshotHistory = nil, true
			retained, _ := selectProvisionedEnterprise(t, ctx, c, deps, config, selected, workerConfigs, nil)
			handler = retained.Handler()
			organizationHandler.Store(&handler)
			assertReferenceOAuth2RoleSnapshotPermission(t, ctx, client, origin, selected, roleEpoch+1, authorization.Allow)
			proveReferenceEnterpriseOAuth2RoleSnapshotDenial(t, ctx, client, origin, enterpriseOAuth2Issuer, selected, deps, "retained-only", 0)
			handler = selectedServer.Handler()
			organizationHandler.Store(&handler)
			proveReferenceEnterpriseOAuth2RoleSnapshotWithdrawal(t, ctx, client, origin, features, enterpriseOAuth2Issuer, selected, roleEpoch, deps, granted)
			return
		}
		if extensions.enterpriseOAuth2JIT {
			t.Log("OAuth2 JIT fixture stage: original linked-only restart")
		}
		restarted, features := selectProvisionedEnterprise(t, ctx, c, deps, config, selected, workerConfigs, nil)
		handler := restarted.Handler()
		organizationHandler.Store(&handler)
		if extensions.sessionSelfRevokeSet {
			revoke := func(_ identity.UserID, cookie *http.Cookie, csrf string) {
				proveReferenceEnterpriseSessionRevokeSet(t, ctx, features, client, origin, cookie, csrf, extensions.enterpriseSessionRevokeAll)
			}
			if extensions.enterpriseSessionRevokeAll {
				proveReferenceEnterpriseOIDCCookieJourneyEndingSession(t, ctx, client, origin, features, enterpriseOAuth2Issuer, selected, revoke)
			} else {
				proveReferenceEnterpriseOIDCCookieJourney(t, ctx, client, origin, features, enterpriseOAuth2Issuer, selected, nil, revoke)
			}
			return
		}
		proveReferenceEnterpriseOIDCJourney(t, ctx, client, origin, features, enterpriseOAuth2Issuer, selected)
		if extensions.enterpriseOAuth2JIT {
			proveReferenceEnterpriseOAuth2JITUpgrade(t, ctx, client, origin, &c, deps, config, selected, workerConfigs, modules, enterpriseOAuth2Issuer, func(next *reference.Server) {
				handler := next.Handler()
				organizationHandler.Store(&handler)
			})
		}
		return
	}
	if extensions.enterpriseOIDC {
		if readiness := server.Readiness(ctx); !readiness.Ready {
			t.Fatal("selected enterprise graph did not report ready after migrating", readiness.Failures)
		}
		if extensions.enterpriseOIDCRoles {
			configureReferenceEnterpriseRoleSync(t, &c, enterpriseIssuer)
			profile := c.EnterpriseOIDC.Login.Profiles[0]
			bootstrap := enterpriseProvisioned{organization: profile.OrganizationID, provider: profile.ProviderID}
			upgraded, _ := selectProvisionedEnterprise(t, ctx, c, deps, config, bootstrap, workerConfigs, func(stores reference.StoreSet) {
				request := applyRequest(t, ctx, stores, modules)
				request.CommandID, request.IdempotencyKey = "migration_command_0002", enterpriseKey(t, "enterprise-role-sync-migration")
				result, err := stores.ReferenceMigrationApply(ctx, request)
				if err != nil || result.Result.State() != reference.MigrationApplied {
					t.Fatal("role-sync opt-in did not preserve the ordinary enterprise migration history", err, result.Result.State())
				}
			})
			handler := upgraded.Handler()
			organizationHandler.Store(&handler)
		}
		proveReferenceEnterpriseOIDCBootstrapped(t, ctx, client, origin, c.EnterpriseOIDC.Login.Profiles[0].ProviderID)
		var member enterpriseProvisioned
		var memberBrowser *http.Client
		var memberCSRF string
		if extensions.enterpriseOIDCLink {
			member, memberBrowser, memberCSRF = prepareReferenceEnterpriseLinkMember(t, ctx, client, origin, workers, messages)
		}
		selected := provisionReferenceEnterprise(t, ctx, c, deps, client, origin, enterpriseIssuer, member)
		if extensions.enterpriseOIDCLink {
			proveReferenceEnterpriseLinkUpgrade(t, ctx, c, deps, config, modules, workerConfigs, selected, &organizationHandler, client, memberBrowser, memberCSRF, origin, enterpriseIssuer)
			return
		}
		if extensions.enterpriseOIDCJIT {
			ordinary, ordinaryFeatures := selectProvisionedEnterprise(t, ctx, c, deps, config, selected, workerConfigs, nil)
			handler := ordinary.Handler()
			organizationHandler.Store(&handler)
			proveReferenceEnterpriseOIDCJourney(t, ctx, client, origin, ordinaryFeatures, enterpriseIssuer, selected)
			legacy := readReferenceEnterpriseJITLegacyState(t, ctx, deps, selected)
			configureReferenceEnterpriseJIT(t, &c, enterpriseIssuer)
			upgraded, _ := selectProvisionedEnterprise(t, ctx, c, deps, config, selected, workerConfigs, func(stores reference.StoreSet) {
				request := applyRequest(t, ctx, stores, modules)
				request.CommandID, request.IdempotencyKey = "migration_command_0002", enterpriseKey(t, "enterprise-jit-migration")
				result, err := stores.ReferenceMigrationApply(ctx, request)
				if err != nil || result.Result.State() != reference.MigrationApplied {
					t.Fatal("JIT opt-in did not preserve the populated ordinary enterprise migration history", err, result.Result.State())
				}
			})
			handler = upgraded.Handler()
			organizationHandler.Store(&handler)
			if readReferenceEnterpriseJITLegacyState(t, ctx, deps, selected) != legacy {
				t.Fatal("JIT opt-in migrations rewrote the existing enterprise identity, membership or factor authority")
			}
			// A rejecting login hook refuses the first login with nothing
			// created; an allowing hook leaves the JIT journey unchanged.
			deny := &referenceEnterpriseLoginHook{reject: true}
			c.EnterpriseOIDC.Completion.Hooks = referenceEnterpriseLoginHooks(t, deny)
			denied, _ := selectProvisionedEnterprise(t, ctx, c, deps, config, selected, workerConfigs, nil)
			handler = denied.Handler()
			organizationHandler.Store(&handler)
			beforeDenial := readReferenceEnterpriseJITCounts(t, ctx, deps, selected)
			proveReferenceEnterpriseOIDCKeyDenial(t, ctx, client, origin, enterpriseIssuer, selected, "enterprise-jit-hook-denial")
			if readReferenceEnterpriseJITCounts(t, ctx, deps, selected) != beforeDenial || len(deny.before) != 1 || deny.field(t, "sso_login_kind") != "jit-create" {
				t.Fatal("a rejecting login hook did not refuse the first login with nothing created")
			}
			allow := &referenceEnterpriseLoginHook{}
			c.EnterpriseOIDC.Completion.Hooks = referenceEnterpriseLoginHooks(t, allow)
			allowed, allowedFeatures := selectProvisionedEnterprise(t, ctx, c, deps, config, selected, workerConfigs, nil)
			handler = allowed.Handler()
			organizationHandler.Store(&handler)
			proveReferenceEnterpriseOIDCJITJourney(t, ctx, client, origin, allowedFeatures, enterpriseIssuer, selected, deps, c)
			if len(allow.before) != 1 || allow.field(t, "sso_login_kind") != "jit-create" || len(allow.after) != 1 ||
				allow.after[0].Observation.Outcome != identity.AttemptedCommitOutcomeCommitted {
				t.Fatal("an allowing login hook did not see the JIT proposal once and observe its commit")
			}
			return
		}
		var roleEpoch uint64
		if extensions.enterpriseOIDCRoles {
			roleEpoch = createReferenceEnterpriseRole(t, ctx, client, origin, c, selected)
		}
		restarted, features := selectProvisionedEnterprise(t, ctx, c, deps, config, selected, workerConfigs, nil)
		handler := restarted.Handler()
		organizationHandler.Store(&handler)
		if proof := extensions.enterpriseOIDCUserInfo; proof != nil {
			proof.prove(t, ctx, client, origin, features, enterpriseIssuer, selected)
			return
		}
		if proof := extensions.enterpriseOIDCDynamicKeys; proof != nil {
			proof.prove(t, ctx, client, origin, features, enterpriseIssuer, selected)
			return
		}
		if discovery := extensions.enterpriseSSODiscovery; discovery != nil {
			discovery.prove(t, ctx, client, origin, features, selected, c)
			return
		}
		if extensions.enterpriseOIDCRoles {
			proveReferenceEnterpriseRoleSyncJourney(t, ctx, client, origin, enterpriseIssuer, selected, roleEpoch)
			return
		}
		if extensions.enterpriseOIDCLogout {
			proveReferenceEnterpriseOIDCLogoutJourney(t, ctx, client, origin, features, enterpriseIssuer, selected, enterpriseLogoutRequests)
			if extensions.socialOIDCLogout {
				proveReferenceLogoutPurposes(t, ctx, deps, c.Session.Native.Execution.Repository.Schema)
			}
			if extensions.socialOIDCLogoutLater {
				proveReferenceEnterpriseAllowsLaterSocialLogout(t, ctx, c, deps, config, selected, workerConfigs, modules, origin)
			}
			return
		}
		if extensions.sessionSelfRevokeSet {
			revoke := func(_ identity.UserID, cookie *http.Cookie, csrf string) {
				proveReferenceEnterpriseSessionRevokeSet(t, ctx, features, client, origin, cookie, csrf, extensions.enterpriseSessionRevokeAll)
			}
			if extensions.enterpriseSessionRevokeAll {
				proveReferenceEnterpriseOIDCCookieJourneyEndingSession(t, ctx, client, origin, features, enterpriseIssuer, selected, revoke)
			} else {
				proveReferenceEnterpriseOIDCCookieJourney(t, ctx, client, origin, features, enterpriseIssuer, selected, nil, revoke)
			}
			return
		}
		if extensions.auditExportHTTPS {
			proveReferenceEnterpriseOIDCCookieJourney(t, ctx, client, origin, features, enterpriseIssuer, selected, nil,
				func(actor identity.UserID, cookie *http.Cookie, csrf string) {
					proveReferenceAuditInvestigationForCookie(t, ctx, f, features, auditGetPolicy, auditSearchPolicy, client, network.URL, origin,
						actor, cookie, csrf, false, true, true, referenceSessionSameSite(t, c))
				})
			return
		}
		if p := f.methodLastLogin; p != nil {
			proveReferenceEnterpriseOIDCCookieJourney(t, ctx, client, origin, features, enterpriseIssuer, selected, nil, nil, func(phase, callbackURL string, browser *http.Client) {
				if phase == "signed" {
					p.recorded(t, ctx, f)
					return
				}
				p.start(t, ctx, f, string(selected.user))
				// A callback with a foreign state fails before the original
				// flow is consumed and writes no observation.
				forged, err := url.Parse(callbackURL)
				if err != nil {
					t.Fatal(err)
				}
				query := forged.Query()
				query.Set("state", "reference-foreign-state")
				forged.RawQuery = query.Encode()
				response, err := browser.Get(forged.String())
				if err != nil {
					t.Fatal("forged enterprise callback request failed")
				}
				_ = response.Body.Close()
				if len(response.Cookies()) != 0 || strings.HasSuffix(response.Header.Get("Location"), "/enterprise/complete") {
					t.Fatal("forged enterprise callback signed in", response.StatusCode)
				}
				p.unchanged(t, ctx, f)
			})
			return
		}
		proveReferenceEnterpriseOIDCJourney(t, ctx, client, origin, features, enterpriseIssuer, selected)
		if extensions.enterpriseOAuth2Upgrade {
			upgraded, upgradedFeatures := proveReferenceEnterpriseOAuth2Upgrade(t, ctx, c, deps, config, selected, workerConfigs, modules, origin)
			handler := upgraded.Handler()
			organizationHandler.Store(&handler)
			proveReferenceEnterpriseOIDCJourney(t, ctx, client, origin, upgradedFeatures, enterpriseIssuer, selected)
			return
		}
		if extensions.enterpriseOIDCLogoutLater {
			proveReferenceSocialLogoutThenEnterpriseLogout(t, ctx, c, deps, config, selected, workerConfigs, modules, origin, enterpriseIssuer)
			return
		}
		proveReferenceEnterpriseAllowsLaterSocialSelection(t, ctx, c, deps, config, selected, workerConfigs, modules, origin)
		return
	}
	if extensions.socialOIDCNativeStart != "" {
		proveNativeSocialSigninStart(t, ctx, c, deps, origin, extensions.socialOIDCNativeStart)
		return
	}
	if extensions.socialOIDCSignup == "form-post" {
		proveReferenceFormPostInterruptedMigration(t, ctx, f.stores, f.pool, c.SocialOAuth.Schema)
	}
	if extensions.socialOIDCSignup != "" {
		proveReferenceSocialSignup(t, ctx, client, network.URL, origin, deps, extensions.socialOIDCSignup, socialIssuer)
		return
	}
	if extensions.socialOIDCFailure == socialVaultRollback || extensions.socialOIDCFailure == socialExpiredCleanup {
		// Only a failing token-vault write is injected. Public workflows still
		// establish every user, session, state, proof and domain transition.
		expireClock := ""
		if extensions.socialOIDCFailure == socialExpiredCleanup {
			expireClock = "RAISE NOTICE 'controlled-vault-expire'; "
		}
		_, err := deps.PostgreSQL.Raw().Exec(ctx, `CREATE FUNCTION identity_social.reject_test_vault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN `+expireClock+`RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='controlled vault refusal'; END $$;
CREATE TRIGGER reject_test_vault BEFORE INSERT ON identity_social.token_sets FOR EACH ROW EXECUTE FUNCTION identity_social.reject_test_vault()`)
		if err != nil {
			t.Fatal("install controlled vault fault")
		}
	}
	if extensions.socialOIDCFailure == socialProviderDenialRollback || extensions.socialOIDCFailure == socialLinkErasureRollback {
		// Fail only the RP owner's erasure. State release, failure auditing and
		// terminal noncommit must still come from the real shared coordinator.
		_, err := deps.PostgreSQL.Raw().Exec(ctx, `CREATE FUNCTION identity_social.reject_test_denial() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION USING ERRCODE='P0001',MESSAGE='controlled denial erasure refusal'; END $$;
CREATE TRIGGER reject_test_denial BEFORE UPDATE ON identity_social.transactions FOR EACH ROW WHEN (NEW.secrets_erased_at IS NOT NULL) EXECUTE FUNCTION identity_social.reject_test_denial()`)
		if err != nil {
			t.Fatal("install controlled cancellation fault")
		}
	}
	if _, err := stores.RecoverVelocity(ctx, otpTenant); err == nil {
		t.Fatal("fresh journal fabricated coverage")
	}
	if !extensions.postgresBaseline {
		// Conditional historical coverage proof belongs only to the legacy lane.
		if _, err := f.pool.Raw().Exec(ctx, "UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE tenant_id=$1 AND state='replaying'", otpTenant); err != nil {
			t.Fatal(err)
		}
		wait(ctx, t, 11*time.Second)
		if _, err := stores.RecoverVelocity(ctx, otpTenant); err != nil {
			t.Fatal("native velocity activation", err)
		}
	}
	if extensions.phoneOTPTOTP {
		// Readiness must name the missing native-only index before it exists.
		if r := server.Readiness(ctx); r.Ready || !slices.Contains(r.Failures, "schema_incompatible") {
			t.Fatal("readiness ignored the missing phone OTP TOTP index", r.Failures)
		}
		installReferencePhoneOTPTOTPNativeIndex(t, ctx, f, stores)
	}
	// Readiness is a setup precondition here, bounded per probe by the live
	// handler budget. Under load a probe can exceed that budget, so retry the
	// same probe within the fixture setup budget instead of widening it.
	if r := referenceSetupReadiness(ctx, t, server); !r.Ready {
		// A JWT access issuer is not ready until its signing key is installed
		// and activated, which the issuer trial does next; nothing else may fail.
		if !extensions.oauthConfidentialOIDCJWT && !extensions.oauthDeviceJWT || !slices.Equal(r.Failures, []reference.ReadinessCode{"access_signing_custody"}) {
			t.Fatal("selected native readiness", r.Failures)
		}
	}
	if fixture := extensions.passwordVerificationPublicLocale; fixture != nil {
		fixture.prove(t, ctx, client, network.URL)
		return
	}
	if fixture := extensions.trustedDeviceRevocation; fixture != nil {
		fixture.assertReadiness(t, ctx, server)
	}
	var deviceAccess func(*testing.T, string)
	if extensions.oauthDeviceJWT {
		deviceAccess = activateReferenceDeviceJWT(t, ctx, server, features, client, origin)
	}
	if extensions.oauthDevice {
		proveReferenceDeviceReadiness(t, ctx, server, f.pool)
	}
	if extensions.phoneOTP != "" {
		// Probe the installed final purpose constraint: a passkey history
		// composed after phone OTP replaces the phone OTP one with its own.
		final := "session_issuances_purpose_phone_otp_v1"
		if c.Passkey != nil && c.Passkey.Standalone == nil {
			final = "session_issuances_purpose_passkey_v1"
		}
		if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE session_store.session_issuances RENAME CONSTRAINT `+final+` TO phone_otp_fixture_missing`); err != nil {
			t.Fatal(err)
		}
		missing := server.Readiness(ctx)
		if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE session_store.session_issuances RENAME CONSTRAINT phone_otp_fixture_missing TO `+final); err != nil {
			t.Fatal(err)
		}
		if missing.Ready || !server.Readiness(ctx).Ready {
			t.Fatal("readiness ignored native phone OTP successor")
		}
	}
	if extensions.username {
		if extensions.usernameTOTP {
			f.usernamePrimaryRecovery = func(challenge passwordhttp.SigninResponse, cookies []*http.Cookie) {
				compose := func() (reference.StoreSet, error) { return reference.ComposeStores(c, deps) }
				if extensions.oauthConfidentialOIDCLogout {
					compose = func() (reference.StoreSet, error) {
						return reference.ComposeStoresWithOAuthConfidentialOIDCLogout(c, deps, oidcLogout)
					}
				}
				proveReferenceUsernamePrimaryRecovery(t, ctx, c, compose, worker, challenge, cookies, workerConfigs[1:]...)
			}
		}
		targets := []struct{ table, constraint string }{{"identity.registration_bindings", "identity_registration_purpose_v3"}, {"identity_mfa.factor_authorities", "factor_authorities_initialized_purpose_v3"}, {"session_store.session_issuances", "session_issuances_purpose_username_v1"}}
		if extensions.phonePassword {
			targets[2].constraint = "session_issuances_purpose_phone_password_v1"
			targets = append(targets, struct{ table, constraint string }{"identity_password.signin_records", "signin_records_purpose_phone_v1"})
		}
		if extensions.phoneOTP != "" {
			targets[2].constraint = "session_issuances_purpose_phone_otp_v1"
		}
		for _, target := range targets {
			if _, err := f.pool.Raw().Exec(ctx, "ALTER TABLE "+target.table+" RENAME CONSTRAINT "+target.constraint+" TO username_fixture_missing"); err != nil {
				t.Fatal(err)
			}
			missing := server.Readiness(ctx)
			if _, err := f.pool.Raw().Exec(ctx, "ALTER TABLE "+target.table+" RENAME CONSTRAINT username_fixture_missing TO "+target.constraint); err != nil {
				t.Fatal(err)
			}
			if missing.Ready || !server.Readiness(ctx).Ready {
				t.Fatal("username readiness did not require its actual native successor", target.constraint)
			}
		}
	}
	if magic {
		targets := []struct{ table, name string }{{"session_issuances", "session_issuances_purpose_v5"}, {"sessions", "session_credential_continuation_v2"}, {"sessions", "session_record_binding_v5"}}
		if c.MagicLink.TOTP != nil {
			targets = []struct{ table, name string }{{"session_issuances", "session_issuances_purpose_v6"}, {"sessions", "session_credential_continuation_v3"}, {"sessions", "session_record_binding_v6"}}
		}
		if c.PasswordSignup.VerificationSignin != nil {
			// Verification replaces the predecessor purpose constraint. Probe
			// its actual selected successor, not the deliberately removed name.
			targets[0].name = "session_issuances_purpose_v7"
			if c.PasswordSignup.VerificationSessionLineage == reference.VerificationBeforeMFA && c.PasswordSignup.VerificationTOTP != nil {
				targets[0].name = "session_issuances_purpose_v8"
			}
		}
		if extensions.anonymizeQueuedMagicLinkDelivery && c.Passkey != nil && c.Passkey.TOTP != nil {
			// Administrator admission selects passkey MFA on top of the original
			// magic-link session history. Check the installed final constraints.
			targets[0].name = "session_issuances_purpose_passkey_v1"
			targets[1].name = "session_credential_continuation_passkey_mfa_v1"
			targets[2].name = "session_record_binding_passkey_mfa_v1"
		}
		for _, target := range targets {
			if _, err := f.pool.Raw().Exec(ctx, "ALTER TABLE session_store."+target.table+" RENAME CONSTRAINT "+target.name+" TO magic_fixture_missing"); err != nil {
				t.Fatal(err)
			}
			observation := server.Readiness(ctx)
			if _, err := f.pool.Raw().Exec(ctx, "ALTER TABLE session_store."+target.table+" RENAME CONSTRAINT magic_fixture_missing TO "+target.name); err != nil {
				t.Fatal(err)
			}
			if observation.Ready || !server.Readiness(ctx).Ready {
				t.Fatal("magic-link successor constraint did not control readiness")
			}
		}
	}
	if c.HTTPEmailAddresses != nil && !extensions.localeEmailDenial {
		f.config = c
		f.afterEmailQueries = func(cookies []*http.Cookie, user identity.UserID, address identity.IdentifierID) {
			proveReferenceEmailQueriesHTTPS(t, ctx, f, client, network.URL, cookies, user, address, c.HTTPEmailAddresses.List, c.HTTPEmailAddresses.AdministrativeTargets)
			if extensions.emailChangeCase == "queries-http" {
				assertExternalPasswordSessionConsumer(t, ctx, network, "IDENTITYTEST_REFERENCE_EMAIL_ADDRESS_READ_BINARY",
					"^TestReferenceEmailAddressReadLoopback$", "IDENTITYTEST_REFERENCE_EMAIL_ADDRESS_READ_STDIN=1", "identitytest self email addresses verified")
			}
		}
	}
	if extensions.emailChangeCase == "shared-http" || extensions.emailChangeCase == "request-http" && !extensions.emailManagementChange {
		f.afterManagedConfirmation = func(r email.VerificationConfirmRequest, target identity.IdentifierID) {
			proveReferenceSharedEmailConfirmationHTTPS(t, ctx, f, client, network.URL, origin, r, target)
		}
	}
	if strings.HasPrefix(extensions.verificationHooks, "managed-") {
		f.afterManagedConfirmation = func(r email.VerificationConfirmRequest, _ identity.IdentifierID) {
			proveManagedVerificationHooks(t, ctx, features, verificationHooks, r)
		}
	}
	if extensions.emailChangeCase == "request-http" {
		selectedFixture := f
		selectedFixture.config = c
		f.emailRequestHTTP = func(r passwordpg.EmailManagementRequest, resend, change bool) (passwordpg.EmailManagementResult, error) {
			return invokeSelectedEmailRequest(t, ctx, selectedFixture, client, network.URL, origin, r, resend, change)
		}
		if extensions.emailManagementChange {
			f.afterManagedChangeConfirmation = func(r email.ChangeConfirmRequest, token string) {
				proveSelectedEmailChangeConfirmation(t, ctx, client, network.URL, origin, r, token)
			}
		}
	}
	if fixture := extensions.securityKeyEnrollment; fixture != nil {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			fixture.prove(t, ctx, f, features, c, client, network.URL, origin, user, cookies, csrf)
		}
	}
	if w := extensions.oauthConfidentialOIDCOTPLogout; w != nil {
		w.run = func(user identity.UserID, issued []*http.Cookie, csrf string, sibling []*http.Cookie, siblingCSRF string, readSession func([]*http.Cookie) bool) {
			proveReferenceOIDCMFALogout(t, ctx, c, features, oidcManager, oidcLogout, client, origin, "otp", []string{"mfa", "otp", "pwd"}, user, issued, csrf, sibling, siblingCSRF, readSession)
		}
	}
	if fixture := extensions.securityKeyAssertion; fixture != nil && !fixture.phone && !fixture.username {
		if fixture.bearerOrganization {
			fixture.bearerOrganizationJourney = func(user identity.UserID, signer *ecdsa.PrivateKey, credential []byte) {
				proveReferenceOrganizationMFASecurityKeyBearerSelection(t, ctx, f, c, deps, workerConfigs, config, origin, user, signer, credential)
			}
		}
		if witness := extensions.mfaLastLogin; witness != nil {
			fixture.lastLogin = func(issued []*http.Cookie, csrf string, again func() ([]*http.Cookie, string)) {
				witness.afterCompletion(t, ctx, f, features, issued, csrf, again)
			}
		}
		if extensions.oauthConfidentialOIDCSecurityKeyLogout {
			fixture.oidcLogout = func(user identity.UserID, issued []*http.Cookie, csrf string, sibling []*http.Cookie, siblingCSRF string, readSession func([]*http.Cookie) bool) {
				// The security-key graph serves its DNS origin from the local TLS
				// listener, so the issuer is reached through that listener.
				proveReferenceOIDCMFALogout(t, ctx, c, features, oidcManager, oidcLogout, referenceDNSOriginClient(t, client, network), origin, "security-key", []string{"hwk", "mfa", "pwd"}, user, issued, csrf, sibling, siblingCSRF, readSession)
			}
		}
		if extensions.auditExportHTTPS {
			fixture.auditExport = func(user identity.UserID, cookie *http.Cookie, csrf string) {
				proveReferenceAuditInvestigationForCookie(t, ctx, f, features, auditGetPolicy, auditSearchPolicy, client, network.URL, origin,
					user, cookie, csrf, false, true, true, referenceSessionSameSite(t, c))
			}
		}
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, _ []*http.Cookie, _ string, _ func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			fixture.prove(t, ctx, f, c, features, workers, messages, client, network.URL, origin, user, readSession)
		}
	}
	if fixture := extensions.mfaSelfRevoke; fixture != nil {
		f.afterPasswordTOTPEnds = true
		previous := f.afterPasswordTOTP
		f.afterPasswordTOTP = func(factor mfa.FactorID, secret []byte, cookies []*http.Cookie, csrf string) {
			if previous != nil {
				previous(factor, secret, cookies, csrf)
			}
			fixture.proveTOTP(t, ctx, f.pool, client, network.URL, origin, features, workers, messages, factor, secret, cookies, csrf, func() { waitReferenceAdminMFARecoveryIssueSetupBudget(t, ctx, c) })
		}
	}
	if witness := extensions.emailOTPReset; witness != nil {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, _ string, _ func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			witness.prove(t, ctx, f, workers, client, network.URL, origin, user, cookies, readSession, messages)
		}
	}
	if oneTapSelected && !extensions.anonymizeOneTap {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, signedIn []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			if fixture := extensions.oneTapGlobal; fixture != nil {
				fixture.prove(t, ctx, c, deps, features, workers, client, network.URL, origin, oneTapSigning)
				return
			}
			if fixture := extensions.oneTapLink; fixture != nil {
				fixture.prove(t, ctx, c, deps, client, network.URL, origin, oneTapSigning, user, signedIn, csrf)
				return
			}
			if fixture := extensions.oneTapProviderEpoch; fixture != nil {
				fixture.prove(t, ctx, c, deps, workers, client, network.URL, origin, oneTapSigning)
				return
			}
			if extensions.oneTapSignup {
				proveReferenceOneTapSignupTLS(t, ctx, c, deps, client, network.URL, origin, oneTapSigning)
				return
			}
			if extensions.oneTapRedirect {
				proveReferenceOneTapRedirectTLS(t, ctx, c, deps, client, network.URL, origin, oneTapSigning)
				return
			}
			proveReferenceOneTapPopupTLS(t, ctx, c, deps, client, network.URL, origin, oneTapSigning, func(phase string, user identity.UserID) {
				p := f.methodLastLogin
				if p == nil {
					return
				}
				switch phase {
				case "start":
					p.start(t, ctx, f, string(user))
				case "denied":
					p.unchanged(t, ctx, f)
				case "signed":
					p.recorded(t, ctx, f)
				}
			})
		}
	}
	if extensions.ssoProviderUpdateHTTPS {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proveReferenceSSOProviderUpdateHTTPS(t, ctx, f, c, deps, config, features, workerConfigs, client, network.URL, origin, cookies, csrf)
		}
	}
	if extensions.ssoDomainVerificationHTTPS {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proveReferenceSSODomainVerificationHTTPS(t, ctx, f, c, deps, config, features, workerConfigs, client, network.URL, origin, cookies, csrf)
		}
	}
	if extensions.ssoProviderCredentialsHTTPS {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proveReferenceSSOProviderCredentialsHTTPS(t, ctx, f, c, deps, config, features, workerConfigs, client, network.URL, origin, cookies, csrf)
		}
	}
	if extensions.ssoProviderCredentialsOAuth2HTTPS {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proveReferenceSSOProviderCredentialsOAuth2HTTPS(t, ctx, f, c, deps, config, features, workerConfigs, client, network.URL, origin, cookies, csrf)
		}
	}
	if extensions.ssoProviderCredentialsSAMLHTTPS {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proveReferenceSSOProviderCredentialsSAMLHTTPS(t, ctx, f, c, deps, config, features, workerConfigs, client, network.URL, origin, cookies, csrf)
		}
	}
	if extensions.ssoProviderDeletionHTTPS {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proveReferenceSSOProviderDeletionHTTPS(t, ctx, f, c, deps, config, features, workerConfigs, client, network.URL, origin, cookies, csrf,
				extensions.ssoProviderDeletionAudit, extensions.ssoProviderDeletionOrganization, extensions.ssoProviderDeletionSession, extensions.ssoProviderDeletionAuthorization, workers, messages,
				extensions.ssoProviderDeletionSCIM, extensions.ssoProviderDeletionSCIMConfigured, extensions.ssoProviderDeletionSCIMOrganization, extensions.ssoProviderDeletionSessionCache, extensions.ssoProviderDeletionAuthorizationCache, extensions.ssoProviderDeletionAuthorizationCacheLostReply, extensions.ssoProviderDeletionOIDCCredential, extensions.ssoProviderDeletionFinalization)
		}
	}
	if protocol := extensions.ssoProviderDisableHTTPS; protocol != "" {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			if mode := extensions.ssoProviderDisableSAMLDispositionHTTPS; mode != "" {
				proveReferenceEnterpriseSAMLDispositionHTTPS(t, ctx, f, c, deps, config, features, workerConfigs, cookies, csrf, mode)
				return
			}
			proveReferenceSSOProviderDisableHTTPS(t, ctx, f, c, deps, config, features, workerConfigs, client, network.URL, origin, cookies, csrf, protocol)
		}
	}
	if extensions.ssoProviderEnableHTTPS {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proveReferenceSSOProviderEnableHTTPS(t, ctx, f, c, deps, config, features, workerConfigs, client, network.URL, origin, cookies, csrf, extensions.ssoProviderEnableProtocol)
		}
	}
	if extensions.ssoProviderInventoryHTTPS {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proveReferenceSSOProviderInventoryHTTPS(t, ctx, f, c, deps, config, features, workerConfigs, client, network.URL, cookies, csrf)
		}
	}
	if extensions.ssoProviderRegisterOIDCHTTPS || extensions.ssoProviderRegisterOAuthHTTPS != "" || extensions.ssoProviderRegisterSAMLHTTPS != "" {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			protocol, history := "oidc", "fresh"
			if extensions.ssoProviderRegisterOAuthHTTPS != "" {
				protocol, history = "oauth2", extensions.ssoProviderRegisterOAuthHTTPS
			}
			if extensions.ssoProviderRegisterSAMLHTTPS != "" {
				protocol, history = "saml", extensions.ssoProviderRegisterSAMLHTTPS
			}
			proveReferenceSSOProviderRegistrationHTTPS(t, ctx, f, c, deps, config, features, workerConfigs, client, network.URL, origin, cookies, csrf, protocol, history)
		}
	}
	// The OTP owner journey runs on the OTP-completed session instead of the
	// organization journeys that follow email sign-in.
	// The security-key step-up journey runs on the security-key session.
	securityKeyStepUp := extensions.securityKeyAssertion != nil && extensions.securityKeyAssertion.organizationStepUp
	if extensions.organization && !extensions.organizationMFAOTPOwner && !securityKeyStepUp {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			if extensions.organizationFields != nil {
				extensions.organizationFields.prove(t, ctx, c, deps, workerConfigs, config, features, cookies, csrf)
				return
			}
			if extensions.organizationTeamFields != nil {
				extensions.organizationTeamFields.prove(t, ctx, c, deps, workerConfigs, config, features, cookies, csrf)
				return
			}
			if extensions.sessionCacheMembership {
				proveReferenceSessionCacheMembership(t, ctx, c, deps, workerConfigs, config, features, workers, client, network.URL, origin, messages, cookies, csrf)
				return
			}
			if extensions.organizationActiveRoleHTTP {
				proveReferenceOrganizationActiveRoleHTTP(t, ctx, c, deps, workerConfigs, config, origin, user)
				return
			}
			if extensions.organizationActiveSelection {
				proveReferenceOrganizationActiveSelection(t, ctx, c, deps, workerConfigs, config, origin, user)
				return
			}
			selected, selectedConfig := features, c
			if organizationUpgrade != nil {
				var installed *referenceTeamUpgrade
				if extensions.organizationTeamCRUD || extensions.organizationRoles {
					populated := prepareReferenceTeamUpgrade(t, ctx, features, cookies, csrf)
					installed = &populated
				}
				// Before the explicit operator upgrade, neither advertised metadata
				// nor the actual route may expose the unselected native feature.
				for _, op := range server.OpenAPI().Operations() {
					forbidden := strings.HasPrefix(op.Record.OperationID, "identity.organization.")
					if extensions.organizationRoles {
						forbidden = slices.Contains([]string{string(organization.CreateDynamicRole), string(organization.UpdateDynamicRole), string(organization.DeleteDynamicRole), string(organization.GetDynamicRole), string(organization.ListDynamicRoles), string(organization.CheckPermission)}, op.Record.OperationID)
					} else if extensions.organizationTeamCRUD {
						forbidden = slices.Contains([]string{string(organization.CreateTeam), string(organization.UpdateTeam), string(organization.DeleteTeam), string(organization.ListTeams)}, op.Record.OperationID)
					}
					if forbidden {
						t.Fatal("unselected organization route advertised")
					}
				}
				probePath := "/v1/organization/invitation/list-mine"
				if extensions.organizationTeamCRUD {
					probePath = "/v1/organization/team/list"
				}
				if extensions.organizationRoles {
					probePath = "/v1/organization/role/list"
				}
				if extensions.organizationBindings || extensions.organizationTeamBindings {
					probePath = "/v1/organization/permission-check"
				}
				probe, err := http.NewRequestWithContext(ctx, http.MethodGet, network.URL+probePath, nil)
				if err != nil {
					t.Fatal(err)
				}
				response, err := client.Do(probe)
				if err != nil {
					t.Fatal(err)
				}
				_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 16385))
				closeErr := response.Body.Close()
				if response.StatusCode != http.StatusNotFound || readErr != nil || closeErr != nil {
					t.Fatal("unselected organization route exposed", response.StatusCode)
				}
				selectedConfig = *organizationUpgrade
				upgradeModules := append([]reference.ModuleID(nil), modules...)
				if !slices.Contains(upgradeModules, "organization/postgres") {
					upgradeModules = append(upgradeModules, "organization/postgres")
				}
				selected = upgradeReferenceEmailGraph(t, ctx, f, selectedConfig, deps, worker, upgradeModules, user, migrationRequest, workerConfigs[1:]...)
				upgraded, err := reference.NewServer(config, deps, selected)
				if err != nil {
					t.Fatal("organization upgrade HTTP composition", err)
				}
				next := upgraded.Handler()
				organizationHandler.Store(&next)
				if installed != nil {
					installed.prove(t, ctx, selected)
				}
			}
			var scimBind referenceDirectorySCIMStartBinding
			if extensions.scimFinalization != nil || extensions.scimStandalonePatchWriterRollout {
				scimBind = func(ctx context.Context, nextConfig reference.StoreConfiguration) reference.FeatureSet {
					graph, err := reference.ComposeStores(nextConfig, deps)
					if err != nil {
						t.Fatal("selected SCIM phase rebound stores", err)
					}
					t.Cleanup(func() {
						bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
						defer stop()
						if err := graph.Close(bounded); err != nil {
							t.Error("selected SCIM phase rebound cleanup", err)
						}
					})
					plan := applyRequest(t, ctx, graph, modules)
					if len(plan.Plan.Steps) != 0 {
						command, err := identity.NewCommandID()
						if err != nil {
							t.Fatal(err)
						}
						plan.CommandID = command
						key, err := identity.NewIdempotencyKey([]byte("reference-scim-phase-" + string(command)))
						if err != nil {
							t.Fatal(err)
						}
						plan.IdempotencyKey = key
						if out, err := graph.ReferenceMigrationApply(ctx, plan); err != nil || out.Result.State() != reference.MigrationApplied {
							t.Fatal("apply the selected SCIM phase Reference prefix", err, "state", out.Result.State(), "receipts", len(out.Result.Receipts()))
						}
					}
					applyReferenceSCIMDeletionNativeMigrations(t, ctx, f, graph)
					providers, err := reference.ComposeProviders(graph)
					if err != nil {
						t.Fatal(err)
					}
					workers, err := reference.ComposeWorkers(graph, providers, workerConfigs...)
					if err != nil {
						t.Fatal(err)
					}
					features, err := reference.ComposeFeatures(graph, providers, workers)
					if err != nil {
						t.Fatal(err)
					}
					if err := features.Initialize(ctx); err != nil {
						t.Fatal("initialize the selected SCIM phase", err)
					}
					if !extensions.postgresBaseline {
						if _, err := graph.RecoverVelocity(ctx, otpTenant); err != nil {
							t.Fatal("recover selected SCIM phase velocity coverage", err)
						}
					}
					rebound, err := reference.NewServer(config, deps, features)
					if err != nil {
						t.Fatal("selected SCIM phase HTTPS server", err)
					}
					if readiness := rebound.Readiness(ctx); !readiness.Ready {
						t.Fatal("selected SCIM phase HTTPS readiness", readiness.Failures)
					}
					handler := rebound.Handler()
					organizationHandler.Store(&handler)
					return features
				}
				if extensions.scimFinalization != nil {
					extensions.scimFinalization.bind = scimBind
					extensions.scimFinalization.transport = referenceSCIMFinalizationTransport{client: client, base: network.URL, origin: origin, workers: workers, messages: messages}
				}
			}
			if extensions.scimStandalonePatchWriterRollout {
				proveReferenceSCIMStandalonePatchWriterRollout(t, ctx, f, selectedConfig, deps, workerConfigs, config,
					selected, client, network.URL, cookies, csrf, *scimBulkSource, scimBind)
			} else if extensions.directorySyncSCIMStart {
				bind := func(ctx context.Context, nextConfig reference.StoreConfiguration) reference.FeatureSet {
					graph, err := reference.ComposeStores(nextConfig, deps)
					if err != nil {
						t.Fatal("managed directory Start rebound stores", err)
					}
					// Signup retains its original owners after this journey. Keep all
					// graphs alive until cleanup, after the synchronous requests end.
					t.Cleanup(func() {
						bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
						defer stop()
						if err := graph.Close(bounded); err != nil {
							t.Error("managed directory Start rebound graph cleanup", err)
						}
					})
					providers, err := reference.ComposeProviders(graph)
					if err != nil {
						t.Fatal("managed directory Start rebound providers", err)
					}
					workers, err := reference.ComposeWorkers(graph, providers, workerConfigs...)
					if err != nil {
						t.Fatal("managed directory Start rebound workers", err)
					}
					features, err := reference.ComposeFeatures(graph, providers, workers)
					if err != nil {
						t.Fatal("managed directory Start rebound features", err)
					}
					if err := features.Initialize(ctx); err != nil {
						t.Fatal("managed directory Start rebound initialization", err)
					}
					rebound, err := reference.NewServer(config, deps, features)
					if err != nil {
						t.Fatal("managed directory Start rebound HTTPS server", err)
					}
					handler := rebound.Handler()
					organizationHandler.Store(&handler)
					return features
				}
				proveReferenceDirectorySyncSCIMStartHTTPS(t, ctx, f, selectedConfig, selected, client, network.URL, origin, cookies, csrf, *directorySCIMStartSource, bind)
			} else if extensions.scimManagedConnectionReconcile {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				if extensions.scimGroupRepair {
					proveReferenceSCIMGroupRepairHTTPS(t, ctx, f, selectedConfig, deps, workerConfigs, config, selected, client, network.URL, origin, cookies, csrf, *scimBulkSource,
						func(handler http.Handler) { organizationHandler.Store(&handler) })
				} else if extensions.scimGroupWithdrawal {
					proveReferenceSCIMGroupWithdrawalHTTPS(t, ctx, f, selectedConfig, deps, workerConfigs, config, selected, client, network.URL, origin, cookies, csrf, *scimBulkSource,
						func(handler http.Handler) { organizationHandler.Store(&handler) })
				} else if extensions.scimConnectionService {
					proveReferenceSCIMConnectionService(t, ctx, f, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
				} else if extensions.scimManagedConnectionReconcileAcceptance != "" {
					proveReferenceSCIMManagedConnectionWithdrawalHTTPS(t, ctx, f, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource, server.OpenAPI().JSON(),
						extensions.scimManagedConnectionReconcileAcceptance == "membership-withdrawal")
				} else {
					proveReferenceSCIMManagedConnectionReconcileHTTPS(t, ctx, f, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource, server.OpenAPI().JSON(), extensions.scimManagedConnectionReconcileToolkit)
				}
			} else if extensions.scimManagedConnectionDelete {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedConnectionDeleteHTTPS(t, ctx, f, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource, server.OpenAPI().JSON(), extensions.scimFinalization)
			} else if extensions.scimManagedRotation {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedRotationHTTPS(t, ctx, f, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource, server.OpenAPI().JSON())
			} else if extensions.scimManagedMappingUpdate {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedMappingUpdateHTTPS(t, ctx, f, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource, server.OpenAPI().JSON())
			} else if extensions.scimManagedTokenRevokeCookie {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedTokenRevokeCookieHTTPS(t, ctx, f, selectedConfig, selected, client, network.URL, origin, cookies, csrf, *scimBulkSource, server.OpenAPI().JSON())
			} else if extensions.scimManagedTokenRevoke {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedTokenRevokeHTTPS(t, ctx, f, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource, server.OpenAPI().JSON())
			} else if extensions.scimManagedGroupBulk || extensions.scimManagedBulkUserDelete || extensions.scimManagedBulkUserCreate || extensions.scimManagedBulkUserReplace || extensions.scimManagedBulkUserPatch {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedGroupBulkTLS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedGroupsDelete {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedGroupsDeleteTLS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedGroupsPatch {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedGroupsPatchTLS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedGroupsReplace {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedGroupsReplaceTLS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedGroupsCreate {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedGroupsCreateTLS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedRootSearch {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedRootSearchTLS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedServiceProviderConfig {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedServiceProviderConfigTLS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource, server.OpenAPI().JSON())
			} else if extensions.scimManagedDiscovery {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedDiscoveryTLS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedGroupsSearch {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedGroupsSearchTLS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedGroupsRead {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedGroupsReadTLS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimBulkUserEmployment != nil {
				extensions.scimBulkUserEmployment.prove(t, ctx, f, selectedConfig, deps, config, workerConfigs, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimBulkUserAddresses != nil {
				extensions.scimBulkUserAddresses.prove(t, ctx, f, selectedConfig, deps, config, workerConfigs, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimBulk {
				proveReferenceSCIMBulkHTTPS(t, ctx, f, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
				if extensions.scimManagedRead {
					proveReferenceSCIMManagedReadHTTPS(t, ctx, f, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource, server.OpenAPI().JSON())
				}
				if extensions.scimManagedCreate {
					proveReferenceSCIMManagedCreateHTTPS(t, ctx, f, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource, server.OpenAPI().JSON())
				}
			} else if extensions.scimManagedCreate {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMManagedCreateHTTPS(t, ctx, f, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource, server.OpenAPI().JSON())
			} else if extensions.scimEmployment != nil {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				extensions.scimEmployment.prove(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimPhoneNumbers != nil {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				extensions.scimPhoneNumbers.prove(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedUsersDelete {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMUsersDeleteHTTPS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedUsersReplace {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				if extensions.scimManagedUsersDeactivation {
					proveReferenceSCIMUsersDeactivationHTTPS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource, scim.UserReplace)
				} else {
					proveReferenceSCIMUsersReplaceHTTPS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
				}
			} else if extensions.scimManagedUsersPatch {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				if extensions.scimManagedUsersDeactivation {
					proveReferenceSCIMUsersDeactivationHTTPS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource, scim.UserPatch)
				} else {
					proveReferenceSCIMUsersPatchHTTPS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
				}
			} else if extensions.scimManagedUsersSearch {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMUsersSearchHTTPS(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedUsersList {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMStandaloneUsersList(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedUsersGet {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMStandaloneUsersGet(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.scimManagedUsersCreate {
				createReferenceSCIMOrganization(t, ctx, selected, cookies, csrf, *scimBulkSource)
				proveReferenceSCIMStandaloneUsersCreate(t, ctx, selectedConfig, selected, client, network.URL, cookies, csrf, *scimBulkSource)
			} else if extensions.directorySync {
				bind := func(ctx context.Context, apply reference.DirectoryGroupApplyConfiguration) *reference.DirectoryGroupApplyService {
					return bindReferenceDirectoryGroupGraph(t, ctx, selectedConfig, deps, workerConfigs, apply)
				}
				bindUser := func(ctx context.Context, apply reference.DirectoryUserApplyConfiguration) *reference.DirectoryUserApplyService {
					return bindReferenceDirectoryUserGraph(t, ctx, selectedConfig, deps, workerConfigs, apply)
				}
				var userPreview referenceDirectoryUserPreviewBinding
				if extensions.directoryUserPreview {
					userPreview = prepareReferenceDirectoryUserPreviewBinding(t, ctx, selectedConfig, deps, workerConfigs)
				}
				if extensions.directoryGroupPreview {
					f.directoryGroupPreview = prepareReferenceDirectoryGroupPreviewBinding(t, ctx, selectedConfig, deps, workerConfigs)
				}
				var roleJourney referenceDirectoryRoleJourney
				if extensions.directoryGroupRoleApply {
					roleJourney = func(owner organizationTestHuman, generation referenceDirectoryProjection, predecessor [32]byte, status func() referenceDirectoryProjection) [32]byte {
						member := registerReferenceOrganizationHuman(t, ctx, client, network.URL, origin, selected, workers, messages)
						if t.Name() == referenceOrganizationDirectoryPrivacyExportTest {
							return proveReferenceOrganizationDirectoryPrivacyExport(t, ctx, f, selectedConfig, deps, workerConfigs, selected, owner, member, *directoryGroupSource, generation, predecessor, origin)
						}
						return proveReferenceDirectoryGroupRoleJourney(t, ctx, f, config, selectedConfig, deps, workerConfigs, selected, owner, member, *directoryGroupSource, generation, predecessor, status)
					}
				}
				var mixedJourney referenceDirectoryMixedJourney
				var sourcePass *referenceDirectorySourcePassScenario
				if extensions.directorySourcePassAdvance {
					sourcePass = &referenceDirectorySourcePassScenario{
						Rebind: func(ctx context.Context, apply reference.DirectoryMixedApplyConfiguration) *reference.DirectoryMixedApplyService {
							return bindReferenceDirectorySourcePassGraph(t, ctx, selectedConfig, deps, workerConfigs, config, apply, func(handler http.Handler) {
								organizationHandler.Store(&handler)
							}, false, true)
						},
						Journey: func(owner organizationTestHuman, binding referenceDirectorySourcePassBinding) {
							member := registerReferenceOrganizationHuman(t, ctx, client, network.URL, origin, selected, workers, messages)
							// These are the installed provider's mapping coordinates,
							// not a generation or admission. Browser Start follows setup.
							mapping := referenceDirectoryProjection{ProviderID: referenceDirectoryProvider, MappingVersion: 2}
							proveReferenceDirectoryMixedJourney(t, ctx, f, selectedConfig, deps, workerConfigs, selected, owner, member, *directoryGroupSource,
								mapping, [32]byte{}, nil, referenceDirectoryMixedExplicit, binding)
						},
					}
				}
				if extensions.directoryMixedApply {
					mixedJourney = func(owner organizationTestHuman, generation referenceDirectoryProjection, predecessor [32]byte, status func() referenceDirectoryProjection) [32]byte {
						member := registerReferenceOrganizationHuman(t, ctx, client, network.URL, origin, selected, workers, messages)
						return proveReferenceDirectoryMixedJourney(t, ctx, f, selectedConfig, deps, workerConfigs, selected, owner, member, *directoryGroupSource, generation, predecessor, status, extensions.directoryMixedRecovery)
					}
				}
				proveReferenceDirectorySyncHTTPS(t, ctx, f, selected, client, network.URL, origin, cookies, csrf, extensions.directorySyncStandalone,
					selectedConfig.OTP.Coordinator, directoryGroupSource, directoryUserSource, bind, bindUser, roleJourney, mixedJourney, extensions.directoryMixedRecovery, sourcePass, userPreview)
				if extensions.directoryGroupApply {
					sessions, err := selected.Sessions()
					if err != nil {
						t.Fatal(err)
					}
					owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
					var retainedPass func(reference.StoreConfiguration, referenceDirectorySourcePassRetainedWithdrawalFixture)
					if extensions.directorySourcePassRetainedWithdrawal {
						retainedPass = func(c reference.StoreConfiguration, fixture referenceDirectorySourcePassRetainedWithdrawalFixture) {
							proveReferenceDirectoryRetainedSourcePassHTTPS(t, ctx, f, c, deps, workerConfigs, config,
								client, network.URL, origin, owner, csrf, fixture, func(handler http.Handler) {
									organizationHandler.Store(&handler)
								})
						}
					}
					proveReferenceMemberInventoryInstallation(t, ctx, f, config, selectedConfig, deps, workerConfigs, selected, owner,
						extensions.directoryDiscoveredGroupWithdrawal, extensions.directoryPagedGroupWithdrawal, retainedPass)
				}
				if extensions.directoryGroupRoleApply && t.Name() != referenceOrganizationDirectoryPrivacyExportTest {
					sessions, err := selected.Sessions()
					if err != nil {
						t.Fatal(err)
					}
					owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
					proveReferenceDirectoryRoleSourceInstallation(t, ctx, f, config, selectedConfig, deps, workerConfigs, selected, owner, extensions.directoryDiscoveredRoleWithdrawal, extensions.directoryPagedRoleWithdrawal)
				}
				if extensions.directoryGroupTargetedPreview {
					proveReferenceDirectoryGroupTargetedPreview(t, ctx, f, *directoryGroupSource, selectedConfig, deps, client, network.URL, origin, cookies, csrf, f.directoryGroupPreview)
				}
			} else if extensions.organizationRoleDirectory {
				proveReferenceOrganizationRoleDirectory(t, ctx, selected, workers, client, network.URL, origin, messages, cookies, csrf)
			} else if extensions.organizationRoles {
				proveReferenceOrganizationRoles(t, ctx, f, selectedConfig, deps, selected, workers, workerConfigs, client, network.URL, origin, messages, cookies, csrf, fresh)
			} else if extensions.organizationTeamCRUD {
				proveReferenceOrganizationTeamCRUD(t, ctx, f, selectedConfig, deps, selected, workers, workerConfigs, client, network.URL, origin, messages, cookies, csrf, fresh, extensions.organizationTeamMutationsToolkit)
			} else if extensions.organizationActiveTeam {
				proveReferenceOrganizationActiveTeam(t, ctx, f, selectedConfig, deps, selected, workerConfigs, config, client, network.URL, origin, cookies, csrf, fresh, extensions.organizationActiveTeamToolkit)
			} else if extensions.organizationRecipientDetailHTTP {
				proveReferenceOrganizationRecipientInvitationDetailHTTP(t, ctx, selected, workers, client, network.URL, origin, messages, cookies, csrf)
			} else if extensions.organizationInvitationStatuses {
				proveReferenceOrganizationInvitationStatuses(t, ctx, selected, workers, client, network.URL, origin, messages, cookies, csrf)
			} else if extensions.organizationMemberSearch {
				proveReferenceOrganizationMemberSearch(t, ctx, selected, workers, client, network.URL, origin, messages, cookies, csrf)
			} else if extensions.organizationMemberDirectory {
				proveReferenceOrganizationMemberDirectory(t, ctx, selected, workers, client, network.URL, origin, messages, cookies, csrf)
			} else if extensions.organizationCreateToolkit {
				proveReferenceOrganizationCreateToolkit(t, ctx, selected, workers, client, network.URL, origin, messages, cookies, csrf)
			} else if extensions.organizationTeamRoster {
				proveReferenceOrganizationTeamRoster(t, ctx, selected, workers, client, network.URL, origin, messages, cookies, csrf)
			} else if extensions.organizationTeamDirectory {
				proveReferenceOrganizationTeamDirectory(t, ctx, selected, workers, client, network.URL, origin, messages, cookies, csrf)
			} else if extensions.organizationMyTeamDirectory {
				proveReferenceOrganizationMyTeamDirectory(t, ctx, selected, workers, client, network.URL, origin, messages, cookies, csrf)
			} else if extensions.organizationTeams {
				proveReferenceOrganizationTeams(t, ctx, f, selectedConfig, deps, selected, workers, workerConfigs, client, network.URL, origin, messages, cookies, csrf, fresh)
			} else if extensions.organizationDeletion && !extensions.organizationMFAOwner {
				proveReferenceOrganizationDeletion(t, ctx, f, selectedConfig, deps, selected, workers, workerConfigs, client, network.URL, origin, messages, cookies, csrf)
			} else if fixture := extensions.organizationArchiveKeys; fixture != nil {
				fixture.prove(t, ctx, f, selectedConfig, deps, selected, workers, workerConfigs, client, network.URL, origin, messages, cookies, csrf)
			} else if extensions.organizationLifecycle {
				proveReferenceOrganizationLifecycle(t, ctx, f, selectedConfig, deps, selected, workers, workerConfigs, client, network.URL, origin, messages, cookies, csrf, fresh)
			} else if extensions.organizationExpiry {
				proveReferenceOrganizationExpiry(t, ctx, f, selectedConfig, deps, selected, workers, workerConfigs, client, network.URL, origin, messages, cookies, csrf, fresh)
			} else if extensions.organizationTransfer {
				proveReferenceOrganizationTransfer(t, ctx, f, selectedConfig, deps, selected, workers, workerConfigs, client, network.URL, origin, messages, cookies, csrf, fresh)
			} else if t.Name() == referenceOrganizationPrivacyExportTest {
				proveReferenceOrganizationPrivacyExport(t, ctx, f, selectedConfig, selected, workers, client, network.URL, origin, messages, cookies, csrf)
			} else {
				proveReferenceOrganizationHTTPS(t, ctx, f, selectedConfig, deps, selected, workers, workerConfigs, client, network.URL, origin, messages, cookies, csrf)
			}
		}
	}
	// A deletion graph composes API keys only for its consumer; it runs the
	// deletion journey instead of the API-key proofs.
	if extensions.apiKey && !extensions.organizationDeletion {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, _ string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			if proof := extensions.apiKeyLegacyAdministrator; proof != nil {
				proof.prove(t, ctx, f, c, deps, workerConfigs, config, features, workers, client, origin, user, messages)
				return
			}
			if fixture := extensions.apiKeyNarrowing; fixture != nil {
				fixture.prove(t, ctx, f, c, deps, workerConfigs, origin, user)
				return
			}
			if extensions.apiKeyQuotaCacheReduction {
				proveReferenceAPIKeyCachedQuotaReduction(t, ctx, f, c, deps, workerConfigs, config, origin, user)
				return
			}
			if extensions.apiKeyQuotaReduction {
				proveReferenceAPIKeyQuotaReduction(t, ctx, f, c, deps, workerConfigs, config, origin, user)
				return
			}
			if extensions.apiKeyRetainedManagement {
				proveReferenceAPIKeyRetainedManagement(t, ctx, f, c, deps, workerConfigs, config, origin, user)
				return
			}
			if extensions.apiKeyRetainedRetire {
				proveReferenceAPIKeyRetainedRetire(t, ctx, f, c, deps, workerConfigs, config, origin, user)
				return
			}
			if extensions.apiKeyAdministrativeRevocation {
				proveReferenceAPIKeyAdministrativeRevocation(t, ctx, f, c, deps, workerConfigs, config, features, workers, client, origin, user, messages, apiKeyAdministrativeRevocationPolicy)
				return
			}
			if extensions.apiKeyAdministratorMetadata {
				proveReferenceAPIKeyAdministratorMetadata(t, ctx, f, c, deps, workerConfigs, config, features, workers, client, origin, user, messages, apiKeyAdministratorPolicy)
				return
			}
			if extensions.apiKeyVerifyHTTPS {
				proveReferenceAPIKeyVerifyHTTPS(t, ctx, f, c, deps, workerConfigs, config, origin, user)
				return
			}
			if extensions.apiKeyValkeyProjection {
				proveReferenceAPIKeyValkeyConsumer(t, ctx, f, c, deps, workerConfigs, origin, user, selectReferenceAPIKeyValkeyProjection)
				return
			}
			if extensions.apiKeyValkeyRetained {
				proveReferenceAPIKeyValkeyRetained(t, ctx, f, c, deps, workerConfigs, origin, user)
				return
			}
			if extensions.apiKeyRequestAuthentication {
				proveReferenceAPIKeyRequestAuthenticationHTTP(t, ctx, f, c, deps, workerConfigs, origin, user)
				return
			}
			if extensions.apiKeyCreationMetadata {
				proveReferenceAPIKeyCreationMetadata(t, ctx, f, c, deps, workerConfigs, config, origin, user)
				return
			}
			if extensions.apiKeyUsage {
				proveReferenceAPIKeyUsage(t, ctx, f, c, deps, workerConfigs, origin, user)
				return
			}
			proveReferenceAPIKey(t, ctx, f, c, deps, workerConfigs, config, server, client, origin, user, cookies, extensions.apiKeyUpgrade, extensions.apiKeyLegacy, extensions.apiKeyLegacyNoExpiry, extensions.apiKeyMetadata, extensions.apiKeyUpdate, extensions.oauthUserAPIKeyExchange, extensions.oauthLegacyUserAPIKeyExchange, extensions.oauthOrganizationAPIKeyExchangeUpgrade, extensions.oauthUserAPIKeyExchangeJWT)
		}
	}
	if refreshFixture != nil {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			if fixture := extensions.socialDiscordRefresh; fixture != nil {
				proveNativeStoredDiscordRefresh(t, ctx, c, deps, origin, fixture, user, cookies, csrf, fresh)
				return
			}
			if extensions.socialProviderUnlinkRemote != "" {
				proveReferenceProviderRefresh(t, ctx, c, deps, features, refreshFixture, user, cookies, csrf, fresh, nil, func() {
					proveReferenceSocialUnlinkHTTPS(t, ctx, client, network.URL, origin, fresh, readSession, func() {
						proveReferenceProviderUnlinkDispatch(t, ctx, deps, features, refreshFixture, user)
					})
				})
				return
			}
			if extensions.socialProviderAccessToken {
				proveReferenceProviderRefresh(t, ctx, c, deps, features, refreshFixture, user, cookies, csrf, fresh,
					&referenceProviderRefreshEndpoint{accessOnly: true})
				return
			}
			if extensions.socialProviderAccessTokenHTTPS {
				proveReferenceProviderRefresh(t, ctx, c, deps, features, refreshFixture, user, cookies, csrf, fresh,
					&referenceProviderRefreshEndpoint{accessHTTPS: true, client: client, base: network.URL, origin: origin})
				return
			}
			if extensions.socialProviderRefreshHTTPS || extensions.socialProviderInfoHTTPS {
				endpoint := &referenceProviderRefreshEndpoint{client: client, base: network.URL, origin: origin,
					providerInfo: extensions.socialProviderInfoHTTPS, infoOnly: !extensions.socialProviderRefreshHTTPS}
				if extensions.socialProviderInfoHTTPS {
					endpoint.externalProviderInfo = selectExternalProviderInfoConsumer(t, network)
				}
				proveReferenceProviderRefresh(t, ctx, c, deps, features, refreshFixture, user, cookies, csrf, fresh, endpoint)
				return
			}
			proveReferenceProviderRefresh(t, ctx, c, deps, features, refreshFixture, user, cookies, csrf, fresh, nil)
		}
	}
	if extensions.socialOIDC {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			if fixture := extensions.socialOAuth2HTTP; fixture != nil {
				fixture.prove(t, ctx, client, network.URL, origin, user, cookies, csrf)
				return
			}
			if extensions.socialOIDCFormPostLinkHTTP {
				second := func() ([]*http.Cookie, string) {
					human := registerReferenceOrganizationHuman(t, ctx, client, network.URL, origin, features, workers, messages, "form-post-link-second")
					return human.cookies, human.csrf
				}
				proveReferenceSocialFormPostLinkHTTP(t, ctx, client, network.URL, origin, socialIssuer, c, deps, user, cookies, csrf, fresh, second)
				if extensions.socialOIDCFormPostMFA {
					enrollCookies, enrollCSRF := fresh()
					factor, secret, recoveryCodes := enrollReferenceOAuthMFATOTP(t, ctx, features, deps, c.DurableAdmission.Schema, client, network.URL, origin, user, enrollCookies, enrollCSRF)
					proveFormPostMFAHandoffHTTP(t, client, network.URL, origin, socialIssuer, factor, secret, recoveryCodes[0], deps)
					clear(secret)
				}
				return
			}
			if extensions.socialOIDCNativeFormPostLink {
				proveNativeSocialFormPostLink(t, ctx, c, deps, origin, socialIssuer, user, cookies, csrf, fresh)
				return
			}
			if witness := extensions.socialNativeWitness; witness != nil {
				witness(t, ctx, c, deps, origin, user, cookies, csrf)
				return
			}
			if extensions.socialOIDCLinkToken {
				second := func() ([]*http.Cookie, string) {
					human := registerReferenceOrganizationHuman(t, ctx, client, network.URL, origin, features, workers, messages, "link-token-second")
					return human.cookies, human.csrf
				}
				proveReferenceSocialLinkTokenHTTP(t, ctx, client, network.URL, origin, socialIssuer, user, cookies, csrf, fresh, second, deps, extensions.socialOIDCLinkTokenRefusals)
				return
			}
			if fixture := extensions.socialDiscord; fixture != nil {
				proveReferenceSocialDiscord(t, ctx, c, deps, origin, fixture, user, cookies, csrf)
				return
			}
			sessions, err := features.Sessions()
			if err != nil || len(cookies) != 1 {
				t.Fatal("original password session unavailable")
			}
			token, err := session.ParseToken(cookies[0].Value)
			if err != nil {
				t.Fatal("original password cookie is invalid")
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				t.Fatal("original password credential is invalid")
			}
			current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
			if err != nil || !current.Authenticated {
				t.Fatal("original password session did not authenticate")
			}
			original, err := current.Session.Bindings()
			if err != nil || (original.Remember.Choice() == session.PersistentSession) != extensions.socialOIDCPersistent || (cookies[0].MaxAge > 0) != extensions.socialOIDCPersistent {
				t.Fatal("original password session did not select the requested remember policy")
			}
			rememberQuery := `SELECT record->'Remember' FROM ` + pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize() + `.sessions WHERE tenant_id=$1 AND session_id=$2`
			var rememberBefore []byte
			if err := deps.PostgreSQL.Raw().QueryRow(ctx, rememberQuery, otpTenant, original.SessionID).Scan(&rememberBefore); err != nil {
				t.Fatal("read original stored remember policy")
			}
			accounts, err := kernel.NewRepository(deps.PostgreSQL, kernel.Config{MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			var rotate func()
			if extensions.socialOIDCRotateCounters {
				rotate = func() {
					rotateReferenceSocialCounters(t, ctx, &c, deps, workerConfigs, config, func(next http.Handler) { socialHandler.Store(&next) })
				}
			}
			awaitExpiry := func(_ string) { awaitReferenceSocialCallbackLease(t, ctx, deps, "identity.account.link-token") }
			if extensions.socialOIDCFailure == socialProviderDenialRollback {
				awaitExpiry = func(transaction string) {
					var pending, reserved, intact, audits int
					if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.oauth.callback' AND state='pending' AND result IS NULL),(SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose='identity.oauth.callback' AND state='reserved' AND uses=0),(SELECT count(*) FROM identity_social.transactions WHERE tenant_id=$1 AND transaction_id=$2 AND secrets_erased_at IS NULL AND pkce_ciphertext IS NOT NULL AND state_proof_ciphertext IS NOT NULL),(SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.oauth.handle_callback')`, otpTenant, transaction).Scan(&pending, &reserved, &intact, &audits); err != nil || pending != 1 || reserved != 1 || intact != 1 || audits != 0 {
						t.Fatalf("failed denial erasure custody: pending=%d reserved=%d intact=%d audits=%d error=%v", pending, reserved, intact, audits, err)
					}
					if _, err := deps.PostgreSQL.Raw().Exec(ctx, `DROP TRIGGER reject_test_denial ON identity_social.transactions`); err != nil {
						t.Fatal("restore controlled RP erasure storage", err)
					}
					awaitReferenceSocialCallbackLease(t, ctx, deps, "identity.oauth.callback")
				}
			}
			if extensions.socialOIDCFailure == socialAttachedProofExpiry {
				f.completionFault.armed.Store(true)
				awaitExpiry = func(_ string) { awaitReferenceSocialAttachmentExpiry(t, ctx, deps) }
			}
			if extensions.socialOIDCFailure == socialAttachedRPExpiry {
				f.completionFault.armed.Store(true)
				awaitExpiry = func(transaction string) {
					awaitReferenceSocialRPExpiry(t, ctx, deps, transaction)
					// Reconstruct the public native owner from the retained server
					// configuration, proving cold recovery without browser custody.
					n := c.SocialOAuth
					validation := c.Session.Native.Validation
					validation.Clock = c.Session.Native.Execution.Clock
					owner, err := oauthpg.NewLinkService(deps.PostgreSQL, oauthpg.LinkServiceConfig{
						Schema: n.Schema, ConfigurationID: n.ConfigurationID, PolicyID: n.PolicyID, Origin: n.Origin,
						Providers: n.Providers, CallbackAllowlist: n.CallbackAllowlist,
						Session:  sessionpg.SessionServiceConfig{Repository: c.Session.Native.Execution.Repository, Profile: c.PasswordSignin.Native.Profile, Validation: validation},
						CSRFKeys: c.Session.CSRFKeys, Coordinator: n.Coordinator, Counters: n.Counters,
						Capability: n.Issuer, CapabilityPreparation: c.PasswordSignup.Preparation,
						MaximumDuration: n.MaximumDuration, StateLifetime: n.StateLifetime,
						AuditRetentionPolicyVersion: c.Session.Native.Execution.AuditRetentionVersion,
						IntentKey:                   n.IntentKey, CurrentStateKeyVersion: n.CurrentStateKeyVersion, StateKeys: n.StateKeys,
						CurrentPKCEKeyVersion: n.CurrentPKCEKeyVersion, PKCECommitmentKeys: n.PKCECommitmentKeys,
						CurrentEnvelopeKey: n.CurrentEnvelopeKey, EnvelopeKeys: n.EnvelopeKeys,
					})
					if err != nil {
						t.Fatal("reconstruct native expired-RP maintenance owner", err)
					}
					maintenance, ok := any(owner).(interface {
						RecoverExpiredAttached(context.Context, identity.TenantID, int, string) (int, string, error)
					})
					if !ok {
						t.Fatal("expired attached RP has no native historical recovery route")
					}
					for sweep := range 2 {
						total, cursor := 0, ""
						// The journey starts two RPs: the issuer-mismatch control
						// and this callback. One-row pages need a final empty page.
						for range 3 {
							recovered, next, err := maintenance.RecoverExpiredAttached(ctx, otpTenant, 1, cursor)
							if err != nil || recovered < 0 || recovered > 1 || next != "" && next == cursor {
								t.Fatal("expired RP recovery lost bounded cursor progress", err)
							}
							total += recovered
							cursor = next
							if cursor == "" {
								break
							}
						}
						if cursor != "" || total != 1-sweep {
							t.Fatal("expired RP recovery did not settle once across complete sweeps", total)
						}
					}
				}
			}
			signinEnabled := extensions.socialOIDCHTTPSignin || extensions.socialOIDCHTTPSigninToken || extensions.socialOIDCHTTPPopup || extensions.oauthFirstPassword != nil || extensions.localePreferenceOAuthWrite != nil
			proveReferenceSocialOIDC(t, ctx, client, network.URL, origin, socialIssuer, user, cookies, csrf, fresh, readSession, extensions.socialOIDCPersistent, extensions.socialOIDCLinkOnly, accounts, rotate, extensions.socialOIDCCollision, extensions.socialOIDCFailure, awaitExpiry, extensions.socialOIDCConcurrent, signinEnabled)
			if fixture := extensions.oauthFirstPassword; fixture != nil {
				fixture.prove(t, ctx, liveStores{pool: f.pool, config: c}, features, deps, origin, socialIssuer, client, network.URL)
			}
			if fixture := extensions.localePreferenceOAuthWrite; fixture != nil {
				fixture.prove(t, ctx, features, origin, socialIssuer, client, network.URL, user, cookies, csrf)
			}
			if proxyPreview != nil {
				if consumer := extensions.oauthProxyPreviewConsumer; consumer != nil {
					consumer(t, ctx, proxyPreview, c, features, network, origin, user)
				} else {
					proxyPreview.toolkit = true
					proxyPreview.prove(t, ctx, c, features, client, network.URL, origin, user)
				}
			}
			if extensions.socialOIDCNativeSignin {
				proveNativeSocialSignin(t, ctx, c, deps, origin, "complete", &nativeSigninCompletionFixture{provider: socialIssuer, user: user, mode: extensions.socialOIDCNativeMode})
			}
			if extensions.socialOIDCHTTPSigninToken && extensions.socialOIDCSigninTokenMFA {
				// The user genuinely enrolls TOTP over HTTPS first; the OAuth MFA
				// signin then completes with that factor.
				// Earlier social proofs rotate the original session; enroll with a
				// freshly signed-in one.
				enrollCookies, enrollCSRF := fresh()
				factor, secret, recoveryCodes := enrollReferenceOAuthMFATOTP(t, ctx, features, deps, c.DurableAdmission.Schema, client, network.URL, origin, user, enrollCookies, enrollCSRF)
				proveReferenceSocialSigninTokenMFAHTTP(t, ctx, client, network.URL, origin, socialIssuer, user, c, deps, server, factor, secret, recoveryCodes)
				clear(secret)
			} else if extensions.socialOIDCHTTPSigninToken {
				proveReferenceSocialSigninTokenHTTP(t, ctx, client, network.URL, origin, socialIssuer, user, deps, extensions.socialOIDCSigninTokenAccountRefusals)
			}
			// With OAuth MFA the popup user is enrolled; its MFA delivery is
			// proven with the signin-token MFA journey instead.
			if extensions.socialOIDCHTTPPopup && !extensions.socialOIDCSigninTokenMFA {
				proveReferenceSocialPopupHTTP(t, ctx, client, network.URL, origin, socialIssuer, user, deps, extensions.socialOIDCPopupRefusals)
			}
			if extensions.socialOIDCHTTPSignin {
				if witness := extensions.organizationOAuthReadHTTP; witness != nil {
					proveReferenceSocialSigninHTTPWithWitness(t, ctx, client, network.URL, origin, socialIssuer, user, extensions.socialOIDCHTTPRemember,
						extensions.socialOIDCHTTPDenial, func(browser *http.Client, cookie *http.Cookie) func() {
							return witness.prove(t, ctx, liveStores{pool: f.pool, config: c}, browser, network.URL, cookie, user)
						})
				} else {
					if p := f.methodLastLogin; p != nil {
						p.start(t, ctx, f, string(user))
					}
					proveReferenceSocialSigninHTTP(t, ctx, client, network.URL, origin, socialIssuer, user, extensions.socialOIDCHTTPRemember, extensions.socialOIDCHTTPDenial)
					if p := f.methodLastLogin; p != nil && extensions.socialOIDCHTTPDenial {
						p.unchanged(t, ctx, f)
						p.proved = true
					} else if p != nil {
						p.recorded(t, ctx, f)
					}
				}
			}
			if extensions.socialOIDCLogout {
				proveReferenceSocialLogoutHTTP(t, ctx, client, network.URL, origin, socialIssuer, func() bool { return server.Readiness(ctx).Ready })
			}
			if (extensions.socialOIDCFailure == socialAttachedProofExpiry || extensions.socialOIDCFailure == socialAttachedRPExpiry) && !f.completionFault.hit.Load() {
				t.Fatal("callback never lost its actual attachment COMMIT acknowledgement")
			}
			var rememberAfter []byte
			if err := deps.PostgreSQL.Raw().QueryRow(ctx, rememberQuery, otpTenant, original.SessionID).Scan(&rememberAfter); err != nil || !bytes.Equal(rememberBefore, rememberAfter) {
				t.Fatal("callback replaced the original stored remember policy")
			}
			proveReferenceSocialLinkAudits(t, ctx, deps, extensions.socialOIDCCollision, extensions.socialOIDCFailure)
			if extensions.socialOIDCFailure != 0 {
				if socialRollbackClock != nil && !socialRollbackClock.expired.Load() {
					t.Fatal("rollback scenario never expired original execution authority")
				}
				proveReferenceSocialFailureStorage(t, ctx, deps, extensions.socialOIDCFailure)
				return
			}
			if extensions.socialOIDCRotateCounters {
				proveReferenceSocialCounterAliases(t, ctx, deps, c.SocialOAuth)
			}
			// Observe committed storage only after the public journey. No account,
			// session, token or authority row is seeded to make that journey pass.
			var vaults, erased int
			if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_social.token_sets v JOIN identity.accounts a ON (a.tenant_id,a.user_id,a.account_id)=(v.tenant_id,v.user_id,v.account_id) WHERE v.tenant_id=$1 AND v.user_id=$2 AND a.linked AND a.version=v.account_version AND a.social_link_version=v.social_link_version AND v.requested_scopes=ARRAY['openid','profile'] AND v.granted_scopes=ARRAY['openid','profile'] AND octet_length(v.token_ciphertext)>0 AND v.origin_operation='identity.account.link-token'`, otpTenant, string(user)).Scan(&vaults); err != nil || vaults != 1 {
				t.Fatal("public linking did not retain its actual encrypted provider tokens atomically")
			}
			wantErased := 1
			if extensions.socialOIDCCollision {
				wantErased = 2
			}
			if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_social.transactions WHERE tenant_id=$1 AND user_id=$2 AND version=2 AND secrets_erased_at IS NOT NULL AND pkce_ciphertext IS NULL AND state_proof_ciphertext IS NULL`, otpTenant, string(user)).Scan(&erased); err != nil || erased != wantErased {
				t.Fatal("committed linking retained exchange-secret custody")
			}
			if extensions.socialOIDCUnlink != "" {
				proveReferenceNativeUnlink(t, ctx, deps, features, user, fresh, readSession, extensions.socialOIDCUnlink, f.completionFault)
				if consumer := extensions.socialOIDCUnlinkConsumer; consumer != nil {
					consumer(t, ctx, c, deps, workerConfigs, features, user)
				} else if extensions.socialOIDCUnlink == "success" {
					proveReferenceSocialSigninHTTP(t, ctx, client, network.URL, origin, socialIssuer, user, false, false, true)
				}
			}
			if extensions.linkedAccountList {
				current, _ := fresh()
				proveReferenceLinkedAccountList(t, ctx, client, network.URL, current, accounts, user)
				assertExternalPasswordSessionConsumer(t, ctx, network, "IDENTITYTEST_REFERENCE_ACCOUNT_LIST_BINARY",
					"^TestReferenceAccountListLoopback$", "IDENTITYTEST_REFERENCE_ACCOUNT_LIST_STDIN=1", "identitytest linked account inventory verified")
			}
			if extensions.socialOIDCUnlinkHTTPS {
				proveReferenceSocialUnlinkHTTPS(t, ctx, client, network.URL, origin, fresh, readSession)
			}
		}
	}
	if extensions.organizationKey {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			if fixture := extensions.apiKeyUserDeletion; fixture != nil {
				fixture.originalFeatures, fixture.originalConfig, fixture.cookies, fixture.csrf = features, c, cookies, csrf
			}
			if extensions.organizationAPIKeyValkeyProjection {
				proveReferenceOrganizationAPIKeyValkeyConsumer(t, ctx, f, c, deps, features, workers, workerConfigs, config, client, network.URL, origin, messages, user)
				return
			}
			if extensions.organizationAPIKeyValkeyRetained {
				proveReferenceOrganizationAPIKeyValkeyRetained(t, ctx, f, c, deps, workerConfigs, origin, user)
				return
			}
			if extensions.oauthOrganizationAPIKeyExchange {
				proveReferenceOAuthOrganizationAPIKeyExchange(t, ctx, f, c, deps, features, workers, workerConfigs, config, client, network.URL, origin, messages, user, extensions.oauthOrganizationAPIKeyExchangeJWT)
				return
			}
			proveReferenceOrganizationKey(t, ctx, f, c, deps, features, workers, workerConfigs, config, client, network.URL, origin, messages, user, extensions.organizationKeyUpgrade, extensions.organizationKeyMetadata, extensions.organizationKeyUpdate, extensions.organizationKeyCreationMetadata, extensions.apiKeyUserDeletion)
		}
	}
	passkeyAuditExport := extensions.passkeyTOTP && extensions.auditExportHTTPS
	var passkeyAuditExportProved bool
	if extensions.passkey {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			selected, selectedConfig := features, c
			if passkeyUpgrade != nil {
				if owner, err := features.Passkeys(); err == nil || owner != nil {
					t.Fatal("baseline enabled unselected passkey")
				}
				selected = upgradeReferencePasskey(t, ctx, stores, *passkeyUpgrade, deps, workerConfigs, modules)
				selectedConfig = *passkeyUpgrade
			}
			var sessionHandler http.Handler
			var passkeyDocument []byte
			if extensions.passkeySessionHTTP {
				selectedServer, err := reference.NewServer(config, deps, selected)
				if err != nil {
					t.Fatal("selected passkey session HTTP server", err)
				}
				sessionHandler = selectedServer.Handler()
				passkeyDocument = selectedServer.OpenAPI().JSON()
				if extensions.passkeySignup {
					proveReferencePasskeySignupReadiness(t, ctx, selectedServer, deps.PostgreSQL)
				}
			}
			if journey := extensions.passkeySigninCaptcha; journey != nil {
				journey.prove(t, ctx, f, selected, selectedConfig, client, network.URL, origin, user, cookies, csrf, extensions.passkeyDiscovery, sessionHandler, passkeyDocument)
			} else if extensions.passkeyTOTP {
				var whileAuthenticated func(*http.Client, *http.Cookie, string)
				if passkeyAuditExport {
					whileAuthenticated = func(browser *http.Client, cookie *http.Cookie, proof string) {
						proveReferenceAuditInvestigationForCookie(t, ctx, f, selected, auditGetPolicy, auditSearchPolicy, browser, network.URL, origin,
							user, cookie, proof, false, true, true, referenceSessionSameSite(t, selectedConfig))
						passkeyAuditExportProved = true
					}
				}
				proveReferencePasskeyTOTPFromEnrollment(t, ctx, f, selected, selectedConfig, client, network.URL, origin, user, cookies, csrf, extensions.passkeyDiscovery, sessionHandler, passkeyDocument, whileAuthenticated)
			} else if extensions.passkeyHTTP {
				var consumer, renameConsumer, removalConsumer, loginConsumer string
				if extensions.passkeyInventoryToolkit {
					consumer = os.Getenv("IDENTITYTEST_REFERENCE_PASSKEY_LIST_BINARY")
				}
				if extensions.passkeyRenameToolkit {
					renameConsumer = os.Getenv("IDENTITYTEST_REFERENCE_PASSKEY_RENAME_BINARY")
				}
				if extensions.passkeyRemovalToolkit {
					removalConsumer = os.Getenv("IDENTITYTEST_REFERENCE_PASSKEY_DELETE_BINARY")
				}
				if extensions.passkeyLoginToolkit {
					loginConsumer = os.Getenv(referencePasskeyLoginToolkitBinary)
				}
				proveReferencePasskeyHTTP(t, ctx, f, selected, selectedConfig, user, cookies, csrf, extensions.passkeyDiscovery, sessionHandler, passkeyDocument, consumer, renameConsumer, removalConsumer, loginConsumer, extensions.passkeySessionRefreshPersistent)
			} else if fixture := extensions.localePasskeyWrite; fixture != nil {
				fixture.provePasswordNotSelected(t, ctx, selected, user, client, network.URL, cookies, csrf)
				proveReferencePasskeyWithSessionWitness(t, ctx, selected, selectedConfig, user, cookies, csrf, "synthetic-registration-password",
					extensions.passkeyDiscovery, sessionHandler, func(credential session.Credential, wire, proof string) func() {
						cookie, err := selectedConfig.Session.Native.Cookie.DeletionAttributes()
						if err != nil || credential.Kind() != session.CredentialCookie {
							t.Fatal("locale preference writes require the original passkey cookie", err)
						}
						cookie.Value = wire
						return fixture.prove(t, ctx, selected, user, client, network.URL, origin, []*http.Cookie{&cookie}, proof)
					})
			} else if fixture := extensions.localePreferenceReadOnly; fixture != nil {
				fixture.prepare(t, ctx, selected, user, cookies, csrf)
				proveReferencePasskeyWithSessionWitness(t, ctx, selected, selectedConfig, user, cookies, csrf, "synthetic-registration-password",
					extensions.passkeyDiscovery, sessionHandler, func(credential session.Credential, wire, _ string) func() {
						cookie, err := selectedConfig.Session.Native.Cookie.DeletionAttributes()
						if err != nil || credential.Kind() != session.CredentialCookie {
							t.Fatal("locale GET requires the original passkey cookie", err)
						}
						cookie.Value = wire
						return fixture.prove(t, ctx, client, network.URL, []*http.Cookie{&cookie})
					})
			} else if witness := extensions.organizationPasskeyReadHTTP; witness != nil {
				proveReferencePasskeyWithSessionWitness(t, ctx, selected, selectedConfig, user, cookies, csrf, "synthetic-registration-password",
					extensions.passkeyDiscovery, sessionHandler, func(credential session.Credential, wire, _ string) func() {
						return witness.prove(t, ctx, liveStores{pool: f.pool, config: selectedConfig}, client, network.URL, credential, wire, user)
					})
			} else if witness := extensions.organizationPasskeyRead; witness != nil {
				proveReferencePasskeyWithSessionWitness(t, ctx, selected, selectedConfig, user, cookies, csrf, "synthetic-registration-password",
					extensions.passkeyDiscovery, sessionHandler, func(credential session.Credential, _, _ string) func() {
						return witness(ctx, f, selectedConfig, credential, user)
					})
			} else {
				proveReferencePasskey(t, ctx, selected, selectedConfig, user, cookies, csrf, extensions.passkeyDiscovery, sessionHandler)
			}
			if extensions.passkeySignup {
				if extensions.passkeySignupHTTP {
					proveReferencePasskeySignupHTTP(t, ctx, selected, selectedConfig, sessionHandler, passkeyDocument, deps.PostgreSQL)
				} else {
					proveReferencePasskeySignup(t, ctx, selected, selectedConfig, deps.PostgreSQL)
				}
			}
		}
	}
	if extensions.phoneEnrollment {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			if fixture := extensions.localePreferenceReadOnly; fixture != nil {
				fixture.prepare(t, ctx, features, user, cookies, csrf)
			}
			if fixture := extensions.localePreferenceOTPWrite; fixture != nil {
				fixture.provePasswordNotSelected(t, ctx, features, user, client, network.URL, cookies)
			}
			var afterVerified func()
			if extensions.phonePassword && extensions.phoneTrustedDeviceIssuance == nil && extensions.phoneRemoval == "" && !extensions.phoneChange {
				afterVerified = func() {
					if binary := extensions.phonePasswordToolkit; binary != "" {
						policy, err := c.Session.Native.Cookie.DeletionAttributes()
						if err != nil {
							t.Fatal("phone/password toolkit requires the selected native session cookie policy")
						}
						proveReferencePhonePasswordToolkit(t, ctx, binary, network, c.PasswordSignin.PreAuth.CallbackURL, policy, user)
						return
					}
					if fixture := extensions.securityKeyAssertion; fixture != nil && fixture.phone {
						// Enrollment needs the account's current single-factor session.
						current, currentCSRF := fresh()
						fixture.provePhone(t, ctx, f, features, workers, messages, client, network.URL, origin, c.PasswordSignin.PreAuth.CallbackURL, user, current, currentCSRF, readSession)
						return
					}
					if extensions.oauthConfidentialOIDCLogoutPhone {
						// Phone verification advanced the original email
						// session's epoch, so the email profile signs in afresh.
						emailCookies, emailCSRF := fresh()
						proveReferenceOIDCPhoneLogout(t, ctx, c, oidcLogout, features, client, network.URL, origin, user, emailCookies, emailCSRF, readSession, oidcManager)
						return
					}
					if fixture := extensions.identifierLastLogin; fixture != nil && (!fixture.totp || fixture.fallback) && extensions.phoneSigninCaptcha == nil {
						fixture.provePhone(t, ctx, f, client, network.URL, origin, c.PasswordSignin.PreAuth.CallbackURL, user)
						return
					}
					if captcha := extensions.phoneSigninCaptcha; captcha != nil {
						assertReferencePhoneSigninCaptchaWire(t, server)
						captcha.prove(t, ctx, f, features, client, network.URL, origin, c.PasswordSignin.PreAuth.CallbackURL, user, readSession)
						return
					}
					proveReferencePhonePasswordHTTPS(t, ctx, f, features, client, network.URL, origin, c.PasswordSignin.PreAuth.CallbackURL, *c.HTTPPreAuth.Device, user, readSession)
				}
			}
			if extensions.phoneOTP != "" && extensions.phoneRemoval == "" {
				prior := afterVerified
				afterVerified = func() {
					if prior != nil {
						prior()
					}
					if journey := extensions.phoneOTPCaptcha; journey != nil {
						journey.prove(t, ctx, f, workers, messages, client, network.URL, origin, user)
						return
					}
					remember := extensions.phoneOTP == "persistent"
					if fixture := extensions.phoneOTPSendLocalization; fixture != nil {
						fixture.prove(t, ctx, f, client, network.URL, origin, server.OpenAPI().JSON())
						return
					}
					if binary := extensions.phoneOTPToolkit; binary != "" {
						policy, err := c.Session.Native.Cookie.DeletionAttributes()
						if err != nil {
							t.Fatal("phone OTP toolkit requires the native session cookie policy")
						}
						proveReferencePhoneOTPToolkit(t, ctx, binary, network, f, workers, messages, policy, user, remember)
						return
					}
					var afterSignin func([]*http.Cookie, string, string)
					if fixture := extensions.localePreferenceReadOnly; fixture != nil {
						afterSignin = func(cookies []*http.Cookie, proof, _ string) {
							fixture.provePhoneAndLogout(t, ctx, client, network.URL, origin, cookies, proof)
						}
					} else if fixture := extensions.localePreferenceOTPWrite; fixture != nil {
						afterSignin = func(cookies []*http.Cookie, proof, _ string) {
							fixture.prove(t, ctx, features, user, client, network.URL, origin, cookies, proof)
						}
					} else if extensions.phoneOTPRefreshCheck {
						afterSignin = func(cookies []*http.Cookie, csrf, sessionID string) {
							proveReferencePhoneOTPRefresh(t, ctx, features, client, network.URL, origin, c.HTTPSession.Refresh.CSRFCookie, cookies, csrf, sessionID, remember, extensions.phoneOTPSessionRefresh)
						}
					} else if fixture := extensions.organizationOTPRead; fixture != nil {
						afterSignin = func(cookies []*http.Cookie, proof, _ string) {
							fixture.prove(t, ctx, liveStores{pool: f.pool, config: c}, features, cookies, proof, user)
						}
					}
					if fixture := extensions.phoneOTPSigninLocalization; fixture != nil {
						fixture.document = server.OpenAPI().JSON()
					}
					proveReferencePhoneOTPHTTPS(t, ctx, f, workers, messages, client, network.URL, origin, user, readSession, remember, afterSignin, extensions.phoneOTPSigninLocalization, extensions.phoneOTPLateIneligible)
				}
			}
			// The phone journey takes the bare session credential; with the
			// logout issuer the email sign-in also set the readable synchronizer.
			phoneCookies := referenceSessionCookies(cookies)
			f.config = c
			proveReferencePhoneHTTPS(t, ctx, f, features, workers, messages, client, network.URL, origin, server, user, phoneCookies, csrf, fresh, readSession, afterVerified, extensions.phoneVerificationLocale, c.HTTPPhoneRemoval != nil, c.HTTPPhonePasswordReset != nil)
			if fixture := extensions.contactPrivacyExport; fixture != nil {
				fixture.prove(t, ctx, f, features, c, user, fresh)
			}
			if fixture := extensions.phoneHistoryPrivacyExport; fixture != nil {
				fixture.prove(t, ctx, f, features, c, user, fresh)
			}
			if fixture := extensions.emailGenericDeliveryExport; fixture != nil {
				fixture.prove(t, ctx, f, features, c, workers, messages, client, network.URL, origin, user, fresh)
			}
			if fixture := extensions.mfaOTPEnrollmentLocale; fixture != nil && fixture.sms {
				fixture.proveVerifiedPhone(t, ctx, f, features, workers, client, network.URL, origin, user, fresh, messages)
			}
			if extensions.phoneTOTP || extensions.phoneOTPTOTP {
				// Phone verification correctly invalidates its initiating session.
				// Obtain a real new email/password session before TOTP enrollment;
				// never revive the original session or seed factor authority.
				signedIn, currentCSRF := fresh()
				currentCookies := referenceSessionCookies(signedIn)
				token, err := session.ParseToken(currentCookies[0].Value)
				if err != nil {
					t.Fatal(err)
				}
				credential, err := session.NewCredential(session.CredentialCookie, token)
				if err != nil {
					t.Fatal(err)
				}
				sessions, err := features.Sessions()
				if err != nil {
					t.Fatal(err)
				}
				current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
				if err != nil || !current.Authenticated {
					t.Fatal("real phone TOTP enrollment session unavailable", err)
				}
				bindings, err := current.Session.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				enrollment, issuePasswordDevice := f, false
				if fixture := extensions.trustedDeviceUse; fixture != nil && fixture.phone {
					// This profile needs the genuine existing password/TOTP device
					// before the phone-use hook, not another fresh phone factor use.
					enrollment.phoneTOTP, issuePasswordDevice = false, true
				}
				if extensions.phoneOTPTOTP {
					enrollment.afterTOTPEnrollment = func(factor mfa.FactorID, secret []byte) {
						proveReferencePhoneOTPTOTPHTTPS(t, ctx, f, c, features, workers, messages, client, network.URL, origin, user, readSession, factor, secret)
					}
				}
				proveReferenceMFAEnrollment(t, ctx, enrollment, features, client, network.URL, origin, currentCookies, currentCSRF, bindings.SessionID, issuePasswordDevice)
			}
			if phoneChangeUpgrade != nil {
				proveReferencePhoneChangeHTTPS(t, ctx, f, *phoneChangeUpgrade, config, deps, workers, workerConfigs, modules, migrationRequest, messages, user, fresh, readSession, client, network.URL, origin, extensions.phoneChangeLocale, func(h http.Handler) { phoneChangeHandler.Store(&h) })
			}
			if extensions.phoneRemoval != "" {
				removalConfig, removalFeatures := c, features
				if phoneRemovalUpgrade != nil {
					removalConfig = *phoneRemovalUpgrade
					removalFeatures = upgradeReferenceEmailGraph(t, ctx, f, removalConfig, deps, worker, modules, user, migrationRequest, workerConfigs[1:]...)
				}
				rebuild := func() *reference.PhoneRemovalService {
					graph, err := reference.ComposeStores(removalConfig, deps)
					if err != nil {
						t.Fatal("phone removal reconstructed stores", err)
					}
					t.Cleanup(func() {
						bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
						defer stop()
						if err := graph.Close(bounded); err != nil {
							t.Error("phone removal reconstructed graph cleanup", err)
						}
					})
					providers, err := reference.ComposeProviders(graph)
					if err != nil {
						t.Fatal(err)
					}
					workers, err := reference.ComposeWorkers(graph, providers, workerConfigs...)
					if err != nil {
						t.Fatal(err)
					}
					features, err := reference.ComposeFeatures(graph, providers, workers)
					if err != nil {
						t.Fatal(err)
					}
					if err := features.Initialize(ctx); err != nil {
						t.Fatal("phone removal reconstructed initialization", err)
					}
					owner, err := features.PhoneRemoval()
					if err != nil {
						t.Fatal(err)
					}
					return owner
				}
				toolkit := selectReferencePhoneRemovalToolkit(t, extensions.phoneRemoval, network.Certificate())
				var afterRemoval func()
				if fixture := extensions.phoneHistoryPrivacyExport; fixture != nil {
					afterRemoval = func() { fixture.terminal(t, ctx, f, removalFeatures, removalConfig, user, fresh) }
				}
				proveReferencePhoneRemoval(t, ctx, f, removalFeatures, workers, messages, client, network.URL, origin, removalConfig, user, fresh, readSession, extensions.phoneRemoval, rebuild, toolkit, afterRemoval)
			}
			if fixture := extensions.phoneHistoryPrivacyExport; fixture != nil && extensions.phoneRemoval == "" {
				fixture.terminal(t, ctx, f, features, c, user, fresh)
			}
		}
	}
	if extensions.identifierLastLogin != nil {
		// The shared registration journey expects the selected hint cookie
		// on its email sign-in.
		f.config = c
	}
	if extensions.emailManagementResend || extensions.emailManagementChange {
		if extensions.emailRemoval {
			// The shared registration journey checks the installed signin
			// policy from the selected graph before reaching removal.
			f.config = c
		}
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			if managedEmailLinkLocale {
				proveReferenceManagedEmailLinkLocale(t, ctx, f, features, workers, messages, origin, user, cookies, csrf, fresh)
				if extensions.emailVerificationLocale != nil {
					*extensions.emailVerificationLocale = true
				}
				return
			}
			if strings.HasPrefix(extensions.emailChangeCase, emailCurrentAddressHTTPMode) {
				proveReferenceEmailCurrentAddressHTTPS(t, ctx, f, c, features, workers, messages, changeDeliveries, noticeRecipients, client, network.URL, origin, user, cookies, csrf, fresh, readSession)
				return
			}
			if managedEmailChangeLocale {
				proveReferenceManagedEmailChangeLocale(t, ctx, f, features, workers, messages, noticeRecipients, changeDeliveries, origin, user, cookies, csrf, fresh, extensions.emailChangeCase)
				if extensions.emailChangeLocale != nil {
					extensions.emailChangeLocale.completed = true
				}
				return
			}
			managementConfig, managementFeatures := c, features
			if emailUpgrade != nil {
				managementConfig = *emailUpgrade
				managementFeatures = upgradeReferenceEmailGraph(t, ctx, f, managementConfig, deps, worker, modules, user, migrationRequest)
			}
			var change *referenceEmailChangeOptions
			if strings.HasPrefix(extensions.emailChangeCase, "otp-verification") {
				f.afterManagedPending = func(old capability.Proof, pending identity.IdentifierID, current []*http.Cookie, currentCSRF, callback string) {
					if extensions.emailChangeCase == localizedEmailOTPMode {
						proveReferenceLocalizedEmailOTPDelivery(t, ctx, managementFeatures, workers, messages, client, network.URL, origin, managementConfig, user, pending, current, currentCSRF)
						return
					}
					if extensions.emailChangeCase == "otp-verification-reference-https" || extensions.emailChangeCase == emailOTPStaleSessionMode {
						proveReferenceEmailOTPVerification(t, ctx, f, managementFeatures, workers, messages, user, pending, current, readSession, extensions.emailChangeCase, old, callback, managementConfig, currentCSRF, emailOTPHTTPSSelection{client: client, base: network.URL, origin: origin, server: server, stale: extensions.emailChangeCase == emailOTPStaleSessionMode})
						return
					}
					proveReferenceEmailOTPVerification(t, ctx, f, managementFeatures, workers, messages, user, pending, current, readSession, extensions.emailChangeCase, old, callback, managementConfig, currentCSRF)
				}
			}
			if extensions.emailRemoval {
				f.emailRemovalMode = extensions.emailChangeCase
				var toolkit *referenceEmailRemovalToolkit
				if f.emailRemovalMode == "removal-http" {
					toolkit = selectReferenceEmailRemovalToolkit(t, network.Certificate())
				}
				f.afterEmailRemovalPreparation = func(token capability.Proof, pending identity.IdentifierID, r passwordpg.EmailManagementRequest, current []*http.Cookie, currentCSRF string) {
					proveReferenceEmailRemoval(t, ctx, f, managementFeatures, workers, client, network.URL, origin, messages, user, token, pending, r, current, currentCSRF, readSession, fresh, toolkit)
				}
			}
			if extensions.emailManagementChange {
				change = &referenceEmailChangeOptions{readSession: readSession, recipients: noticeRecipients, mode: extensions.emailChangeCase, deliveries: changeDeliveries, initialPrimary: extensions.emailOTPInitialPrimary}
				if strings.HasPrefix(extensions.emailChangeCase, "totp-change") {
					change.totpEnrollment = func(saved []*http.Cookie, savedCSRF string, defaultRequest passwordpg.EmailManagementRequest) {
						selected := managementConfig
						e, native := *selected.Email, *selected.Email.Change
						e.TOTPChange = true
						native.Primary.Audience = selected.MFAEnrollment.ActiveStepUp.Audience
						requestKeys, err := kernel.NewRequestKeyConfig("reference-managed-email", [32]byte{219}, selected.OTP.RequestKeys.Policy)
						if err != nil {
							t.Fatal(err)
						}
						keyed, err := passwordpg.NewKeyedEmailManagementConfig(requestKeys, [32]byte{220})
						if err != nil {
							t.Fatal(err)
						}
						native.Keyed = &keyed
						profile := *native.Native.Change
						profile.CurrentAddress = email.RequirePrimaryAddress
						native.Native.Change = &profile
						e.Change, selected.Email = &native, &e
						mfa, step := *selected.MFAEnrollment, *selected.MFAEnrollment.ActiveStepUp
						step.EmailChange = true
						if extensions.emailChangeCase == "totp-change-expiry" {
							step.TTL = 5 * time.Second
						}
						mfa.ActiveStepUp, selected.MFAEnrollment = &step, &mfa
						httpSelected := extensions.emailChangeCase == "totp-change-http" || extensions.emailChangeCase == "totp-change-mfa-http"
						if httpSelected {
							selected.HTTPMFAActiveStepUp = &reference.HTTPMFAActiveStepUpConfiguration{Purposes: []auth.Purpose{"identity.email.change-request"}, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, VerificationNamespace: "reference-email-totp-step-up", VerificationKey: [32]byte{195}}
							selected.HTTPEmailRequests = &reference.HTTPEmailRequestsConfiguration{ChangeRequest: true, ChangeConfirm: true, Origin: origin, ActorID: c.HTTPRegistrationVerification.ActorID, PolicyRevision: 9}
						}
						upgraded := upgradeReferenceEmailGraph(t, ctx, f, selected, deps, worker, modules, user, migrationRequest)
						sessions, err := upgraded.Sessions()
						if err != nil {
							t.Fatal(err)
						}
						token, _ := session.ParseToken(saved[0].Value)
						credential, _ := session.NewCredential(session.CredentialCookie, token)
						current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
						if err != nil || !current.Authenticated {
							t.Fatal("genuine primary bootstrap lost session", err)
						}
						binding, _ := current.Session.Bindings()
						local := f
						local.config = selected
						local.emailTOTPChange = true
						selectedClient, selectedBase := client, network.URL
						var browserProof auth.ProofID
						if httpSelected {
							httpOwner, err := reference.NewServer(config, deps, upgraded)
							if err != nil {
								t.Fatal("selected email TOTP HTTP graph", err)
							}
							https := httptest.NewTLSServer(httpOwner.Handler())
							t.Cleanup(https.Close)
							// Keep the genuine deployment origin/Host while directing only
							// the test TCP connection to the separately selected router.
							// A second port is cross-origin to the existing CORS policy.
							transport := https.Client().Transport.(*http.Transport).Clone()
							transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
								return (&net.Dialer{}).DialContext(ctx, network, https.Listener.Addr().String())
							}
							selectedClient = &http.Client{Transport: transport}
							selectedClient.Timeout = 10 * time.Second
							t.Cleanup(selectedClient.CloseIdleConnections)
							local.activeStepUpHTTP = true
							local.afterEmailFactorHTTP = func(id auth.ProofID) { browserProof = id }
						}
						local.afterEmailFactor = func(proof auth.ReauthenticationProof, cookies []*http.Cookie, csrf string, codes []string) {
							proveReferenceEmailTOTPChange(t, ctx, local, upgraded, managementFeatures, workers, selectedClient, selectedBase, origin, messages, noticeRecipients, changeDeliveries, user, proof, cookies, csrf, codes, defaultRequest, browserProof, extensions.emailChangeCase)
						}
						proveReferenceMFAEnrollment(t, ctx, local, upgraded, selectedClient, selectedBase, origin, saved, savedCSRF, binding.SessionID, false)
					}
				}
				if extensions.emailChangeCase == "otp-change-reference-https" || extensions.emailChangeCase == localizedEmailOTPChangeMode || extensions.emailChangeCase == emailOTPChangeToolkitMode {
					change.httpChange = &emailOTPHTTPSSelection{client: client, base: network.URL, origin: origin, server: server, network: network}
				} else if strings.HasPrefix(extensions.emailChangeCase, "otp-change") && strings.Contains(string(server.OpenAPI().JSON()), "/v1/otp/email-change") {
					t.Fatal("native primary change implicitly exposed HTTP metadata")
				}
			}
			proveReferenceEmailManagementResend(t, ctx, f, managementConfig, deps, managementFeatures, workers, messages, origin, user, cookies, csrf, fresh, change)
		}
	}
	if extensions.verificationHooks != "" && !strings.HasPrefix(extensions.verificationHooks, "managed-") {
		proveReferenceVerificationHooks(t, ctx, f, features, workers, client, network.URL, origin, messages, verificationHooks)
		return
	}
	if extensions.verificationSignin != "" {
		f.config = c
		if extensions.verificationSignin == "upgrade" || extensions.verificationSignin == "upgrade-mfa-first" {
			f.afterVerificationSignin = func(credential session.Credential) {
				proveVerificationMFAPopulatedUpgrade(t, ctx, f, c, deps, worker, modules, config, origin, migrationRequest, credential)
			}
		}
		proveReferenceVerificationSignin(t, ctx, f, features, workers, client, network.URL, origin, messages, extensions.verificationSignin)
		return
	}
	if extensions.username {
		if captcha := extensions.usernameSignupCaptcha; captcha != nil {
			captcha.prove(t, ctx, f, features, workers, client, network.URL, origin, messages, server)
			return
		}
		if extensions.usernameSigninCaptcha != nil {
			assertReferenceUsernameSigninCaptchaWire(t, server)
		}
		f.config = c
		if fixture := extensions.securityKeyAssertion; fixture != nil && fixture.username {
			fixture.proveUsername(t, ctx, f, workers, messages, client, network.URL, origin, c.PasswordSignin.PreAuth.CallbackURL)
			return
		}
		if extensions.oauthConfidentialOIDCLogoutUsername {
			proveReferenceOIDCUsernameLogout(t, ctx, c, oidcLogout, features, workers, messages, client, network.URL, origin, oidcManager)
			return
		}
		if fixture := extensions.identifierLastLogin; fixture != nil && (!fixture.totp || fixture.fallback) && extensions.usernameSigninCaptcha == nil {
			fixture.proveUsername(t, ctx, f, workers, messages, client, network.URL, origin, c.PasswordSignin.PreAuth.CallbackURL)
			return
		}
		proveReferenceUsername(t, ctx, f, features, workers, client, network.URL, origin, messages, extensions.usernameSigninCaptcha)
		return
	}
	if extensions.phoneTOTP || extensions.mfaOTPEnrollment || extensions.passwordRecoveryRotation != nil || extensions.passwordRecoveryRefresh != nil {
		f.config = c
	}
	if proof := extensions.sessionCache; proof != nil && extensions.sessionRefreshValkey {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proveReferenceSessionRefreshValkey(t, ctx, c, features, client, network.URL, origin, user, cookies, csrf, proof)
		}
	} else if proof != nil && !extensions.anonymizeSessionCache {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proof.prove(t, ctx, c, deps, stores, features, client, network.URL, origin, user, cookies, csrf, fresh)
		}
	}
	if extensions.sessionFreshness {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, _ string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proveReferenceSessionFreshness(t, ctx, features, cookies)
		}
	}
	if proof := extensions.sessionEnrichment; proof != nil {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proof.prove(t, ctx, c, features, client, network.URL, origin, user, cookies, csrf)
		}
	}
	if proof := extensions.sessionLastLoginMethod; proof != nil {
		f.config = c
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proof.prove(t, ctx, c, features, client, network.URL, origin, user, cookies, csrf)
		}
	}
	if extensions.sessionDurableLastLoginHTTP {
		if witness := extensions.passwordTOTPLastLogin; witness == nil || witness.http == nil {
			f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
				proveReferenceDurableLastLoginHTTP(t, ctx, client, network.URL, origin, cookies, csrf, fresh)
			}
		}
	} else if extensions.sessionDurableLastLogin {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			assertReferenceDurableLastLoginHTTPUnselected(t, ctx, client, network.URL)
			proveReferenceDurableLastLogin(t, ctx, c, features, user, cookies, csrf, fresh)
		}
	}
	if extensions.localePreferences && extensions.apiKeyUserDeletion == nil && extensions.localePasswordTOTPWrite == nil && extensions.localePreferenceReadOnly == nil && extensions.localePreferenceMagicLinkRead == nil && extensions.localePreferenceTrustedDeviceRead == nil && extensions.localePreferenceOTPWrite == nil &&
		extensions.localePasskeyWrite == nil && extensions.localeMagicLinkWrite == nil && extensions.passwordChangeLocalization == nil && !managedEmailLinkLocale && !managedEmailChangeLocale &&
		extensions.emailChangeCase != localizedEmailOTPMode && extensions.emailChangeCase != localizedEmailOTPChangeMode &&
		extensions.phoneVerificationLocale == nil && extensions.phoneChangeLocale == nil &&
		extensions.mfaOTPEnrollmentLocale == nil && extensions.mfaOTPActiveCase != "stored-locale" {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			if t.Name() == referenceLocalePreferencePrivacyExportTest {
				proveReferenceLocalePreferencePrivacyExport(t, ctx, f, features, c, client, network.URL, origin, user, cookies, csrf, fresh)
				return
			}
			if extensions.localeEmailDenial {
				assertReferenceLocalizedEmailGetDocument(t, server.OpenAPI().JSON())
				if extensions.localePreferencesHTTP {
					proveReferenceHTTPSLocalePreferences(t, ctx, client, network.URL, origin, cookies, csrf)
					assertExternalPasswordSessionConsumer(t, ctx, network, "IDENTITYTEST_REFERENCE_LOCALE_PREFERENCE_BINARY",
						"^TestReferenceLocalePreferenceLoopback$", "IDENTITYTEST_REFERENCE_LOCALE_PREFERENCE_STDIN=1", "identitytest saved locale verified")
					return
				}
				if extensions.localeEmailHints {
					proveReferenceLocaleHintPrecedence(t, ctx, features, client, network.URL, user, cookies, csrf)
					return
				}
				proveReferenceLocalizedEmailGet(t, ctx, features, client, network.URL, user, cookies, csrf)
				return
			}
			proveReferenceLocalePreferences(t, ctx, features, user, cookies, csrf)
		}
	}
	if fixture := extensions.localePreferenceMagicLinkRead; fixture != nil {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			fixture.prepare(t, ctx, features, user, cookies, csrf, client, network.URL)
		}
	}
	if fixture := extensions.localePreferenceDeletion; fixture != nil {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			fixture.prove(t, ctx, f, features, c, user, cookies, csrf, readSession)
		}
	}
	if fixture := extensions.emailDeliveryMetadataExport; fixture != nil {
		f.beforeManagedDelivery = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string) {
			fixture.before(t, ctx, f, features, c, user, cookies, csrf)
		}
		f.afterManagedPending = func(_ capability.Proof, _ identity.IdentifierID, cookies []*http.Cookie, csrf, _ string) {
			fixture.after(t, ctx, f, features, c, cookies, csrf)
		}
	}
	if fixture := extensions.emailHistoryPrivacyExport; fixture != nil {
		managed := f.afterEmailSignin
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			if managed == nil {
				t.Fatal("email history requires the genuine managed-email journey")
			}
			fixture.before(t, ctx, f, features, c, user, cookies, csrf)
			managed(ctx, user, cookies, csrf, fresh, readSession)
			cookies, csrf = fresh()
			fixture.after(t, ctx, f, features, c, user, cookies, csrf)
		}
	}
	if fixture := extensions.emailLifecycleDeletion; fixture != nil {
		managed := f.afterEmailSignin
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			if managed == nil {
				t.Fatal("selected email deletion requires the original managed email journey")
			}
			managed(ctx, user, cookies, csrf, fresh, readSession)
			if readSession(cookies) {
				t.Fatal("email verification left the old identifier-authority session authenticated")
			}
			cookies, csrf = fresh()
			fixture.prove(t, ctx, f, features, c, user, cookies, csrf, readSession)
		}
	}
	if fixture := extensions.localeMagicLinkWrite; fixture != nil {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			fixture.provePasswordNotSelected(t, ctx, features, user, client, network.URL, cookies, csrf)
		}
	}
	if extensions.sessionRefresh {
		f.config = c
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			proveReferenceSessionRefresh(t, ctx, c, features, client, network.URL, origin, network.Certificate(), cookies, csrf)
		}
	}
	if extensions.magicLinkSessionRefresh || extensions.emailOTPSessionRefresh || extensions.phoneOTPRefreshCheck || extensions.passwordTOTPRefreshCheck {
		f.config = c
	}
	if extensions.sessionSelfDeviceList {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, _ string, fresh func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			if ready := server.Readiness(ctx); !ready.Ready {
				t.Fatal("selected device inventory history not ready", ready.Failures)
			}
			proveReferenceSelfSessionList(t, ctx, client, network.URL, cookies, fresh)
			assertExternalSessionDeviceInventoryConsumer(t, ctx, network)
		}
	}
	if extensions.sessionSelfRevoke {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, proof string, fresh func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			if witness := extensions.canonicalSessionCache; witness != nil {
				witness.prove(t, ctx, f, c, features, client, network.URL, origin, cookies, proof, fresh)
				return
			}
			if witness := extensions.canonicalSessionLifecycle; witness != nil {
				witness.prove(t, ctx, f, c, features, client, network.URL, origin, user, cookies, proof, fresh)
				return
			}
			proveReferenceSelfSessionRevoke(t, ctx, features, client, network.URL, origin, cookies, proof, fresh)
			proveReferenceSessionSelfRevokeToolkit(t, ctx, f, c, features, client, network, cookies, proof, fresh)
		}
	}
	if extensions.sessionSelfRevokeSet {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, _ []*http.Cookie, _ string, fresh func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			cookies, proof := fresh()
			proveReferenceSelfSessionRevokeSet(t, ctx, c, features, client, network.URL, origin, cookies, proof, fresh)
		}
	}
	if extensions.sessionCookieLabel {
		f.config = c
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, proof string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			if ready := server.Readiness(ctx); !ready.Ready {
				t.Fatal("selected cookie label history not ready", ready.Failures)
			}
			proveReferenceCookieLabelKeyed(t, ctx, client, network.URL, origin, user, cookies, proof)
			assertExternalPasswordSessionConsumer(t, ctx, network, "IDENTITYTEST_REFERENCE_SESSION_COOKIE_LABEL_BINARY",
				"^TestReferenceSessionCookieLabelLoopback$", "IDENTITYTEST_REFERENCE_SESSION_COOKIE_LABEL_STDIN=1", "identitytest session cookie label verified")
		}
	}
	if proof := extensions.sessionCookieCompanion; proof != nil {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			if ready := server.Readiness(ctx); !ready.Ready {
				t.Fatal("companion cache changed Reference readiness", ready.Failures)
			}
			if extensions.deploymentAuthority {
				remember := session.BrowserSession
				if proof.persistent {
					remember = session.PersistentSession
				}
				proveReferenceDeploymentAuthority(t, ctx, f.pool, c, features, client, network.URL, origin, user, cookies, remember, proof.primary.reads.Load)
				return
			}
			proof.prove(t, ctx, c, client, network.URL, origin, user, cookies, csrf)
		}
	}
	if extensions.sessionTransfer {
		attributes, e := c.Session.Native.Cookie.DeletionAttributes()
		if e != nil {
			t.Fatal(e)
		}
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			if ready := server.Readiness(ctx); !ready.Ready {
				t.Fatal("selected transfer history not ready", ready.Failures)
			}
			proveReferenceSessionTransferConsumer(t, ctx, transferSource, transferTarget, transferSourceCertificate, transferTargetCertificate, otpTenant, user, c.Session.Native.Cookie, cookies, csrf)
			proveReferenceSessionTransferTLS(t, ctx, transferSource, transferTarget, otpTenant, user, attributes.Name, cookies, csrf)
			if err := stores.Close(ctx); err != nil {
				t.Fatal("close enabled transfer graph", err)
			}
			disabled := *c.HTTPSession
			disabled.Transfer = nil
			c.HTTPSession = &disabled
			proveReferenceTransferRoutesDisabled(t, ctx, c, deps, config, workerConfigs)
		}
	}
	if fixture := extensions.bearerIssuance; fixture != nil {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			if ready := server.Readiness(ctx); !ready.Ready {
				t.Fatal("selected bearer issuance history not ready", ready.Failures)
			}
			token := fixture.prove(t, ctx, c, f.pool, bearerSource, bearerTarget, c.HTTPSession.BearerIssuance.Target, otpTenant, user, cookies, csrf)
			if err := stores.Close(ctx); err != nil {
				t.Fatal("close enabled bearer issuance graph", err)
			}
			proveReferenceBearerIssuanceUnselected(t, ctx, c, deps, config, workerConfigs, token)
		}
	}
	if extensions.oauthDeviceTOTP {
		var recoveryCodes []string
		f.afterRecoveryCodes = func(codes []string) { recoveryCodes = codes }
		f.afterPasswordTOTPEnds = true
		f.afterPasswordTOTP = func(factor mfa.FactorID, secret []byte, cookies []*http.Cookie, csrf string) {
			recoveryLogin := func() ([]*http.Cookie, string) {
				if len(recoveryCodes) == 0 {
					t.Fatal("enrollment recovery codes were not captured")
				}
				_, bearer, recoveryCSRF := proveReplacementRecoveryLogin(t, ctx, features, client, network.URL, origin, recoveryCodes[0], true)
				attrs, err := c.Session.Native.Cookie.DeletionAttributes()
				if err != nil {
					t.Fatal(err)
				}
				return []*http.Cookie{{Name: attrs.Name, Value: bearer}}, recoveryCSRF
			}
			// live reports whether the browser's session is still authenticated,
			// so a later refusal can be attributed to the factor fence rather
			// than to a revoked session.
			live := func(browser []*http.Cookie) bool {
				sessions, err := features.Sessions()
				if err != nil {
					t.Fatal(err)
				}
				observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: referenceSessionCredential(t, c, browser)})
				return err == nil && observed.Authenticated
			}
			proveReferenceDeviceTOTPHTTPS(t, ctx, client, network.URL, origin, referenceSessionCookies(cookies), csrf, recoveryLogin, func() {
				disableReferenceSessionTOTP(t, ctx, c, f, features, origin, factor, secret, cookies, csrf)
			}, live)
		}
	}
	if extensions.oauthDevice && !extensions.oauthDeviceTOTP {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			if !readSession(cookies) {
				t.Fatal("device browser lacks a genuine active password session")
			}
			if extensions.oauthDeviceTiming {
				proveReferenceDeviceTimingHTTPS(t, ctx, client, network.URL, origin, network.Certificate())
				return
			}
			if extensions.oauthDeviceSubjectBound {
				proveReferenceDeviceSubjectBoundSessionHTTPS(t, ctx, features, f.pool, user, client, network.URL, origin, cookies, csrf)
				return
			}
			if extensions.oauthDeviceConsentBound {
				proveReferenceDeviceConsentBoundSessionHTTPS(t, ctx, features, f.pool, user, client, network.URL, origin, cookies, csrf)
				return
			}
			if extensions.oauthDeviceConfidential {
				if extensions.oauthDeviceBasicToolkit {
					proveReferenceConfidentialDeviceBasicToolkitHTTP(t, ctx, client, network.URL, origin, cookies, csrf, oauthDeviceSecret, network.Certificate())
				} else {
					proveReferenceConfidentialDeviceHTTP(t, ctx, client, network.URL, origin, cookies, csrf, oauthDeviceSecret)
				}
			} else {
				proveReferenceDeviceHTTP(t, ctx, client, network.URL, origin, cookies, csrf, network.Certificate(), deviceAccess)
			}
		}
	}
	// An organization deletion graph composes the OIDC issuer only so its
	// deletion consumers run; the deletion journey is its proof.
	if extensions.oauthConfidentialOIDCTOTP {
		var recoveryCodes []string
		f.afterRecoveryCodes = func(codes []string) { recoveryCodes = codes }
		f.afterPasswordTOTPEnds = true
		f.afterPasswordTOTP = func(factor mfa.FactorID, secret []byte, cookies []*http.Cookie, csrf string) {
			sessions, err := features.Sessions()
			if err != nil {
				t.Fatal(err)
			}
			readTOTPSession := func(browser []*http.Cookie) bool {
				attrs, err := c.Session.Native.Cookie.DeletionAttributes()
				if err != nil {
					t.Fatal(err)
				}
				for _, cookie := range browser {
					if cookie.Name != attrs.Name {
						continue
					}
					token, err := session.ParseToken(cookie.Value)
					if err != nil {
						return false
					}
					credential, err := session.NewCredential(session.CredentialCookie, token)
					if err != nil {
						return false
					}
					observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
					return err == nil && observed.Authenticated && observed.Session.MFAAuthentication() != session.MFAAuthentication{}
				}
				return false
			}
			if !readTOTPSession(cookies) {
				t.Fatal("issuer proof requires a genuine current password/TOTP session")
			}
			// Client management is allowed only for the graph's selected
			// manager; here that is the password/TOTP user, whose own MFA
			// session registers every managed client below.
			owner, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: referenceSessionCredential(t, c, cookies)})
			if err != nil || !owner.Authenticated {
				t.Fatal("password/TOTP owner session unreadable", err)
			}
			ownerSpec, err := owner.Session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			manager := authorization.SubjectID(ownerSpec.UserID)
			oidcManager.manager.Store(&manager)
			totp := []string{"mfa", "otp", "pwd"}
			// liveGrant runs the managed flow from one password/TOTP session and
			// keeps its tokens live; the first trial in a test installs signing.
			liveGrant := func(browser []*http.Cookie, browserCSRF, label string, initialize bool) referenceConsentDeleteGrant {
				var live referenceConsentDeleteGrant
				proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, browser, browserCSRF, referenceConfidentialOIDCTrial{
					Label: label, Redirect: referenceOIDCRedirect, InitializeSigning: initialize, AMR: totp,
					KeepLiveGrant: func(grant referenceConsentDeleteGrant) { live = grant },
				})
				return live
			}
			recoveryLogin := func() (string, string) {
				if len(recoveryCodes) == 0 {
					t.Fatal("enrollment recovery codes were not captured")
				}
				_, bearer, recoveryCSRF := proveReplacementRecoveryLogin(t, ctx, features, client, network.URL, origin, recoveryCodes[0], true)
				return bearer, recoveryCSRF
			}
			switch extensions.oauthConfidentialOIDCTOTPMode {
			case "logout":
				// A second genuine password/TOTP sign-in keeps a live grant whose
				// hint foreign browsers present; the original session runs the
				// full flow and logs out while the second survives.
				_ = referenceTrustedDeviceRevokeNextCode(t, ctx, f, factor, secret)
				var sibling []*http.Cookie
				_, _, siblingCSRF := proveReplacementPasswordLogin(t, ctx, f, features, client, network.URL, origin, factor, secret, func(issued []*http.Cookie) { sibling = issued })
				if !readTOTPSession(sibling) {
					t.Fatal("second password/TOTP sign-in is not a current MFA session")
				}
				live := liveGrant(sibling, siblingCSRF, "totp-live", true)
				proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, csrf, referenceConfidentialOIDCTrial{
					Label: "totp", Redirect: referenceOIDCRedirect, AMR: totp,
				}, func(clientID, idToken string) {
					// The session revoke fences the session's TOTP factor inside the
					// end-session Work; that fence leaves nothing observable over
					// HTTPS when it passes. Its native proof is mfa/postgres
					// TestSessionOwnedConsumersFenceOTPAndSecurityKeyPostgres (the
					// "OIDC end-session" consumer admits the recorded factor and
					// denies a stale generation); here S1 is revoked and S2 survives.
					proveReferenceConfidentialOIDCLogoutHTTPS(t, ctx, c, oidcLogout, client, origin, cookies, csrf, clientID, idToken,
						func(...string) ([]*http.Cookie, string) { return sibling, siblingCSRF }, readTOTPSession)
				})
				// Neither a recovery-code browser nor one awaiting its second
				// factor can end the live TOTP session with that session's hint.
				recoveryBearer, recoveryCSRF := recoveryLogin()
				sessionCookie, err := c.Session.Native.Cookie.DeletionAttributes()
				if err != nil {
					t.Fatal(err)
				}
				proveReferenceOIDCForeignHintRefused(t, ctx, client, origin, []*http.Cookie{{Name: sessionCookie.Name, Value: recoveryBearer}}, recoveryCSRF, live.ClientID, live.IDToken, sibling, readTOTPSession)
				proveReferenceOIDCForeignHintRefused(t, ctx, client, origin, nil, strings.Repeat("A", 43), live.ClientID, live.IDToken, sibling, readTOTPSession)
			case "refusals":
				live := liveGrant(cookies, csrf, "totp-live", true)
				// A browser that passed the password but not its second factor
				// holds no session and must not reach consent.
				proveReferenceOIDCPendingMFARefused(t, ctx, c, client, network.URL, origin, live.ClientID)
				// A session completed with a recovery code is a genuine
				// password/MFA session the reader authenticates; the issuer must
				// still refuse it.
				recoveryBearer, _ := recoveryLogin()
				proveReferenceOIDCRecoverySessionRefused(t, ctx, c, client, origin, recoveryBearer, live.ClientID)
			case "disable":
				// The disable owner's 5-minute primary-age bound (its maximum)
				// covers this session's live flow and one TOTP-step wait.
				live := liveGrant(cookies, csrf, "totp-live", true)
				proveReferenceOIDCTOTPDisableEndsGrant(t, ctx, c, f, features, client, network.URL, origin, factor, secret, cookies, csrf, live)
				// The same session can no longer register a managed client once
				// the factor it completed with is disabled.
				proveReferenceOIDCClientCreateRefused(t, ctx, c, features, origin, cookies, csrf)
			case "human-exchange":
				proveReferenceConfidentialOIDCHumanExchangeHTTPS(t, ctx, c, deps, features, client, origin, cookies, csrf, identity.UserID(ownerSpec.UserID), humanExchange, referenceHumanExchangeFactor{disable: func() {
					disableReferenceSessionTOTP(t, ctx, c, f, features, origin, factor, secret, cookies, csrf)
				}})
			default:
				t.Fatal("unknown password/TOTP issuer mode", extensions.oauthConfidentialOIDCTOTPMode)
			}
		}
	}
	if issuerOIDCSelected && !extensions.organizationDeletion && !extensions.oauthConfidentialOIDCTOTP && !extensions.oauthConfidentialOIDCLogoutPhone && !extensions.oauthConfidentialOIDCLogoutMFA && !extensions.oauthConfidentialOIDCSecurityKeyLogout && extensions.oauthConfidentialOIDCOTPLogout == nil {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			if witness := extensions.oauthDynamicRegistration; witness != nil {
				witness.prove(t, ctx, c, deps, client, origin)
				return
			}
			if !readSession(cookies) {
				t.Fatal("OIDC authorization requires a genuine current password session")
			}
			manager := authorization.SubjectID(user)
			oidcManager.manager.Store(&manager)
			if witness := extensions.oauthAuthorizationPrelogin; witness != nil {
				witness.prove(t, ctx, c, deps, features, client, origin, cookies, csrf, fresh, readSession)
				return
			}
			if extensions.oauthOIDCClientRotateSecret {
				observer := referenceClientMutationNativeObserver(t, c, deps)
				proveReferenceOIDCClientRotateSecret(t, ctx, c, features, client, origin, cookies, csrf, observer)
				return
			}
			if extensions.oauthConfidentialOIDCHumanExchange {
				proveReferenceConfidentialOIDCHumanExchangeHTTPS(t, ctx, c, deps, features, client, origin, cookies, csrf, user, humanExchange)
				return
			}
			if witness := extensions.oauthOIDCClientCreate; witness != nil {
				witness.prove(t, ctx, c, features, client, origin, cookies, csrf, func() {
					oidcManager.manager.Store(nil)
					if !readSession(cookies) {
						t.Fatal("withdrawing client management must leave the genuine password session active")
					}
				})
				return
			}
			if witness := extensions.oauthOIDCClientUpdate; witness != nil {
				observer := referenceClientMutationNativeObserver(t, c, deps)
				witness.prove(t, ctx, c, features, client, origin, cookies, csrf, observer.CurrentClient, func(id string, expected int) {
					assertReferenceOAuthClientUpdateEffects(t, ctx, f, id, expected, c.OAuthPublicOIDC != nil)
				}, func() {
					oidcManager.manager.Store(nil)
					if !readSession(cookies) {
						t.Fatal("withdrawing client management must leave the genuine password session active")
					}
				})
				return
			}
			if witness := extensions.oauthPublicPairwiseUpdate; witness != nil {
				observer := referenceClientMutationNativeObserver(t, c, deps)
				witness.prove(t, ctx, c, features, client, origin, cookies, csrf, observer.CurrentClient, func(id string, expected int) {
					assertReferenceOAuthClientUpdateEffects(t, ctx, f, id, expected, true)
				}, func() { oidcManager.manager.Store(nil) })
				return
			}
			if witness := extensions.oauthOIDCClientDelete; witness != nil {
				observer := referenceClientMutationNativeObserver(t, c, deps)
				witness.prove(t, ctx, c, features, client, origin, cookies, csrf, observer.CurrentClient, func() {
					proveReferenceClientMutationSignout(t, ctx, client, network.URL, origin, cookies, csrf)
					currentManager := oidcManager.manager.Load()
					if currentManager == nil || *currentManager != manager {
						t.Fatal("ordinary signout must preserve exact client-management permission")
					}
					if readSession(cookies) {
						t.Fatal("ordinary signout left the original managed-client browser authenticated")
					}
				})
				return
			}
			if extensions.oauthServerDiscovery {
				proveReferenceOAuthServerDiscovery(t, ctx, c, client, origin)
				if challenger, err := server.OAuthResourceChallenger(); challenger != nil || err == nil {
					t.Fatal("server without the protected-resource route exposed a challenger")
				}
				return
			}
			if witness := extensions.oauthResourceAccess; witness != nil {
				witness.prove(t, ctx, c, deps, server, features, client, origin, cookies, csrf)
				return
			}
			if extensions.oauthOIDCAuthenticatedPublicClient {
				proveReferenceOIDCPublicClientRead(t, ctx, c, features, client, network.Certificate(), origin, cookies, csrf, func() {
					oidcManager.manager.Store(nil)
					if !readSession(cookies) {
						t.Fatal("withdrawing client management must leave the genuine password session active")
					}
				})
				return
			}
			if extensions.oauthConfidentialOIDCClientReads {
				proveReferenceOIDCClientReads(t, ctx, c, features, client, origin, cookies, csrf, func() {
					oidcManager.clientReadDisabled.Store(true)
					if !readSession(cookies) {
						t.Fatal("withdrawing managed-client read permission must leave the genuine password session active")
					}
				})
				return
			}
			if extensions.oauthPublicOIDCEmail {
				proveReferencePublicOIDCEmailHTTPS(t, ctx, c, features, client, origin, cookies, csrf)
				return
			}
			if extensions.oauthPublicOIDCProfile {
				proveReferencePublicOIDCProfileHTTPS(t, ctx, c, deps, features, client, origin, cookies, csrf, user)
				return
			}
			if extensions.oauthPublicOIDCLogout {
				proveReferencePublicRPLogoutHTTPS(t, ctx, c, oidcLogout, features, client, origin, cookies, csrf, fresh, readSession)
				return
			}
			if extensions.oauthPublicOIDCAccountSelection {
				if extensions.oauthPublicOIDCSelectedPositiveAge {
					if witness := extensions.oauthSelectedAgeWait; witness != nil {
						witness.prove(t, ctx, c, features, workers, client, network.URL, origin, cookies, csrf, messages, fresh, func() bool { return server.Readiness(ctx).Ready })
						return
					}
					proveReferencePublicOIDCSelectedPositiveAgeHTTPS(t, ctx, c, features, workers, client, network.URL, origin, cookies, csrf, messages, fresh)
					return
				}
				if extensions.oauthPublicOIDCSelectedFreshZero {
					proveReferencePublicOIDCSelectedFreshZeroHTTPS(t, ctx, c, features, workers, client, network.URL, origin, cookies, csrf, messages, fresh)
					return
				}
				proveReferencePublicOIDCAccountSelectionHTTPS(t, ctx, c, features, workers, client, network.URL, origin, cookies, csrf, messages)
				return
			}
			if extensions.oauthPublicOIDCFresh {
				proveReferencePublicOIDCFreshHTTPS(t, ctx, c, features, client, origin, cookies, csrf, fresh)
				return
			}
			if extensions.oauthPublicOIDCSilent {
				proveReferencePublicOIDCSilentHTTPS(t, ctx, c, features, f.pool, client, origin, cookies, csrf)
				return
			}
			if extensions.oauthPublicOIDC {
				proveReferencePublicOIDCHTTPS(t, ctx, c, features, client, origin, cookies, csrf)
				return
			}
			if extensions.oauthConfidentialOIDCConsentUpdate {
				var grants []referenceConsentDeleteGrant
				for i, label := range []string{"narrowed-consent", "retained-consent"} {
					proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, csrf, referenceConfidentialOIDCTrial{
						Label: label, Redirect: referenceOIDCRedirect, InitializeSigning: i == 0, EmailUserInfo: true,
						KeepLiveGrant: func(grant referenceConsentDeleteGrant) { grants = append(grants, grant) },
					})
				}
				if len(grants) != 2 {
					t.Fatal("consent narrowing requires two genuine live grants")
				}
				proveReferenceOIDCConsentUpdate(t, ctx, client, origin, cookies, csrf, grants[0], grants[1], grants[0].ClientVersion, c.OAuthConfidentialOIDC.Protocol.Resource, func() {
					proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, csrf, referenceConfidentialOIDCTrial{
						Label: "narrower-reapproval", Redirect: referenceOIDCRedirect, ExistingClient: &grants[0],
					})
				})
				return
			}
			if extensions.oauthConfidentialOIDCConsentDelete {
				var grants []referenceConsentDeleteGrant
				for i, label := range []string{"withdrawn-consent", "retained-consent"} {
					proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, csrf, referenceConfidentialOIDCTrial{
						Label: label, Redirect: referenceOIDCRedirect, InitializeSigning: i == 0,
						KeepLiveGrant: func(grant referenceConsentDeleteGrant) { grants = append(grants, grant) },
					})
				}
				if len(grants) != 2 {
					t.Fatal("consent withdrawal requires two genuine live grants")
				}
				proveReferenceOIDCConsentDelete(t, ctx, client, origin, cookies, csrf, grants[0], grants[1])
				return
			}
			if extensions.oauthConfidentialOIDCConsentReads {
				var clients []string
				for i, label := range []string{"first-consent", "second-consent"} {
					proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, csrf, referenceConfidentialOIDCTrial{
						Label: label, Redirect: referenceOIDCRedirect, InitializeSigning: i == 0,
					}, func(clientID, _ string) { clients = append(clients, clientID) })
				}
				proveReferenceOIDCConsentReads(t, ctx, client, origin, cookies, clients, func() {
					oidcManager.consentReadDisabled.Store(true)
					if !readSession(cookies) {
						t.Fatal("withdrawing own-consent read policy must leave the genuine password session active")
					}
				})
				return
			}
			if extensions.oauthConfidentialOIDCPhone {
				f.config = c
				proveReferencePhoneHTTPS(t, ctx, f, features, workers, messages, client, network.URL, origin, server, user, cookies, csrf, fresh, readSession, func() {
					current, proof := fresh()
					proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, current, proof, referenceConfidentialOIDCTrial{
						Label: "phone", Redirect: referenceOIDCRedirect, InitializeSigning: true, PhoneUserInfo: true,
					})
				}, nil)
				return
			}
			if extensions.oauthConfidentialOIDCEmail {
				proveReferenceConfidentialOIDCEmailHTTPS(t, ctx, c, features, client, origin, cookies, csrf)
				return
			}
			if extensions.oauthConfidentialOIDCProfile {
				proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, csrf, referenceConfidentialOIDCTrial{
					Label: "profile", Redirect: referenceOIDCRedirect, InitializeSigning: true,
					SetDisplayName: func(name string) {
						updateReferenceOIDCDisplayName(t, ctx, c, deps, features, otpTenant, user, cookies, name)
					},
				})
				return
			}
			if extensions.oauthConfidentialOIDCPairwise {
				if extensions.oauthPairwiseAccountSelection {
					if witness := extensions.oauthPairwiseSelectedAge; witness != nil {
						witness.prove(t, ctx, c, features, workers, client, network.URL, origin, cookies, csrf, messages, fresh, func() bool { return server.Readiness(ctx).Ready })
						return
					}
					if extensions.oauthPairwiseSelectedFreshZero {
						proveReferencePairwiseFreshAccountSelectionHTTPS(t, ctx, c, features, workers, client, network.URL, origin, cookies, csrf, messages, fresh)
						return
					}
					proveReferencePairwiseAccountSelectionHTTPS(t, ctx, c, features, workers, client, network.URL, origin, cookies, csrf, messages)
					return
				}
				proveReferenceConfidentialOIDCPairwiseHTTPS(t, ctx, c, features, client, origin, cookies, csrf)
				return
			}
			if extensions.oauthConfidentialOIDCLogout {
				proveReferenceConfidentialOIDCHTTPS(t, ctx, c, features, client, origin, cookies, csrf, func(clientID, idToken string) {
					proveReferenceConfidentialOIDCLogoutHTTPS(t, ctx, c, oidcLogout, client, origin, cookies, csrf, clientID, idToken, fresh, readSession)
				})
				return
			}
			proveReferenceConfidentialOIDCHTTPS(t, ctx, c, features, client, origin, cookies, csrf)
			if extensions.oauthConfidentialOIDCJWT && !server.Readiness(ctx).Ready {
				t.Fatal("JWT access OIDC issuer not ready after its key was activated", server.Readiness(ctx).Failures)
			}
		}
	}
	if extensions.oauthSessionAccess {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			if !readSession(cookies) {
				t.Fatal("private access requires a genuine current password session")
			}
			proveReferenceOAuthSessionAccessHTTPS(t, ctx, features, client, origin, cookies, csrf, user, f, extensions.oauthSessionAccessToolkit)
		}
	}
	if extensions.oauthMembershipSessionAccess {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			recipient := registerReferenceOrganizationHuman(t, ctx, client, network.URL, origin, features, workers, messages)
			proveReferenceOAuthMembershipSessionAccess(t, ctx, c, deps, workerConfigs, origin, user, recipient.user, cookies, csrf, extensions.oauthMemberSessionWarm)
		}
	}
	if extensions.mfaRecoveryToolkit {
		proveReferenceMFARecoveryToolkit(t, ctx, features, workers, client, network.URL, origin, messages)
		return
	}
	if extensions.adminSessionListHTTP {
		proveReferenceAdminSessionListHTTP(t, ctx, f, features, workers, c, adminSessionListPolicy, client, network.URL, origin, messages)
		return
	}
	if extensions.selfDeletionHTTP {
		proveReferenceSelfDeletionHTTP(t, ctx, f, features, workers, client, network.URL, origin, messages)
		return
	}
	if extensions.organizationMFAOwner {
		proveReferenceOrganizationMFAOwnerHTTPS(t, ctx, f, features, workers, c, deps, client, network.URL, origin, messages)
		return
	}
	if extensions.organizationMFATeam {
		proveReferenceOrganizationMFATeamSelectionHTTPS(t, ctx, f, features, workers, c, deps, workerConfigs, config, client, network.URL, origin, messages)
		return
	}
	if extensions.organizationMFA {
		proveReferenceOrganizationMFAHTTPS(t, ctx, f, features, workers, c, deps, client, network.URL, origin, messages)
		return
	}
	if extensions.adminUserDeleteHTTP {
		proveReferenceAdminUserDeleteHTTP(t, ctx, f, features, workers, c, adminAuthorizationPolicy, client, network.URL, origin, messages, extensions.adminUserDeleteAbsentOrganizations)
		return
	}
	if extensions.sessionAccountSets {
		if ready := server.Readiness(ctx); !ready.Ready {
			t.Fatal("selected account-set history is not ready", ready.Failures)
		}
		executor, err := features.SessionAccountSets()
		if err != nil {
			t.Fatal("selected native account-set owner unavailable", err)
		}
		browser, container := openReferenceAccountSetBrowser(t, ctx, client, network.URL, origin, c.Session.Native.Validation.Audience, *c.HTTPPreAuth.AccountSetBootstrapKey)
		proveReferenceAccountSetGenuineSessions(t, ctx, executor, browser, container, features, workers, client, network.URL, origin, messages, extensions.sessionAccountSetToolkitBinary)
		proveReferenceAccountSetOptOut(t, ctx, stores, executor, browser, c, deps, config, workerConfigs)
		return
	}
	if extensions.adminSessionRevokeHTTP {
		proveReferenceAdminSessionRevokeHTTP(t, ctx, f, features, workers, c, adminSessionRevokePolicy, client, network.URL, origin, messages)
		return
	}
	if extensions.adminAuthorizationHTTP && extensions.platformBootstrap {
		proveReferencePlatformBootstrapHTTPS(t, ctx, f, features, workers, c, adminAuthorizationPolicy, client, network.URL, origin, messages)
		return
	}
	if extensions.adminAuthorizationHTTP {
		proveReferencePlatformDeletionCancelReadiness(t, ctx, server, deps.PostgreSQL)
		proveReferenceAdminAuthorizationHTTP(t, ctx, f, features, workers, c, adminAuthorizationPolicy, client, network.URL, origin, messages)
		return
	}
	if extensions.adminSessionRevokeAllHTTP {
		proveReferenceAdminSessionRevokeAllHTTP(t, ctx, f, features, workers, c, adminSessionRevokeAllPolicy, client, network.URL, origin, messages)
		return
	}
	if extensions.securityKeyHistoryUpgrade {
		proveReferenceSecurityKeyHistoryUpgrade(t, ctx, f, c, deps, workerConfigs)
		return
	}
	if extensions.adminMFARecoveryIssueGo {
		proveReferenceAdminMFARecoveryIssueJourney(t, ctx, f, features, workers, c, adminMFARecoveryIssuePolicy, client, network.URL, origin, messages, extensions.adminMFARecoveryIssueHTTP, extensions.adminMFAResetHTTP)
		return
	}
	// The anonymization graph selects expiry cleanup only for its MFA-capable
	// key storage; its own journey is proven by the expiry tests.
	if apiKeyDeleteExpiredPolicy != nil && !extensions.anonymizeAPIKey {
		proveReferenceAPIKeyDeleteExpiredHTTPS(t, ctx, f, features, workers, c, deps, workerConfigs, server, client, network.URL, origin, messages, apiKeyDeleteExpiredPolicy)
		return
	}
	if fixture := extensions.adminPasswordSetHTTP; fixture != nil {
		fixture.prove(t, ctx, f, features, workers, c, adminPasswordSetPolicy, client, network.URL, origin, messages)
		return
	}
	if extensions.adminPasswordSet {
		proveReferenceAdminPasswordSetNative(t, ctx, f, features, workers, c, adminPasswordSetPolicy, client, network.URL, origin, messages)
		return
	}
	if extensions.userStatusAdministration {
		if extensions.userReadHTTP {
			proveReferenceUserReadHTTP(t, ctx, f, workers, features, userStatusPolicy, client, network.URL, origin, messages)
		} else if extensions.userCreateHTTP {
			rotate := func() {
				rotateReferenceUserCreateKey(t, ctx, &c, deps, workerConfigs, config, func(next http.Handler) { userCreateHandler.Store(&next) })
			}
			proveReferenceUserCreateHTTP(t, ctx, f, workers, features, userStatusPolicy, client, network.URL, origin, messages, rotate)
		} else if extensions.userUpdateAdminHTTP {
			proveReferenceUserUpdateAdminHTTP(t, ctx, f, features, workers, c, userStatusPolicy, client, network.URL, origin, messages)
		} else if extensions.userSuspensionHTTP {
			proveReferenceUserSuspensionHTTP(t, ctx, f, features, workers, c, userStatusPolicy, client, network.URL, origin, messages)
		} else if extensions.userStatusHTTP {
			proveReferenceUserStatusHTTP(t, ctx, f, features, workers, c, userStatusPolicy, client, network.URL, origin, messages)
		} else {
			proveReferenceUserStatusAdministration(t, ctx, f, features, workers, c, userStatusPolicy, client, network.URL, origin, messages)
		}
		return
	}
	if extensions.userAnonymization && !extensions.anonymizePhoneResetCompletionOutputs {
		if extensions.anonymizeReferenceTOTPAbortedEnrollmentOutputs {
			f.recomposeTOTPAbortedEnrollmentOutputs = func(selected reference.TOTPAbortedEnrollmentOutputCleanupConfiguration) (reference.StoreSet, reference.FeatureSet) {
				return composeReferenceMFAOutputCleanup(t, workerConfigs, func() (reference.StoreSet, error) {
					return reference.ComposeStoresWithTOTPAbortedEnrollmentOutputCleanup(c, deps, selected)
				})
			}
		}
		if extensions.anonymizeReferenceTOTPStepUpOutputs {
			f.recomposeTOTPStepUpOutputs = func(selected reference.TOTPStepUpOutputCleanupConfiguration) (reference.StoreSet, reference.FeatureSet) {
				return composeReferenceMFAOutputCleanup(t, workerConfigs, func() (reference.StoreSet, error) {
					return reference.ComposeStoresWithTOTPStepUpOutputCleanup(c, deps, selected)
				})
			}
		}
		if extensions.anonymizeNativeTOTPStepUpOutput {
			f.recomposeLegacySignupOutputMigration = func() reference.StoreSet {
				configured := c
				anonymization := *c.UserAnonymization
				anonymization.EnableSignupOutputErasure = true
				configured.UserAnonymization = &anonymization
				stores, _ := composeReferenceMFAOutputCleanup(t, workerConfigs, func() (reference.StoreSet, error) {
					return reference.ComposeStores(configured, deps)
				})
				return stores
			}
		}
		if extensions.anonymizeReferenceTOTPURIOutputs {
			f.recomposeTOTPProvisioningOutputs = func(selected reference.TOTPProvisioningOutputCleanupConfiguration, lateSignupOutput bool) (reference.StoreSet, reference.FeatureSet) {
				configured := c
				if lateSignupOutput {
					anonymization := *c.UserAnonymization
					anonymization.EnableSignupOutputErasure = true
					configured.UserAnonymization = &anonymization
				}
				return composeReferenceMFAOutputCleanup(t, workerConfigs, func() (reference.StoreSet, error) {
					return reference.ComposeStoresWithTOTPProvisioningOutputCleanup(configured, deps, selected)
				})
			}
		}
		if extensions.anonymizeReferenceTrustedDeviceOutputs {
			f.recomposeTrustedDeviceOutputs = func(selected reference.TrustedDeviceOutputCleanupConfiguration) (reference.StoreSet, reference.FeatureSet) {
				return composeReferenceMFAOutputCleanup(t, workerConfigs, func() (reference.StoreSet, error) {
					return reference.ComposeStoresWithTrustedDeviceOutputCleanup(c, deps, selected)
				})
			}
		}
		if replacementCleanup {
			f.mfaReplacementOutputCleanupWorker = prepareReferenceMFAReplacementOutputCleanup(t, ctx, c, deps, workerConfigs, otpReplacementPrivacy)
		}
		if extensions.anonymizeNativeOTPEnrollmentConfirmationOutput || extensions.anonymizeNativeOTPFactorErasure || extensions.anonymizeNativeOTPEnrollmentOutput || extensions.anonymizeNativeOTPEnrollmentSendOutput != nil || extensions.anonymizeNativeMFAOTPInput || otpReplacementPrivacy {
			if extensions.anonymizeMFAOTPInputPages {
				f.recomposeMFAOTPInputCleanup = func(selected reference.MFAOTPInputCleanupConfiguration) (reference.StoreSet, reference.FeatureSet) {
					return composeReferenceMFAOutputCleanup(t, workerConfigs, func() (reference.StoreSet, error) {
						return reference.ComposeStoresWithMFAOTPInputCleanup(c, deps, selected)
					})
				}
			}
			adminCookies, adminCSRF := referenceImpersonationAdminPrepared(t, ctx, client, network.URL, origin, features, workers, messages, "otp-factor-erasure-admin", nil)
			proveReferenceUserAnonymizationOTPFactorWitness(t, ctx, f, features, workers, c, userAnonymizationPolicy, client, network.URL, origin, messages, adminCookies, adminCSRF,
				extensions.anonymizeNativeOTPEnrollmentOutput, extensions.anonymizeNativeOTPReplacementOutput, extensions.anonymizeNativeMFAOTPInput, extensions.anonymizeNativeOTPEnrollmentConfirmationOutput, extensions.anonymizeNativeOTPEnrollmentSendOutput)
			return
		}
		if extensions.anonymizePasswordResetCompletionOutputs {
			proveReferenceUserAnonymizationPasswordResetCompletionOutputs(t, ctx, f, features, workers, c, userAnonymizationPolicy, client, network.URL, origin, messages, extensions.anonymizePasswordResetCompletionOutputDurable)
			return
		}
		if extensions.anonymizeQueuedMagicLinkDelivery {
			proveReferenceUserAnonymizationMagicLinkDelivery(t, ctx, f, features, workers, userAnonymizationPolicy, client, network.URL, origin, messages)
			return
		}
		if extensions.anonymizeQueuedResetDelivery {
			proveReferenceUserAnonymizationResetDelivery(t, ctx, f, features, workers, c, userAnonymizationPolicy, client, network.URL, origin, messages, extensions.anonymizePasswordResetRequestOutputDurable)
			return
		}
		if extensions.anonymizeQueuedSignupDelivery {
			proveReferenceUserAnonymizationSignupDelivery(t, ctx, f, features, workers, c, userAnonymizationPolicy, client, network.URL, origin, messages)
			return
		}
		if extensions.migrationApplyOrder {
			proveReferenceSignupOutputAfterMFAOutputs(t, ctx, c, deps, workerConfigs)
			return
		}
		if extensions.migrationLostExclusions {
			proveReferenceOriginalSignupInputLostExclusionsRefused(t, ctx, c, deps, workerConfigs)
			return
		}
		if extensions.migrationCatalogSweep {
			proveReferenceMigrationCatalogSelectionOrder(t, ctx, c, deps, workerConfigs)
			return
		}
		if extensions.anonymizePasswordCompletion {
			f.recomposePasswordCompletion = func() (reference.StoreSet, reference.FeatureSet) {
				_, selectedStores, selectedFeatures, _ := composeReferencePasswordPrivacyCutover(t, c, deps, workerConfigs, func(selected *reference.UserAnonymizationConfiguration) {
					selectReferencePasswordCompletion(t, selected)
					if extensions.anonymizeMFACompletion {
						// A graph that also completes MFA keeps its installed
						// MFA history when it recomposes password completion.
						selectReferenceMFACompletion(t, selected)
					}
				})
				return selectedStores, selectedFeatures
			}
		}
		var recoverySessions *referenceAnonymizationSSORecovery
		if extensions.anonymizeSSORecoverySessions {
			selected := c
			selected.Organization = enforcementOrganization
			recoverySessions = prepareReferenceAnonymizationSSORecovery(selected, deps)
		}
		var anonymizationToolkit *referenceUserAnonymizationToolkit
		if extensions.userAnonymizationHTTP {
			anonymizationToolkit = selectReferenceUserAnonymizationToolkit(t, network.Certificate())
		}
		if extensions.anonymizeMFAContinuationScopes {
			f.mfaContinuationScopeCommit = &referenceMFAContinuationScopeCommitFixture{}
			tracePool := f.mfaContinuationScopeCommit.tracePrimary(t, ctx, f.pool)
			f.recomposeMFAContinuationScopes = func(retain bool) (reference.StoreSet, reference.FeatureSet) {
				selectedDeps := deps
				if !retain {
					selectedDeps.PostgreSQL = tracePool
				}
				_, selectedStores, selectedFeatures, _ := composeReferencePasswordPrivacyCutover(t, c, selectedDeps, workerConfigs, func(selected *reference.UserAnonymizationConfiguration) {
					selected.EnableMFAContinuationScopeSweep = !retain
					selected.RetainMFAContinuationScopeSweepHistory = retain
				})
				return selectedStores, selectedFeatures
			}
		}
		if extensions.anonymizeMFAMaterialCleanup {
			f.anonymizeMFAGeneratedOutputPages = extensions.anonymizeMFAGeneratedOutputPages
			if extensions.anonymizeSecurityKeyStepUp != "" {
				f.securityKeyStepUpProof = new(string)
			}
			f.recomposeMFAMaterialCleanup = func(retain bool) (reference.StoreSet, reference.FeatureSet) {
				_, selectedStores, selectedFeatures, _ := composeReferencePasswordPrivacyCutover(t, c, deps, workerConfigs, func(selected *reference.UserAnonymizationConfiguration) {
					selectReferenceMFAMaterialCleanup(selected, retain)
				})
				return selectedStores, selectedFeatures
			}
			if extensions.anonymizeMFACompletion {
				selection := *c.UserAnonymization
				selectReferenceMFACompletion(t, &selection)
				f.mfaCompletionSelection = &selection
				f.recomposeMFACompletion = func() (reference.StoreSet, reference.FeatureSet) {
					completion := c
					if extensions.anonymizeSecurityKeyStepUp == "retained" {
						completion = retainReferenceSecurityKeyStepUp(c)
					}
					_, selectedStores, selectedFeatures, _ := composeReferencePasswordPrivacyCutover(t, completion, deps, workerConfigs, func(selected *reference.UserAnonymizationConfiguration) {
						selectReferenceMFACompletion(t, selected)
					})
					return selectedStores, selectedFeatures
				}
			}
		}
		if f.anonymizeSSO != nil && !extensions.anonymizeSSOWithoutTokens {
			f.anonymizeSSO.signIn = func(t *testing.T, user identity.UserID) {
				selected := provisionReferenceEnterprise(t, ctx, c, deps, client, origin, anonymizeSSOIssuer, enterpriseProvisioned{user: user})
				provider, err := ssopg.SSOOIDCAccountProviderNamespace(selected.organization, selected.provider)
				if err != nil {
					t.Fatal(err)
				}
				// The target is a real signup with its own factor authority.
				seedEnterpriseAccountLink(t, ctx, deps.PostgreSQL, user, provider, anonymizeSSOIssuer.server.URL)
				// The static enterprise profile names the registered provider, so
				// the graph restarts on it behind the same origin.
				restarted, _ := selectProvisionedEnterprise(t, ctx, c, deps, config, selected, workerConfigs, nil)
				handler := restarted.Handler()
				organizationHandler.Store(&handler)
				referenceEnterpriseLogoutSignin(t, ctx, client, origin, anonymizeSSOIssuer, selected, "reference-anonymize-sso-signin")
			}
		}
		if extensions.anonymizeCompositionAbsence {
			proveReferenceUserAnonymizationCompositionAbsence(t, ctx, f, stores)
			return
		}
		if c.Passkey != nil && c.Passkey.Signup != nil {
			// The passkey proof seeds signup contexts in the graph's namespace.
			f.passkeySignupRPNamespace = c.Passkey.RPNamespace
		}
		proveReferenceUserAnonymization(t, ctx, f, features, workers, c, userAnonymizationPolicy, client, network.URL, origin, messages, selectionSnapshots, recoverySessions, extensions.sessionCache, extensions.anonymizeAbsentLocalePreference, anonymizationToolkit, extensions.anonymizeNativeTOTPFactorErasure, extensions.anonymizeNativeRecoveryCodeErasure, extensions.anonymizePasswordChangeInputObservation, extensions.anonymizeNativeTOTPProofOrigin, extensions.anonymizeNativeTOTPEnrollmentOutput, extensions.anonymizeRisk, extensions.anonymizeCapability)
		return
	}
	if extensions.compositionLedgerWithoutAnonymization {
		proveReferenceCompositionLedgerWithoutAnonymization(t, ctx, f)
		return
	}
	if extensions.webauthnDevicePrivacyExport {
		proveReferenceWebAuthnDevicePrivacyExport(t, ctx, f, features, workers, c, client, network.URL, origin, messages)
		return
	}
	if extensions.privacyArchiveHolds {
		if extensions.privacyArchiveErasure {
			if extensions.privacyArchiveInitialExpiry {
				proveReferenceInitialExpiredArchiveErasure(t, ctx, f, features, workers, c, client, network.URL, origin, messages)
				return
			}
			proveReferenceLocalArchiveErasure(t, ctx, f, features, workers, c, privacyArchiveHoldPolicy, client, network.URL, origin, messages)
			return
		}
		proveReferencePrivacyArchiveHoldAdministration(t, ctx, f, features, workers, c, config, deps, workerConfigs, privacyArchiveHoldPolicy, client, network.URL, origin, messages)
		return
	}
	if extensions.auditRetentionDeletion {
		proveReferenceAuditRetentionDeletion(t, ctx, f, server, features, workers, c, auditLegalHold, auditRetentionRoles, client, network.URL, origin, messages)
		return
	}
	if extensions.auditLegalHoldHTTP {
		proveReferenceAuditLegalHoldHTTPS(t, ctx, f, features, workers, c, auditLegalHold, client, network.URL, origin, messages)
		return
	}
	if extensions.auditRetentionPolicyHTTP && !extensions.auditGet {
		proveReferenceAuditRetentionPolicyHTTPS(t, ctx, f, features, workers, c, auditRetentionPolicy, client, network.URL, origin, messages)
		return
	}
	if extensions.auditRetentionPolicyAdmin && !extensions.auditGet {
		proveReferenceAuditRetentionPolicyAdministrator(t, ctx, f, features, workers, c, auditRetentionPolicy, client, network.URL, origin, messages)
		return
	}
	if extensions.auditGet {
		proveReferenceAuditGet(t, ctx, f, features, workers, c, auditGetPolicy, server, client, network.URL, origin, messages)
		return
	}
	if extensions.auditSearch && !passkeyAuditExport && extensions.securityKeyAssertion == nil {
		if extensions.auditInvestigationIntents {
			proveReferenceAuditInvestigationIntent(t, ctx, f, features, workers, auditGetPolicy, auditSearchPolicy, client, network.URL, origin, messages, extensions.auditSearchHTTP, extensions.auditExport, extensions.auditExportHTTPS, referenceSessionSameSite(t, c))
			return
		}
		if extensions.auditSearchHTTP {
			proveReferenceAuditSearchHTTPS(t, ctx, f, features, workers, auditGetPolicy, auditSearchPolicy, client, network.URL, origin, messages)
			return
		}
		proveReferenceAuditSearch(t, ctx, f, features, workers, auditGetPolicy, auditSearchPolicy, client, network.URL, origin, messages)
		return
	}
	if extensions.auditList {
		if extensions.auditListHTTP {
			proveReferenceAuditListHTTPS(t, ctx, f, features, workers, auditGetPolicy, auditListPolicy, client, network.URL, origin, messages)
			return
		}
		proveReferenceAuditList(t, ctx, f, features, workers, auditGetPolicy, auditListPolicy, client, network.URL, origin, messages)
		return
	}
	if extensions.impersonation || extensions.impersonationDenial || extensions.impersonationQuorum || extensions.impersonationConfigurable || extensions.impersonationRevocation || extensions.impersonationKeyedRequest || extensions.impersonationKeyedApproval || extensions.impersonationTyped {
		native, err := features.Impersonation()
		if err != nil {
			t.Fatal("selected native impersonation unavailable", err)
		}
		requester, requesterCSRF := referenceImpersonationAdmin(t, ctx, client, network.URL, origin, features, workers, messages, "impersonation-requester")
		approver, approverCSRF := referenceImpersonationAdmin(t, ctx, client, network.URL, origin, features, workers, messages, "impersonation-approver")
		target := registerReferenceOrganizationHuman(t, ctx, client, network.URL, origin, features, workers, messages, "impersonation-target")
		if extensions.impersonationTyped {
			proveReferenceImpersonationTyped(t, ctx, f, features, native, c, impersonationTypedPolicy, impersonationTypedDisclosure,
				requester, approver, requesterCSRF, approverCSRF, target.user)
		} else if extensions.impersonationKeyedRequest || extensions.impersonationKeyedApproval {
			proveReferenceImpersonationKeyedRequestHTTP(t, ctx, native, client, network.URL, origin, impersonationKeyedRequestPolicy,
				requester, approver, requesterCSRF, approverCSRF, target.user, extensions.impersonationKeyedApproval)
		} else if extensions.impersonationRevocation {
			proveReferenceImpersonationRevocationHTTP(t, ctx, native, client, network.URL, origin, impersonationRevocationPolicy,
				requester, approver, requesterCSRF, approverCSRF, target.user)
		} else if extensions.impersonationConfigurable {
			// The tenant has made four genuine TOTP checks. Model ordinary
			// rollover of those exact disposable windows before enrolling the
			// third administrator; do not alter policy, charges, or authority.
			windows := pgx.Identifier{c.PasswordSignin.TOTP.Counters.Schema, "counter_windows"}.Sanitize()
			cmd, err := deps.PostgreSQL.Raw().Exec(ctx, `UPDATE `+windows+`
 SET started_at=started_at-window_us*interval '1 microsecond',
 expires_at=expires_at-window_us*interval '1 microsecond'
 WHERE tenant_id=$1 AND operation='identity.mfa.totp-verify'`, otpTenant)
			if err != nil || cmd.RowsAffected() == 0 {
				t.Fatal("could not model rollover of the previous actors' TOTP windows", err)
			}
			second, secondCSRF := referenceImpersonationAdmin(t, ctx, client, network.URL, origin, features, workers, messages, "impersonation-second-approver")
			proveReferenceImpersonationConfigurableHTTP(t, ctx, native, client, network.URL, origin, impersonationConfigurablePolicy,
				requester, approver, second, requesterCSRF, approverCSRF, secondCSRF, target.user)
		} else if extensions.impersonationQuorum {
			proveReferenceImpersonationQuorumHTTP(t, ctx, native, deps.PostgreSQL, c.Session.Native.Execution.Repository.Schema, c.PasswordSignin.TOTP.Counters.Schema, impersonationQuorumPolicy, client, network.URL, requester, approver, requesterCSRF, approverCSRF, target.user)
			if !extensions.impersonationQuorumStandalone {
				proveReferenceImpersonationDenialHTTP(t, ctx, native, deps.PostgreSQL, c.Session.Native.Execution.Repository.Schema, impersonationDenialPolicy, client, network.URL, origin, requester, approver, requesterCSRF, approverCSRF, target.user)
			}
		} else if extensions.impersonationDenial {
			proveReferenceImpersonationDenialHTTP(t, ctx, native, deps.PostgreSQL, c.Session.Native.Execution.Repository.Schema, impersonationDenialPolicy, client, network.URL, origin, requester, approver, requesterCSRF, approverCSRF, target.user)
		} else {
			proveReferenceImpersonationHTTP(t, ctx, native, client, network.URL, origin, requester, approver, requesterCSRF, approverCSRF, target.user, extensions.impersonationDirect, extensions.impersonationToolkit)
		}
		return
	}
	var enforcementAdmission *referenceEnforcementAdminFixture
	if extensions.enforcementAdminAdmission {
		fixtureConfiguration := c
		fixtureConfiguration.Organization = enforcementOrganization
		fixture := &referenceEnforcementAdminFixture{configuration: fixtureConfiguration}
		if extensions.enforcementActivation {
			fixture.activation = &referenceEnforcementActivationFixture{dependencies: deps, recoveryOwnerSignin: extensions.enforcementRecoveryOwnerSignin, deactivation: extensions.enforcementDeactivation}
			if extensions.ssoEnforcementUpdateHTTPS {
				fixture.activation.httpsUpdate = func(ctx context.Context, stores liveStores, cookies []*http.Cookie, csrf string) {
					fixture.proveHTTPSUpdate(t, ctx, stores, c, deps, config, workerConfigs, client, network.URL, cookies, csrf)
				}
			}
			if extensions.enforcementCrossover {
				fixture.activation.crossover = &referenceEnforcementCrossoverFixture{client: client, base: network.URL, origin: origin}
			}
		}
		if extensions.breakGlassIssue {
			fixture.breakGlass = &referenceBreakGlassFixture{dependencies: deps}
			if extensions.ssoBreakGlassConsumeHTTPS {
				fixture.breakGlass.httpsConsume = func(ctx context.Context, stores liveStores, selected reference.StoreConfiguration, nativeConfig ssopg.BreakGlassIssueConfig, browser ssopg.EnforcementAdminRequest) {
					fixture.proveReferenceBreakGlassConsumeHTTPS(t, ctx, stores, selected, deps, config, workerConfigs, nativeConfig, browser)
				}
			}
			if extensions.ssoBreakGlassIssueHTTPS {
				fixture.breakGlass.httpsIssue = func(ctx context.Context, stores liveStores, nativeConfig ssopg.BreakGlassIssueConfig, browser ssopg.EnforcementAdminRequest) {
					if extensions.ssoBreakGlassConsumeReference {
						fixture.proveReferenceOriginalBreakGlassConsume(t, ctx, stores, c, deps, workerConfigs, nativeConfig, browser)
						return
					}
					fixture.proveKeyedBreakGlassHTTPS(t, ctx, stores, c, deps, config, workerConfigs, nativeConfig, browser)
				}
			}
		}
		enforcementAdmission = fixture
		ctx = context.WithValue(ctx, referenceEnforcementAdminContextKey{}, fixture)
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, _ func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			fixture.createOrganization(t, ctx, f, features, cookies, csrf)
			if fixture.activation != nil {
				fixture.prepareEnforcementProvider(t, ctx, f, features)
				recipient := registerReferenceOrganizationHuman(t, ctx, client, network.URL, origin, features, workers, messages, "enforcement-recipient")
				fixture.activation.recipient = recipient.user
				sessions, err := features.Sessions()
				if err != nil {
					t.Fatal(err)
				}
				actor := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
				fixture.addEnforcementMember(t, ctx, f, actor.auth, recipient.user)
				if fixture.activation.crossover != nil {
					fixture.activation.crossover.enroll(t, ctx, f, features, recipient)
				}
			}
			if fixture.breakGlass != nil {
				recipient := registerReferenceOrganizationHuman(t, ctx, client, network.URL, origin, features, workers, messages, "break-glass-recipient")
				fixture.breakGlass.recipient = recipient.user
			}
			proveReferenceMFAEnrollment(t, ctx, f, features, client, network.URL, origin, cookies, csrf, fixture.primarySessionID, true)
		}
	}
	if extensions.mfaListHTTP && extensions.postgresBaseline {
		f.beforeMFAEnrollment = func() {
			assertExternalPasswordSessionConsumer(t, ctx, network, "IDENTITYTEST_REFERENCE_MFA_LIST_BINARY",
				"^TestReferenceMFAListLoopback$", "IDENTITYTEST_REFERENCE_MFA_LIST_STDIN=1", "identitytest self MFA inventory verified")
		}
	}
	policyNamespace := c.PasswordSignin.Native.Profile.PolicyNamespace
	if fixture := extensions.trustedDeviceUse; fixture != nil {
		f.afterTOTPEnrollment = func(factor mfa.FactorID, secret []byte) {
			fixture.prove(t, ctx, f, features, client, network.URL, origin, factor, secret)
		}
	}
	if fixture := extensions.localePreferenceTrustedDeviceRead; fixture != nil {
		f.beforePasswordTOTP = func(cookies []*http.Cookie, csrf string) {
			fixture.prepare(t, ctx, features, client, network.URL, cookies, csrf)
		}
	}
	if fixture := extensions.mfaDevicePrivacyExport; fixture != nil {
		f.beforePasswordTOTP = func(cookies []*http.Cookie, csrf string) {
			sessions, err := features.Sessions()
			if err != nil {
				t.Fatal(err)
			}
			fixture.exportActor = organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
		}
		f.afterPasswordTOTP = func(factor mfa.FactorID, secret []byte, cookies []*http.Cookie, csrf string) {
			fixture.prove(t, ctx, f, features, c, client, network.URL, origin, factor, secret, cookies, csrf)
		}
	}
	if extensions.profileUpdateHTTP {
		f.afterEmailSignin = func(ctx context.Context, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
			proveReferenceProfileUpdate(t, ctx, client, network.URL, origin, cookies, csrf, user, c, deps, fresh, readSession)
		}
	}
	if witness := extensions.passwordTOTPLastLogin; witness != nil {
		previous := f.afterPasswordTOTP
		f.afterPasswordTOTP = func(factor mfa.FactorID, secret []byte, cookies []*http.Cookie, csrf string) {
			if previous != nil {
				previous(factor, secret, cookies, csrf)
			}
			witness.afterCompletion(t, ctx, f, features, cookies, csrf)
		}
	}
	if witness := extensions.canonicalSessionFamilyCache; witness != nil {
		f.afterEmailSignin = func(ctx context.Context, _ identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), _ func([]*http.Cookie) bool) {
			witness.prove(t, ctx, f, c, deps, stores, features, workerConfigs, referenceFamilyHTTPS{client: client, base: network.URL, origin: origin}, cookies, csrf, fresh)
		}
	}
	var changeJourney referencePasswordChangeJourney
	if extensions.passwordChangeLocalization != nil {
		changeJourney = extensions.passwordChangeLocalization
	}
	if extensions.passwordChangeRevokeOther != nil {
		changeJourney = extensions.passwordChangeRevokeOther
	}
	if extensions.signinOracleEmail != nil {
		changeJourney = extensions.signinOracleEmail
	}
	if witness := extensions.organizationMFAOTPBearer; witness != nil {
		f.organizationOTPBearerSelection = func(t *testing.T, ctx context.Context, user identity.UserID, factor mfa.FactorID, address string) {
			witness.ran = true
			proveReferenceOrganizationMFAOTPBearerSelection(t, ctx, f, c, deps, workerConfigs, config, workers, origin, messages, user, factor, address)
		}
	}
	proveReferenceRegistration(t, ctx, f, features, workers, client, network.URL, origin, policyNamespace, messages, calls, competing, changeScreens, changeJourney, extensions.mfaEnrollment, extensions.passwordMFA, extensions.emailAddressQueries, c.Email != nil && c.Email.Addresses != nil, extensions.oauthConfidentialOIDCLogout || extensions.oauthPublicOIDCLogout, extensions.mfaOTPReplacement, extensions.organizationMFAInvitationMine != nil || extensions.securityKeyAssertion != nil && extensions.securityKeyAssertion.adminReset, extensions.passwordRecovery)
	if passkeyAuditExport && !passkeyAuditExportProved {
		t.Fatal("selected export never ran with the original passkey/TOTP cookie")
	}
	if extensions.sessionSelfDeviceList {
		if err := stores.Close(ctx); err != nil {
			t.Fatal("close enabled inventory graph", err)
		}
		if extensions.sessionSelfRevoke {
			c.HTTPSession.SelfRevoke = false
		}
		if witness := extensions.canonicalSessionLifecycle; witness != nil {
			witness.disableHTTP(t, &c)
		}
		if witness := extensions.canonicalSessionCache; witness != nil {
			witness.disableHTTP(t, ctx, &c)
		}
		if extensions.sessionSelfRevokeSet {
			c.HTTPSession.SelfRevokeSet = nil
		}
		proveReferenceSelfDeviceInventoryDisabled(t, ctx, c, deps, config, workerConfigs)
	}
	if enforcementAdmission != nil && !enforcementAdmission.proven {
		t.Fatal("selected external enforcement admission consumer was skipped")
	}
	phoneTOTPRequired := extensions.phoneTOTP
	if fixture := extensions.trustedDeviceUse; fixture != nil && fixture.phone {
		phoneTOTPRequired = false
	}
	if phoneTOTPRequired && !*f.phoneTOTPCompleted {
		t.Fatal("selected phone TOTP consumer was skipped")
	}
	if extensions.phonePasswordReset && !*f.phoneResetCompleted {
		t.Fatal("selected phone reset consumer was skipped")
	}
	if receipt := extensions.deliveryReceipt; receipt != nil {
		receipt.prove(t, ctx, f, features)
	}
	// The native send-family cooldown survives consuming signin and logout
	// (otp/postgres/send_window.go). The unchanged incumbent browser scenario
	// exercises its fresh issuance in its own graph, not immediately after this one.
	if fixture := extensions.operationHooks; fixture != nil {
		fixture.proveSendRejected(t, ctx, f, features, client, network.URL, origin)
	}
	if fixture := extensions.emailOTPSendDelivery; fixture != nil {
		fixture.prove(t, ctx, f, features, workers, client, network.URL, origin, messages)
	} else if extensions.emailSignin != "" {
		proveReferenceEmailOTPSignin(t, ctx, f, features, workers, client, network.URL, origin, messages, extensions.emailSignin, extensions.emailSigninLocalization)
	}
	if fixture := extensions.operationHooks; fixture != nil {
		fixture.proveSendObserved(t)
	}
	if magic {
		if toolkit := extensions.magicLinkToolkit; toolkit != nil {
			toolkit.prove(t, ctx, f, network, workers)
			return
		}
		proveReferenceMagicLink(t, ctx, f, features, workers, client, network.URL, origin, messages, c, deps, len(protected) > 5 && protected[5], extensions.magicLinkLocale, extensions.magicLinkCaptcha, extensions.organizationMagicLinkRead, extensions.localePreferenceMagicLinkRead, extensions.localeMagicLinkWrite, extensions.magicLinkPersistentSession)
		if fixture := extensions.firstPasswordSource; fixture != nil {
			f.config = c
			fixture.prove(t, ctx, f, features, workers, client, network.URL, origin, messages)
		}
	}
}

func proveReferenceRegistration(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin, policyNamespace string, messages <-chan string, screens *atomic.Int32, competing bool, changeScreens *atomic.Int32, changeLocalization referencePasswordChangeJourney, enrollment bool, passwordMFA bool, queryEmail bool, composedEmailQueries bool, csrfCookie bool, replacement referenceOTPFactorReplacementHook, skipUnrelatedChangedSignupProbe bool, recoveryLogin ...bool) {
	t.Helper()
	wantSigninCookies := 1
	if csrfCookie {
		wantSigninCookies++
	}
	if f.config.HTTPSession != nil && f.config.HTTPSession.LastLoginMethod != nil {
		wantSigninCookies++
	}
	invoke := func(path string, body any, key string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, "POST", base+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if (f.passwordSigninLocalization && path == "/v1/password/signin") || (f.passwordSignupLocalization && path == "/v1/password/signup") {
			r.Header.Set("Accept-Language", "fi")
		}
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if err != nil || closeErr != nil || len(payload) > 16384 {
			t.Fatal("bounded response")
		}
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("credential response cacheable")
		}
		return response, payload
	}
	issue := func(method string) (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		input := map[string]any{"method": method}
		if method == "password" && f.passwordSigninPersistent {
			input["remember"] = true
		}
		r, p := invoke("/v1/session/preauth-issue", input, "", nil)
		var out sessionhttp.PreAuthResponse
		if r.StatusCode != 200 || json.Unmarshal(p, &out) != nil || !out.Issued {
			t.Fatal("original method initiation", r.StatusCode)
		}
		return out, r.Cookies()
	}
	flow, cookies := issue("signup")
	body := map[string]any{"flowID": string(flow.FlowID), "email": "registered@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/confirm"}
	// With operation hooks selected the HTTP signup budget holds one probe:
	// a hook-rejected signup replaces the rolled-back one (the kernel tests
	// prove a rolled-back outcome's observation).
	if h := f.operationHooks; h != nil {
		h.proveSignupRejected(t, ctx, f, func(key string) (*http.Response, []byte) { return invoke("/v1/password/signup", body, key, cookies) })
	} else {
		// Fail after password/factor/authorization initialization and issuer staging.
		// The sole native transaction must roll every business effect back together.
		if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION registration_fixture_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic registration rollback'; END $$;
	CREATE TRIGGER registration_fixture_fail BEFORE INSERT ON identity.delivery_intents FOR EACH ROW EXECUTE FUNCTION registration_fixture_fail()`); err != nil {
			t.Fatal(err)
		}
		failed, payload := invoke("/v1/password/signup", body, "registration-rollback-key", cookies)
		if failed.StatusCode == 200 || len(failed.Cookies()) != 0 || bytes.Contains(payload, []byte("synthetic-registration-password")) {
			t.Fatal("failed signup disclosed credentials or succeeded")
		}
		var effects int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users)+(SELECT count(*) FROM identity_password.credentials)+(SELECT count(*) FROM identity_mfa.factor_authorities)+(SELECT count(*) FROM authorization_subject_authorities)+(SELECT count(*) FROM identity.delivery_intents)+(SELECT count(*) FROM capability_identity_one_use)`).Scan(&effects); err != nil || effects != 0 {
			t.Fatal("signup rollback leaked account/authority/credential/delivery effects", effects, err)
		}
		if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER registration_fixture_fail ON identity.delivery_intents; DROP FUNCTION registration_fixture_fail()`); err != nil {
			t.Fatal(err)
		}
	}
	r, p := invoke("/v1/password/signup", body, "registration-original-key", cookies)
	var signup passwordhttp.SignupResponse
	if r.StatusCode != 200 || json.Unmarshal(p, &signup) != nil || !signup.VerificationRequired || signup.CommitOutcome != "committed" || len(r.Cookies()) != 0 {
		t.Fatal("native public signup", r.StatusCode, signup.Error, signup.CommitOutcome)
	}
	if f.passwordSignupLocalization {
		assertReferenceUnlocalizedPasswordSignupSuccess(t, r, p)
	}
	var users, passwords, factors, deliveries, grants int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity_password.credentials),(SELECT count(*) FROM identity_mfa.factor_authorities WHERE active_factors=0 AND version=1),(SELECT count(*) FROM identity.delivery_intents),(SELECT count(*) FROM capability_identity_one_use)`).Scan(&users, &passwords, &factors, &deliveries, &grants); err != nil || users != 1 || passwords != 1 || factors != 1 || deliveries != 1 || grants != 1 {
		t.Fatal("signup did not atomically create actual owners", err)
	}
	screened := screens.Load()
	wantScreens := int32(2)
	if f.operationHooks != nil {
		wantScreens = 1 // the rejected signup is never screened
	}
	if screened != wantScreens {
		t.Fatal("rollback and successful original signup were not screened exactly once each")
	}
	r, p = invoke("/v1/password/signup", body, "registration-original-key", cookies)
	var replay passwordhttp.SignupResponse
	if r.StatusCode != 200 || json.Unmarshal(p, &replay) != nil || !replay.Replayed || replay.CommandID != signup.CommandID || screens.Load() != screened || len(r.Cookies()) != 0 {
		t.Fatal("keyed signup replay regenerated effects", r.StatusCode)
	}
	if h := f.operationHooks; h != nil {
		h.proveSignupObserved(t, signup.CommandID)
	}
	if f.passwordSignupLocalization {
		assertReferenceUnlocalizedPasswordSignupSuccess(t, r, p)
	}
	if !skipUnrelatedChangedSignupProbe {
		changed := map[string]any{"flowID": string(flow.FlowID), "email": "changed@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/confirm"}
		r, p = invoke("/v1/password/signup", changed, "registration-original-key", cookies)
		if r.StatusCode == 200 {
			t.Fatal("changed keyed signup replaced original input")
		}
		if f.passwordSignupLocalization {
			assertReferenceLocalizedPasswordSignupConflict(t, r, p)
		}
	}
	login, loginCookies := issue("password")
	loginBody := map[string]any{"flowID": string(login.FlowID), "identifier": "registered@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}
	if f.passwordSigninPersistent {
		loginBody["remember"] = true
	}
	r, p = invoke("/v1/password/signin", loginBody, "", loginCookies)
	if r.StatusCode == 200 || len(r.Cookies()) != 0 {
		t.Fatal("unverified registration authenticated")
	}
	if f.passwordSigninLocalization {
		assertReferenceLocalizedPasswordSigninDenial(t, r, p)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("actual encrypted delivery", err)
	}
	var link string
	select {
	case link = <-messages:
	case <-ctx.Done():
		t.Fatal("delivery absent")
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" {
		t.Fatal("invalid delivered link")
	}
	token := u.Query().Get("token")
	if token == "" {
		t.Fatal("native issuer token absent")
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	confirmationBody := map[string]string{"token": token, "callback": origin + "/confirm", "commandID": string(command)}
	wrong := map[string]string{"token": token, "callback": origin + "/foreign", "commandID": string(command)}
	r, p = invoke("/v1/email/verification-confirm", wrong, "", nil)
	if r.StatusCode == 200 || len(r.Cookies()) != 0 || bytes.Contains(p, []byte(token)) {
		t.Fatal("foreign callback reached confirmation")
	}
	r, p = invoke("/v1/email/verification-confirm", confirmationBody, "", nil)
	var confirmed emailhttp.ConfirmationResponse
	if r.StatusCode != 200 || json.Unmarshal(p, &confirmed) != nil || !confirmed.Confirmed || confirmed.Address == nil || confirmed.Replayed || len(r.Cookies()) != 0 || bytes.Contains(p, []byte(token)) {
		t.Fatal("public native confirmation", r.StatusCode)
	}
	r, p = invoke("/v1/email/verification-confirm", confirmationBody, "", nil)
	var repeated emailhttp.ConfirmationResponse
	if r.StatusCode != 200 || json.Unmarshal(p, &repeated) != nil || !repeated.Confirmed || !repeated.Replayed || repeated.Address != nil || len(r.Cookies()) != 0 {
		t.Fatal("confirmation replay disclosed/reconsumed", r.StatusCode)
	}
	if confirmed.Recovery == nil {
		t.Fatal("committed confirmation lost recovery correlation")
	}
	correlation := confirmed.Recovery
	recovery, err := email.NewVerificationRecovery(identity.RecoveryQuery{CommandID: confirmed.CommandID, TenantID: correlation.TenantID, UserID: correlation.UserID, RecordID: correlation.RecordID, ActorID: correlation.ActorID, ActorKind: correlation.ActorKind, OperationID: "identity.email.verification-confirm"})
	if err != nil {
		t.Fatal(err)
	}
	confirmationOwner, err := features.RegistrationVerification()
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: authorization.TenantID(otpTenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Action: "identity.email.verification-confirm", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(correlation.UserID)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	recovered, err := confirmationOwner.VerificationRecover(ctx, email.VerificationRecoveryRequest{Recovery: recovery, Caller: caller})
	if err != nil || recovered.Validate() != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Recovery != recovery {
		t.Fatal("selected typed confirmation recovery", err)
	}
	foreign := caller
	foreign.Request.Tenant = "foreign-tenant"
	if _, err := confirmationOwner.VerificationRecover(ctx, email.VerificationRecoveryRequest{Recovery: recovery, Caller: foreign}); err == nil {
		t.Fatal("foreign tenant disclosed confirmation recovery")
	}
	var verified, consumed, charges, confirmationRows int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.identifiers WHERE verified),(SELECT COALESCE(sum(uses),0) FROM capability_identity_one_use),(SELECT count(*) FROM risk_store.counter_charges)`).Scan(&verified, &consumed, &charges); err != nil || verified != 1 || consumed != 1 || charges != 1 {
		t.Fatal("confirmation atomic effects/replay", err)
	}
	login, loginCookies = issue("password")
	var policyAuthorities int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM authorization_subject_authorities WHERE tenant_id=$1 AND policy_namespace=$2`, otpTenant, policyNamespace).Scan(&policyAuthorities); err != nil || policyAuthorities != 1 {
		t.Fatal("new registration has no native authorization authority for signin", policyAuthorities, err)
	}
	loginBody["flowID"] = string(login.FlowID)
	r, p = invoke("/v1/password/signin", loginBody, "", loginCookies)
	var signed passwordhttp.SigninResponse
	if r.StatusCode != 200 || json.Unmarshal(p, &signed) != nil || signed.CommitOutcome != "committed" || signed.SessionID == "" || len(r.Cookies()) != wantSigninCookies {
		t.Fatal("verified registration did not produce usable login", r.StatusCode, signed.CommitOutcome, signed.Error, signed.CommandID != "", signed.SessionID != "")
	}
	if f.passwordSigninLocalization {
		assertReferenceUnlocalizedPasswordSigninSuccess(t, r, p)
	}
	if queryEmail {
		proveReferenceEmailQueries(t, ctx, f, features, r.Cookies(), correlation.UserID, identity.IdentifierID(correlation.RecordID), composedEmailQueries)
	}
	if f.afterEmailQueries != nil {
		f.afterEmailQueries(r.Cookies(), correlation.UserID, identity.IdentifierID(correlation.RecordID))
	}
	if f.adminEmailGrant != nil && !f.adminEmailGrant.removal {
		proveAdministrativeEmailReads(t, ctx, f, features, workers, client, base, origin, messages, invoke, issue, r.Cookies(), r.Header.Get("X-CSRF-Token"), signed.SessionID, correlation.UserID)
		return
	}
	if f.emailQueriesStandalone {
		return
	} // This profile deliberately has no HTTP session/logout routes.
	if fixture, ok := ctx.Value(referencePasswordTOTPLocaleContextKey{}).(*referencePasswordTOTPLocaleWriteFixture); ok && fixture.selected {
		fixture.provePasswordNotSelected(t, ctx, features, correlation.UserID, client, base, r.Cookies(), r.Header.Get("X-CSRF-Token"))
	}
	if witness, ok := ctx.Value(passwordTOTPLastLoginContextKey{}).(*passwordTOTPLastLoginFixture); ok {
		witness.beforeEnrollment(t, ctx, f, features, client, base, origin, correlation.UserID, r.Cookies(), r.Header.Get("X-CSRF-Token"))
	}
	if witness, ok := ctx.Value(referenceMFALastLoginContextKey{}).(*referenceMFALastLoginWitness); ok {
		witness.consent(t, ctx, f, features, correlation.UserID, r.Cookies(), r.Header.Get("X-CSRF-Token"))
	}
	if f.afterEmailSignin != nil {
		freshLogin := func(address ...string) ([]*http.Cookie, string) {
			flow, deviceCookies := issue("password")
			body := make(map[string]any, len(loginBody))
			for k, v := range loginBody {
				body[k] = v
			}
			body["flowID"] = string(flow.FlowID)
			if len(address) > 1 {
				t.Fatal("ambiguous genuine login address")
			}
			if len(address) == 1 {
				body["identifier"] = address[0]
			}
			response, payload := invoke("/v1/password/signin", body, "", deviceCookies)
			var login passwordhttp.SigninResponse
			if response.StatusCode != 200 || json.Unmarshal(payload, &login) != nil || !login.SignedIn || len(response.Cookies()) != wantSigninCookies {
				t.Fatal("fresh genuine login after email authority change", response.StatusCode, login.Error)
			}
			cookies := response.Cookies()
			if f.freshLoginKeepsDevice {
				for _, cookie := range deviceCookies {
					if cookie.Name == "__Host-identity_device" {
						cookies = append(cookies, cookie)
					}
				}
			}
			return cookies, response.Header.Get("X-CSRF-Token")
		}
		readSession := func(cookies []*http.Cookie) bool {
			request, err := http.NewRequestWithContext(ctx, "GET", base+"/v1/session/get", nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, cookie := range cookies {
				request.AddCookie(cookie)
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatal("actual saved-session read", err)
			}
			payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
			closed := response.Body.Close()
			var current sessionhttp.GetResponse
			if err != nil || closed != nil || len(payload) > 16384 || json.Unmarshal(payload, &current) != nil {
				t.Fatal("saved-session response cleanup/shape")
			}
			if !current.Authenticated && (current.Principal != nil || current.Session != nil) {
				t.Fatal("denied session disclosed authentication")
			}
			return response.StatusCode == http.StatusOK && current.Authenticated && current.Session != nil
		}
		f.afterEmailSignin(ctx, correlation.UserID, r.Cookies(), r.Header.Get("X-CSRF-Token"), freshLogin, readSession)
		return
	}
	if f.mfaOTPEnrollment {
		replaced := false
		var replace func(mfa.FactorUpdateRequest, [][]*http.Cookie)
		if replacement != nil {
			replace = func(request mfa.FactorUpdateRequest, cookies [][]*http.Cookie) {
				replacement(t, ctx, referenceOTPFactorReplacementJourney{Stores: f, Features: features, Workers: workers, Client: client, Base: base, Messages: messages, Request: request, SourceCookies: cookies})
				replaced = true
			}
		}
		proveReferenceMFAOTPEnrollment(t, ctx, f, features, workers, client, base, origin, r.Cookies(), r.Header.Get("X-CSRF-Token"), messages, delivery.ChannelEmail, identity.IdentifierID(correlation.RecordID), replace)
		if replacement != nil && !replaced {
			t.Fatal("OTP replacement handoff never reached the genuine pre-rename action proof")
		}
		return
	}
	if enrollment {
		if f.regenerationDenials || f.factorManagementDenials || f.factorRemoval || strings.HasSuffix(f.replacementContinuationDenial, "other-session") {
			secondFlow, secondCookies := issue("password")
			secondBody := map[string]any{}
			for key, value := range loginBody {
				secondBody[key] = value
			}
			secondBody["flowID"] = string(secondFlow.FlowID)
			second, payload := invoke("/v1/password/signin", secondBody, "", secondCookies)
			var other passwordhttp.SigninResponse
			if second.StatusCode != 200 || json.Unmarshal(payload, &other) != nil || !other.SignedIn || other.SessionID == signed.SessionID || len(second.Cookies()) != 1 {
				t.Fatal("second genuine source session unavailable")
			}
			f.secondBearer, f.secondCSRF = second.Cookies()[0].Value, second.Header.Get("X-CSRF-Token")
		}
		if f.factorRemovalReset {
			f.afterFactorRemoval = func(ctx context.Context, user identity.UserID) {
				proveReferenceEmailResetAfterRemoval(t, ctx, f, features, workers, client, base, origin, loginCookies, messages, user)
			}
		}
		proveReferenceMFAEnrollment(t, ctx, f, features, client, base, origin, referenceSessionCookies(r.Cookies()), r.Header.Get("X-CSRF-Token"), signed.SessionID, passwordMFA, recoveryLogin...)
		return
	}
	if changeScreens != nil {
		cookies, csrf := append(loginCookies, r.Cookies()...), r.Header.Get("X-CSRF-Token")
		if changeLocalization != nil {
			changeLocalization.prove(t, ctx, f, features, client, base, origin, cookies, csrf, correlation.UserID, changeScreens)
			return
		}
		proveReferencePasswordProtection(t, ctx, f, features, client, base, origin, cookies, csrf, changeScreens)
		return
	}
	logoutID := proveRegistrationSessionLogout(t, ctx, client, base, origin, r.Cookies(), r.Header.Get("X-CSRF-Token"), signed.SessionID, f, features)
	commandBytes, err := base64.RawURLEncoding.DecodeString(string(logoutID))
	if err != nil {
		t.Fatal("logout command identity malformed")
	}
	var revocations, audits, events int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.session_revocations WHERE command_id=$1),(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, commandBytes).Scan(&revocations, &audits, &events); err != nil || revocations != 1 || audits != 1 || events != 1 {
		t.Fatal("logout omitted or repeated protected effects", err)
	}
	if screens.Load() != screened {
		t.Fatal("confirmation/login repeated password creation screening")
	}
	if !competing {
		// A distinct real account supplies the rollback grant. Proven abort retires
		// that grant; it must never be reissued by resetting fixture state.
		flow, cookies = issue("signup")
		body["flowID"], body["email"] = string(flow.FlowID), "rollback@example.invalid"
		r, p = invoke("/v1/password/signup", body, "confirmation-rollback-signup", cookies)
		if r.StatusCode != 200 || json.Unmarshal(p, &signup) != nil || signup.CommitOutcome != "committed" {
			t.Fatal("rollback account signup", r.StatusCode)
		}
		if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
			t.Fatal(err)
		}
		select {
		case link = <-messages:
		case <-ctx.Done():
			t.Fatal("rollback delivery absent")
		}
		u, err = url.Parse(link)
		if err != nil {
			t.Fatal("invalid rollback delivery")
		}
		token = u.Query().Get("token")
		command, err = identity.NewCommandID()
		if err != nil || token == "" {
			t.Fatal("rollback proof or command absent")
		}
		confirmationBody["token"], confirmationBody["commandID"] = token, string(command)
		if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION confirmation_fixture_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic confirmation rollback'; END $$;
CREATE TRIGGER confirmation_fixture_fail BEFORE INSERT ON identity.email_verifications FOR EACH ROW EXECUTE FUNCTION confirmation_fixture_fail()`); err != nil {
			t.Fatal(err)
		}
		r, p = invoke("/v1/email/verification-confirm", confirmationBody, "", nil)
		if r.StatusCode == 200 || len(r.Cookies()) != 0 || bytes.Contains(p, []byte(token)) {
			t.Fatal("failed confirmation disclosed credentials or succeeded")
		}
		// Failed protected attempts remain charged to prevent unlimited retries.
		// The first account stays verified; the failed grant has no committed use.
		var abortedCharges, released int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.identifiers WHERE verified),(SELECT COALESCE(sum(uses),0) FROM capability_identity_one_use),(SELECT count(*) FROM identity.email_verifications),(SELECT count(*) FROM risk_store.counter_charges),(SELECT count(*) FROM risk_store.counter_charges r JOIN identity.commands c USING(command_id) WHERE c.state='aborted'),(SELECT count(*) FROM capability_identity_one_use WHERE state='released' AND uses=0)`).Scan(&verified, &consumed, &confirmationRows, &charges, &abortedCharges, &released); err != nil || verified != 1 || consumed != 1 || confirmationRows != 1 || charges != 2 || abortedCharges != 1 || released != 1 {
			t.Fatal("confirmation rollback lost atomic effects or attempt custody", verified, consumed, confirmationRows, charges, abortedCharges, released, err)
		}
		if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER confirmation_fixture_fail ON identity.email_verifications; DROP FUNCTION confirmation_fixture_fail()`); err != nil {
			t.Fatal(err)
		}
		r, _ = invoke("/v1/email/verification-confirm", confirmationBody, "", nil)
		if r.StatusCode == 200 || len(r.Cookies()) != 0 {
			t.Fatal("aborted confirmation proof revived")
		}
		return
	}
	// Competing public native commands share the exact delivered grant, not a
	// test-created reservation. Only one may commit its proof and address effects.
	flow, cookies = issue("signup")
	body["flowID"], body["email"] = string(flow.FlowID), "competing@example.invalid"
	r, p = invoke("/v1/password/signup", body, "competing-confirmation-signup", cookies)
	if r.StatusCode != 200 || json.Unmarshal(p, &signup) != nil || signup.CommitOutcome != "committed" {
		t.Fatal("competing account signup", r.StatusCode)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case link = <-messages:
	case <-ctx.Done():
		t.Fatal("competing delivery absent")
	}
	u, err = url.Parse(link)
	if err != nil {
		t.Fatal("invalid competing delivery")
	}
	proof, err := capability.ParseProof(u.Query().Get("token"), capability.DefaultLimits())
	if err != nil {
		t.Fatal("competing delivered proof invalid")
	}
	callback, err := url.Parse(origin + "/confirm")
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Resource.ID = ""
	caller.Request.Environment.Time = time.Now().UTC()
	type attemptResult struct {
		out email.VerificationConfirmResult
		err error
	}
	completed := make(chan attemptResult, 2)
	start := make(chan struct{})
	for range 2 {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		request := email.VerificationConfirmRequest{TenantID: otpTenant, CommandID: id, Token: proof, Callback: *callback, Network: "127.0.0.1", Caller: caller}
		request.Caller.CorrelationID = string(id)
		go func() {
			<-start
			out, err := confirmationOwner.VerificationConfirm(ctx, request)
			completed <- attemptResult{out: out, err: err}
		}()
	}
	close(start)
	winners := 0
	for range 2 {
		select {
		case result := <-completed:
			if result.err == nil && result.out.Outcome == identity.CommitOutcomeCommitted {
				winners++
			} else if result.out.Outcome == identity.CommitOutcomeCommitted || result.out.Address != (identity.IdentifierProjection{}) {
				t.Fatal("losing command disclosed successful effects")
			}
		case <-ctx.Done():
			t.Fatal("competing native confirmation did not terminate")
		}
	}
	if winners != 1 {
		t.Fatal("competing proof had no unique committed owner", winners)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.identifiers WHERE verified),(SELECT COALESCE(sum(uses),0) FROM capability_identity_one_use),(SELECT count(*) FROM identity.email_verifications)`).Scan(&verified, &consumed, &confirmationRows); err != nil || verified != 2 || consumed != 2 || confirmationRows != 2 {
		t.Fatal("competing confirmation duplicated or lost protected effects", err)
	}
}

func proveReferenceClientMutationSignout(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	if client == nil || csrf == "" {
		t.Fatal("managed-client signout requires its genuine browser and stored synchronizer")
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/session/signout", strings.NewReader("{}"))
	if err != nil {
		t.Fatal("construct ordinary managed-client browser signout")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", origin)
	request.Header.Set("X-CSRF-Token", csrf)
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response, err := browser.Do(request)
	if err != nil {
		t.Fatal("ordinary managed-client browser signout transport failed")
	}
	payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
	closeErr := response.Body.Close()
	if response.StatusCode != http.StatusOK || readErr != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("ordinary managed-client browser signout failed or exceeded its bounded response")
	}
	if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
		t.Fatal("ordinary managed-client browser signout did not use verified HTTPS")
	}
	var result sessionhttp.SignOutResponse
	if json.Unmarshal(payload, &result) != nil || !result.SignedOut || result.CommitOutcome != "committed" || result.CommandID == "" {
		t.Fatal("ordinary managed-client browser signout did not commit its native revocation")
	}
	deletions := response.Cookies()
	if len(deletions) != 1 || deletions[0].Name != "__Host-session" || deletions[0].MaxAge != -1 || deletions[0].Value != "" || !deletions[0].Secure || !deletions[0].HttpOnly || deletions[0].Domain != "" || deletions[0].Path != "/" {
		t.Fatal("ordinary managed-client browser signout did not clear its exact host-only session cookie")
	}
}

func proveRegistrationSessionLogout(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf, sessionID string, f liveStores, features reference.FeatureSet) identity.CommandID {
	t.Helper()
	call := func(method, path, token string) (*http.Response, []byte) {
		var body io.Reader
		if method == "POST" {
			body = strings.NewReader("{}")
		}
		r, err := http.NewRequestWithContext(ctx, method, base+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if method == "POST" {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", origin)
		}
		if token != "" {
			r.Header.Set("X-CSRF-Token", token)
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if err != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("unbounded/cacheable session response")
		}
		return response, payload
	}
	r, p := call("GET", "/v1/session/get", "")
	var read sessionhttp.GetResponse
	if r.StatusCode != 200 || json.Unmarshal(p, &read) != nil || !read.Authenticated || read.Session == nil || read.Session.ID != sessionID {
		t.Fatal("new login session not readable", r.StatusCode)
	}
	r, _ = call("POST", "/v1/session/signout", "")
	if r.StatusCode != 403 || len(r.Cookies()) != 0 {
		t.Fatal("active logout bypassed CSRF or cleared cookie", r.StatusCode)
	}
	r, p = call("GET", "/v1/session/get", "")
	read = sessionhttp.GetResponse{}
	if r.StatusCode != 200 || json.Unmarshal(p, &read) != nil || !read.Authenticated {
		t.Fatal("CSRF denial revoked session")
	}
	if csrf == "" {
		t.Fatal("login did not deliver synchronizer token")
	}
	owner, err := features.Sessions()
	if err != nil {
		t.Fatal("selected native session port absent", err)
	}
	recoverOutcome := func(result sessionhttp.SignOutResponse, want identity.CommitOutcome) {
		t.Helper()
		if result.Recovery == nil || result.Recovery.CommandID != result.CommandID || result.Recovery.TenantID != otpTenant || result.Recovery.RecordID != sessionID {
			t.Fatal("logout lost original recovery scope")
		}
		q := result.Recovery
		query := identity.RecoveryQuery{CommandID: q.CommandID, TenantID: q.TenantID, UserID: q.UserID, AnonymousFlowID: q.AnonymousFlowID, ActorID: q.ActorID, ActorKind: q.ActorKind, OperationID: q.OperationID, RecordID: q.RecordID, LinkMode: q.LinkMode}
		caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Subject: authorization.Subject{ID: authorization.SubjectID(q.ActorID), Kind: q.ActorKind}, Action: authorization.Action(q.OperationID), Tenant: authorization.TenantID(q.TenantID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(q.UserID)}}}
		historical, err := owner.RecoverSignOut(ctx, query, caller)
		var unavailable identity.UnavailableError
		errorMatches := err == nil
		if want == identity.CommitOutcomeNotCommitted {
			// Terminal dependency-failure history preserves its original error,
			// not a fabricated successful recovery or permission to reexecute.
			errorMatches = errors.As(err, &unavailable)
		}
		if !errorMatches || historical.Outcome != want || historical.Binding.CommandID != query.CommandID || historical.Binding.RecordID != sessionID {
			t.Fatal("selected logout recovery lost terminal history", err)
		}
		foreign := caller
		foreign.Request.Tenant = "foreign-tenant"
		if _, err := owner.RecoverSignOut(ctx, query, foreign); err == nil {
			t.Fatal("foreign tenant acquired logout history")
		}
	}
	// Reject the downstream lifecycle binding after the native revocation has
	// been staged. No cookie clearing or successful effect may escape rollback.
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION public.session_fixture_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic session rollback'; END $$;
CREATE TRIGGER session_fixture_fail BEFORE INSERT ON public.identity_outbox_bindings FOR EACH ROW EXECUTE FUNCTION public.session_fixture_fail()`); err != nil {
		t.Fatal("session failure fixture", err)
	}
	cleanup := func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := f.pool.Raw().Exec(bounded, `DROP TRIGGER IF EXISTS session_fixture_fail ON public.identity_outbox_bindings; DROP FUNCTION IF EXISTS public.session_fixture_fail()`); err != nil {
			t.Error("session failure fixture cleanup", err)
		}
	}
	t.Cleanup(cleanup)
	r, p = call("POST", "/v1/session/signout", csrf)
	var aborted sessionhttp.SignOutResponse
	if json.Unmarshal(p, &aborted) != nil || r.StatusCode != 503 || aborted.CommitOutcome != "not_committed" || aborted.SignedOut || len(r.Cookies()) != 0 {
		t.Fatal("failed lifecycle falsely cleared logout", r.StatusCode, aborted.CommitOutcome, aborted.Error, "signed-out", aborted.SignedOut, "cookies", len(r.Cookies()))
	}
	cleanup()
	abortedID, err := base64.RawURLEncoding.DecodeString(string(aborted.CommandID))
	if err != nil {
		t.Fatal("aborted logout lost command identity")
	}
	var transitions, successfulAudits, lifecycle int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.session_revocations WHERE command_id=$1),(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.outcome=$2),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, abortedID, int64(audit.OutcomeSucceeded)).Scan(&transitions, &successfulAudits, &lifecycle); err != nil || transitions != 0 || successfulAudits != 0 || lifecycle != 0 {
		t.Fatal("failed lifecycle leaked successful protected effects", err)
	}
	recoverOutcome(aborted, identity.CommitOutcomeNotCommitted)
	r, p = call("GET", "/v1/session/get", "")
	read = sessionhttp.GetResponse{}
	if json.Unmarshal(p, &read) != nil || r.StatusCode != 200 || !read.Authenticated {
		t.Fatal("failed lifecycle revoked active session")
	}
	r, p = call("POST", "/v1/session/signout", csrf)
	var logout sessionhttp.SignOutResponse
	decodeErr := json.Unmarshal(p, &logout)
	deletions := r.Cookies()
	cleared := len(deletions) == 1 && deletions[0].MaxAge == -1
	if f.config.HTTPSession != nil && f.config.HTTPSession.Refresh != nil {
		// The shared signout route now owns the additional refresh cookie
		// scope, even when the baseline password session did not rotate.
		sessionCookie, err := f.config.Session.Native.Cookie.DeletionAttributes()
		if err != nil {
			t.Fatal(err)
		}
		csrfCookie, err := f.config.HTTPSession.Refresh.CSRFCookie.DeletionAttributes()
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]bool{sessionCookie.Name: true, csrfCookie.Name: true}
		cleared = len(deletions) == len(want)
		for _, cookie := range deletions {
			cleared = cleared && want[cookie.Name] && cookie.MaxAge == -1 && cookie.Value == "" && cookie.Secure && cookie.Domain == "" && cookie.Path == "/"
			delete(want, cookie.Name)
		}
		cleared = cleared && len(want) == 0
	}
	if r.StatusCode != 200 || decodeErr != nil || !logout.SignedOut || logout.CommitOutcome != "committed" || !cleared {
		var shape map[string]json.RawMessage
		_ = json.Unmarshal(p, &shape)
		keys := make([]string, 0, len(shape))
		for key := range shape {
			keys = append(keys, key)
		}
		t.Fatal("native logout failed", r.StatusCode, logout.Error, logout.CommitOutcome, "JSON", json.Valid(p), "decode", decodeErr != nil, "fields", keys, "bytes", len(p))
	}
	recoverOutcome(logout, identity.CommitOutcomeCommitted)
	command := logout.CommandID
	r, p = call("GET", "/v1/session/get", "")
	read = sessionhttp.GetResponse{}
	if r.StatusCode != 200 || json.Unmarshal(p, &read) != nil || read.Authenticated || read.Session != nil || read.Principal != nil {
		t.Fatal("revoked session still authenticated")
	}
	r, p = call("POST", "/v1/session/signout", "")
	logout = sessionhttp.SignOutResponse{}
	if r.StatusCode != 200 || json.Unmarshal(p, &logout) != nil || !logout.SignedOut {
		t.Fatal("repeated logout was not neutral", r.StatusCode)
	}
	return command
}

// resumeReferenceMigrationApply retries only the exact original operator
// request after a bounded transient outcome. PrimaryTimeout bounds the whole
// multi-batch apply, so on a loaded machine the deadline can land on a batch
// commit (Unknown), before execution (Pending) or on the lock (Locked). Each
// batch is durable and command-attributed, so the same command resumes its
// exact prefix; the plan, its checks and every native deadline stay unchanged.
// Dirty, incompatible and applied outcomes are returned as they are.
func resumeReferenceMigrationApply(t *testing.T, ctx context.Context, stores reference.StoreSet, request reference.ReferenceMigrationApplyRequest, result reference.ReferenceMigrationApplyResult, err error) (reference.ReferenceMigrationApplyResult, error) {
	t.Helper()
	for attempt := 1; attempt <= 20 && err != nil && ctx.Err() == nil; attempt++ {
		state := result.Result.State()
		if state != reference.MigrationApplyUnknown && state != reference.MigrationApplyPending && state != reference.MigrationApplyLocked {
			break
		}
		t.Log("resuming original migration plan after bounded outcome", state, "attempt", attempt)
		result, err = stores.ReferenceMigrationApply(ctx, request)
	}
	return result, err
}

// writeTriggerGuardProposals appends each unguarded trigger's creating step
// and guard literal. Report-only: problems are logged, never failures, so a
// required journey gains no new failure mode.
func writeTriggerGuardProposals(t *testing.T, ctx context.Context, stores reference.StoreSet, out string) {
	t.Helper()
	proposals, err := stores.TriggerGuardProposalsForTest(ctx)
	if err != nil {
		t.Log("trigger guard proposals", err)
		return
	}
	file, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Log(err)
		return
	}
	defer file.Close()
	for _, proposal := range proposals {
		if _, err := file.WriteString(proposal + "\n"); err != nil {
			t.Log(err)
			return
		}
	}
}
