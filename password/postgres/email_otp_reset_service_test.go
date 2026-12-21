package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestEmailOTPResetRequiresActualNativeComposition(t *testing.T) {
	if service, err := NewEmailOTPResetService(nil, EmailOTPResetConfig{}); err == nil || service != nil {
		t.Fatal("missing native request/completion owners enabled selected reset")
	}
	for _, service := range []*EmailOTPResetService{nil, {}} {
		if result, err := service.Send(context.Background(), otp.SendRequest{}); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("unconfigured send reported commitment")
		}
		if result, err := service.PasswordReset(context.Background(), otp.PasswordResetRequest{}); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("unconfigured completion reported commitment")
		}
		if result, err := service.RecoverPasswordReset(context.Background(), otp.PasswordResetRecoveryRequest{}); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("unconfigured recovery reported commitment")
		}
		if user, challenge, lifetime, err := service.PasswordResetCompletionRateSource(context.Background(), "tenant", otp.SendFlow{}, "", authorization.DecisionContext{}); err == nil || user != "" || challenge != "" || lifetime != 0 {
			t.Fatal("unconfigured source exposed completion authority")
		}
	}
}

func emailOTPResetCompositionFixture(t *testing.T) (*ResetService, EmailOTPResetConfig) {
	t.Helper()
	keys, err := keyring.New(map[string][]byte{"selected-envelope": bytes.Repeat([]byte{0x71}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	mail, err := deliverypg.NewContributor(deliverypg.ContributorConfig{Deployment: "selected-reset", CurrentDigestKeyVersion: 1, RetainedDigestKeys: map[uint32][32]byte{1: {0x72}}, ActiveEnvelopeKeyID: "selected-envelope", PreparationTimeout: time.Second, ProviderProfiles: map[uint64]deliverypg.ProviderProfile{1: {Provider: "synthetic-mail", PolicyVersion: 1}}}, crypto)
	if err != nil {
		t.Fatal(err)
	}
	codec, err := otppg.NewAttemptCodec(otppg.AttemptCodecConfig{WrappingKeys: map[string][]byte{"selected-attempt": bytes.Repeat([]byte{0x73}, 32)}, CurrentWrappingKey: "selected-attempt", AttemptKeys: map[uint32][32]byte{1: {0x74}}, CodeKeys: map[uint32][32]byte{1: {0x75}}, CurrentCodeKeyVersion: 1, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	code, err := otp.NewCodeProfile(otp.CodeProfileSpec{Purpose: otp.PurposePasswordReset, Alphabet: "0123456789", Length: 6, TTL: time.Minute, ResendInterval: 30 * time.Second, MaximumSends: 3, Attempts: 3, Replacement: otp.ReplacePrevious})
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := otp.NewAttemptPolicy(code, otp.CheckPolicySpec{LockoutAfter: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	cookieKey := bytes.Repeat([]byte{0x76}, 32)
	flowKey, err := session.NewDigestKey(3, cookieKey)
	if err != nil {
		t.Fatal(err)
	}
	baseConfig := ResetConfig{GlobalAuthorityID: "selected-reset", AuthorizationNamespace: "users", Session: sessionpg.Config{Schema: "sessions", MaximumDuration: time.Second}, Profile: password.ResetProfileConfig{Issuer: "https://identity.example.invalid", Audience: "selected-reset", MaximumLifetime: 2 * time.Minute, Callbacks: []string{"https://identity.example.invalid/reset"}, CurrentBindingKeyVersion: 1, RetainedBindingKeys: map[uint32][32]byte{1: {0x77}}}}
	base := &ResetService{config: func() ResetConfig { return baseConfig }, request: &resetRequestRuntime{config: ResetRequestConfig{Lifetime: time.Minute}, profile: [32]byte{0x78}, delivery: resetRequestDeliveryPreparation{owner: mail}}}
	config := EmailOTPResetConfig{ConfigurationID: "selected-reset-v1", CallbackURL: baseConfig.Profile.Callbacks[0], FlowKeys: []session.DigestKey{flowKey}, IdentifierKey: [32]byte{0x79}, AttemptKeyVersion: 1, Issuance: otppg.EmailPasswordResetIssuerConfig{Store: otppg.ContributorConfig{Schema: "otp", GlobalAuthorityID: baseConfig.GlobalAuthorityID, UserPolicyNamespace: baseConfig.AuthorizationNamespace, Codec: codec, LockoutKey: [32]byte{0x7a}, PreAuth: baseConfig.Session, PreAuthCookieKeys: map[uint32][]byte{3: cookieKey}}, Policy: attempt, TemplateID: "reset-code", TemplateVersion: 1, ProviderVersion: 1, LocaleChain: []string{"en"}, Templates: []delivery.Template{{ID: "reset-code", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", RequiredVariables: []string{"code"}, VariableSchema: []delivery.VariableSchema{{Name: "code", Kind: "code", Sensitive: true}}, MaxRenderedBytes: 128, Subject: "Reset", Body: "{{.code}}", ContentType: "text/plain"}}}}
	return base, config
}

func TestEmailOTPResetCompositionUsesActualNativeCodeOwner(t *testing.T) {
	base, config := emailOTPResetCompositionFixture(t)
	owner, err := NewEmailOTPResetService(base, config)
	if err != nil {
		t.Fatal("actual native code owner did not compose", err)
	}
	codeOwner, err := owner.codes.NewEmailPasswordResetContributor()
	if err != nil {
		t.Fatal(err)
	}
	phase := &resetCompletionPhase{selection: &emailOTPResetCompletion{service: owner, otp: codeOwner}}
	if _, err := kernel.NewContributorRegistry([]kernel.Contributor{phase, codeOwner}); err != nil {
		t.Fatal("selected password and actual consuming code owners conflict", err)
	}
	config.FlowKeys[0] = session.DigestKey{}
	if owner.config.FlowKeys[0] == (session.DigestKey{}) {
		t.Fatal("caller mutation replaced retained browser key")
	}
	for _, value := range []any{config, owner} {
		if !strings.Contains(fmt.Sprintf("%+v", value), "redacted") {
			t.Fatal("selected composition diagnostics are not redacted")
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("selected secret composition serialized")
		}
	}
}

func TestEmailOTPResetCompositionRejectsIncompatibleOwners(t *testing.T) {
	for _, change := range []struct {
		name  string
		apply func(*ResetService, *EmailOTPResetConfig)
	}{
		{"foreign-preauth", func(_ *ResetService, c *EmailOTPResetConfig) { c.Issuance.Store.PreAuth.Schema = "foreign" }},
		{"foreign-directory", func(_ *ResetService, c *EmailOTPResetConfig) { c.Issuance.Store.GlobalAuthorityID = "foreign" }},
		{"foreign-policy", func(_ *ResetService, c *EmailOTPResetConfig) { c.Issuance.Store.UserPolicyNamespace = "foreign" }},
		{"foreign-browser-key", func(_ *ResetService, c *EmailOTPResetConfig) {
			c.Issuance.Store.PreAuthCookieKeys[3] = bytes.Repeat([]byte{0x7b}, 32)
		}},
		{"caller-delivery", func(b *ResetService, c *EmailOTPResetConfig) { c.Issuance.Delivery = b.request.delivery.owner }},
		{"captcha-profile", func(b *ResetService, _ *EmailOTPResetConfig) { b.requestCaptcha = &ResetRequestCaptchaConfig{} }},
		{"excess-lifetime", func(b *ResetService, _ *EmailOTPResetConfig) { b.request.config.Lifetime = 11 * time.Minute }},
	} {
		t.Run(change.name, func(t *testing.T) {
			base, config := emailOTPResetCompositionFixture(t)
			change.apply(base, &config)
			if owner, err := NewEmailOTPResetService(base, config); err == nil || owner != nil {
				t.Fatal("incompatible native owners were accepted")
			}
		})
	}
}

func TestEmailOTPResetReceiptRejectsForeignCommand(t *testing.T) {
	id, _ := identity.NewCommandID()
	foreign, _ := identity.NewCommandID()
	result := identity.CommandResult{Binding: identity.CommandBinding{CommandID: foreign}, Outcome: identity.CommitOutcomeCommitted, Feature: &identity.FeatureReceipt{Operation: identity.OTPPasswordResetOperation(), BeforeVersion: 7, AfterVersion: 8}}
	got, err := emailOTPResetReceipt(otp.PasswordResetResult{CommandID: id}, result, password.ResetGrantSpec{CredentialID: "password", CredentialVersion: 7, CredentialAuthorityVersion: 5}, nil)
	var unavailable identity.UnavailableError
	if !errors.As(err, &unavailable) || got.Outcome == identity.CommitOutcomeCommitted || got.CredentialVersion != 0 || got.SessionsRevoked {
		t.Fatal("a foreign command receipt reported selected password/session success")
	}
}

func TestEmailOTPResetReceiptPreservesExactOriginalOutcome(t *testing.T) {
	spec, _, _, _ := replacementFixture(t)
	op := identity.OTPPasswordResetOperation()
	spec.Operation = op
	spec.Binding.OperationID, spec.Binding.SchemaID, spec.Binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	original := password.ResetGrantSpec{TenantID: spec.Binding.TenantID, UserID: spec.Binding.UserID, CredentialID: identity.CredentialID(spec.Binding.RecordID), CredentialVersion: 7, CredentialAuthorityVersion: 5}
	result := identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: 7, AfterVersion: 8}}
	out := otp.PasswordResetResult{CommandID: spec.Binding.CommandID}
	got, err := emailOTPResetReceipt(out, result, original, nil)
	if err != nil || got.CredentialID != original.CredentialID || got.CredentialVersion != 8 || got.CredentialAuthorityVersion != 6 || !got.SessionsRevoked {
		t.Fatal("exact committed receipt lost its original effect", err)
	}
	for _, change := range []struct {
		name  string
		apply func(*identity.CommandResult)
	}{
		{"foreign-user", func(r *identity.CommandResult) { r.Binding.UserID = "other" }},
		{"foreign-credential", func(r *identity.CommandResult) { r.Binding.RecordID = "other" }},
		{"missing-feature", func(r *identity.CommandResult) { r.Feature = nil }},
		{"wrong-predecessor", func(r *identity.CommandResult) {
			r.Feature = &identity.FeatureReceipt{Operation: op, BeforeVersion: 6, AfterVersion: 8}
		}},
		{"skipped-successor", func(r *identity.CommandResult) {
			r.Feature = &identity.FeatureReceipt{Operation: op, BeforeVersion: 7, AfterVersion: 9}
		}},
	} {
		t.Run(change.name, func(t *testing.T) {
			candidate := result
			change.apply(&candidate)
			got, err := emailOTPResetReceipt(out, candidate, original, nil)
			if err == nil || got.SessionsRevoked || got.CredentialVersion != 0 || got.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("foreign or incomplete receipt reported success")
			}
		})
	}
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeUnknown, identity.CommitOutcomeNotCommitted} {
		candidate := result
		candidate.Outcome = outcome
		cause := identity.UnknownCommitError{CommandID: out.CommandID}
		got, err := emailOTPResetReceipt(out, candidate, original, cause)
		if got.Outcome != outcome || got.CommandID != out.CommandID || got.SessionsRevoked || got.CredentialVersion != 0 || !errors.Is(err, cause) {
			t.Fatal("uncertain or absent commitment manufactured success")
		}
	}
}
