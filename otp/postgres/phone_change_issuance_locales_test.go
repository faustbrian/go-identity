package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func phoneChangeLocaleFixture(t *testing.T) (PhoneEnrollmentIssuerConfig, identity.Command, PhoneChangeSendInput) {
	t.Helper()
	config, enrollmentRoot, enrollmentInput := phoneEnrollmentLocaleFixture(t)
	spec, _ := enrollmentRoot.Feature()
	bearer, _ := enrollmentRoot.SessionToken()
	state := enrollmentInput.state()
	change := kernel.PhoneChangeIntent{Change: state.Candidate.Change,
		PreviousNumber: "+12025550124", PreviousNormalizationProfile: state.Candidate.Change.NormalizationProfile,
		PreviousNormalizationVersion: 1, SendCommandID: spec.Binding.CommandID, Reason: "user-request"}
	change.Change.Action = identity.IdentifierReplaceVerifiedPhone
	change.Change.ExpectedIdentifierVersion, change.Change.ExpectedVerificationVersion = 2, 2
	spec.Operation = phoneChangeSendOperation()
	spec.Binding.SchemaID, spec.Binding.RecordID = spec.Operation.SchemaID, string(spec.Binding.CommandID)
	previous := kernel.RecipientRecord{
		Query: kernel.RecipientQuery{TenantID: spec.Binding.TenantID, UserID: spec.Binding.UserID,
			Kind: identity.IdentifierPhone, CanonicalValue: change.PreviousNumber, Eligibility: kernel.RecipientVerified,
			NormalizationProfile: change.PreviousNormalizationProfile, NormalizationVersion: 1},
		User: identity.User{ID: spec.Binding.UserID, TenantID: spec.Binding.TenantID, Status: identity.StatusActive, Version: 9},
		Identifier: identity.Identifier{ID: change.Change.ID, UserID: spec.Binding.UserID, Kind: identity.IdentifierPhone,
			CanonicalValue: change.PreviousNumber, Verified: true, Primary: true, Version: 2,
			NormalizationProfile: change.PreviousNormalizationProfile, NormalizationVersion: 1},
		Verification: identity.Verification{IdentifierID: change.Change.ID, State: identity.VerificationVerified,
			VerifiedAt: state.IssuedAt, Version: 2},
		UserAuthorityVersion: state.Authority.UserAuthorityVersion, IdentifierAuthorityVersion: state.Authority.IdentifierAuthorityVersion,
		CredentialAuthorityVersion: state.Authority.CredentialAuthorityVersion, ObservedAt: state.IssuedAt,
	}
	fields, err := kernel.PhoneChangeFields(change)
	if err != nil {
		t.Fatal(err)
	}
	spec.Fields = append(fields, identity.FeatureField{Name: "phone.factor-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 9}})
	root, err := identity.NewFeatureSessionCommand(spec, bearer)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewPhoneChangeIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	flow, _ := state.Continuation.Bindings()
	original, _ := flow.Authorization.AuthenticatedSession()
	input, err := issuer.CaptureInput(context.Background(), spec.Binding, change, previous, original, state.IssuedAt, state.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	return config, root, input
}

func TestPhoneChangePreferredLocalePreparation(t *testing.T) {
	for _, tc := range []struct{ name, preference, locale, prefix string }{
		{"saved Finnish", "fi", "fi", "Suomi "},
		{"missing preference", "", "en", "English "},
		{"unsupported preference", "de", "en", "English "},
		{"noncanonical preference", "FI", "en", "English "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, root, input := phoneChangeLocaleFixture(t)
			spec, _ := root.Feature()
			bearer, _ := root.SessionToken()
			preference, calls := tc.preference, 0
			config.PreferredLocale = func(ctx context.Context, tenant identity.TenantID, user identity.UserID, credential authentication.BearerCredential) (string, error) {
				calls++
				if tenant != spec.Binding.TenantID || user != spec.Binding.UserID || credential.Token() != bearer.Token() {
					t.Fatal("phone-change locale lookup lost original authenticated scope")
				}
				return preference, ctx.Err()
			}
			issuer, err := NewPhoneChangeIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			invocation, err := issuer.PrepareGeneration(context.Background(), root, input)
			if err != nil || calls != 1 {
				t.Fatal("phone-change locale selection did not finish before generation", err)
			}
			preference = "en"
			config.LocaleChain[0], config.Templates[0].Body, config.Templates[1].Body = "de", "Changed {{.code}}", "Changed {{.code}}"
			state := invocation.state().state()
			original := input.state().state()
			_, err = state.preparer.Prepare(context.Background(), original.Continuation, original.IssuedAt, original.ExpiresAt, func(_ context.Context, _ otp.Challenge, recipient delivery.Recipient, message delivery.RenderedMessage) error {
				if message.Locale != tc.locale || !strings.HasPrefix(message.Body, tc.prefix) ||
					recipient.Address != original.replacement.Change.CanonicalValue || recipient.Address == original.previous.Identifier.CanonicalValue {
					t.Fatal("frozen phone-change preparation lost original template or new destination")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			wire, err := invocation.Generate(context.Background(), 1)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wire)
			prepared, err := issuer.Restore(context.Background(), root, input, 1, wire)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := prepared.Plan()
			if err != nil || len(plan.Intents) != 1 || !plan.Intents[0].ExpiresAt.Equal(original.ExpiresAt) ||
				*prepared.state().state().previous != *original.previous {
				t.Fatal("localized phone-change output lost predecessor or original lifetime", err)
			}
			again, err := issuer.Restore(context.Background(), root, input, 1, wire)
			if err != nil {
				t.Fatal(err)
			}
			againPlan, err := again.Plan()
			if err != nil || !reflect.DeepEqual(plan, againPlan) || calls != 1 {
				t.Fatal("retained phone-change output was regenerated or reread preference", err)
			}
			if _, err := issuer.Generate(context.Background(), root, input, 1); !errors.Is(err, ErrInvalidCommand) {
				t.Fatal("locale-enabled phone change bypassed invocation preparation", err)
			}
			if !reflect.DeepEqual(issuer.state().state().store.send.locales, []string{"en", "fi"}) {
				t.Fatal("phone-change selection mutated shared defaults")
			}
		})
	}
}

func TestPhoneChangeLocalePreparationRequiresOriginalCustody(t *testing.T) {
	config, root, input := phoneChangeLocaleFixture(t)
	calls := 0
	config.PreferredLocale = func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
		calls++
		return "fi", nil
	}
	issuer, err := NewPhoneChangeIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := root.Feature()
	bearer, _ := root.SessionToken()
	foreignSpec := spec
	foreignSpec.Operation = phoneEnrollmentSendOperation()
	foreignSpec.Binding.SchemaID = foreignSpec.Operation.SchemaID
	foreign, err := identity.NewFeatureSessionCommand(foreignSpec, bearer)
	if err != nil {
		t.Fatal(err)
	}
	unauthenticated, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	otherState := input.state().state()
	otherPrevious := *otherState.previous
	otherPrevious.Identifier.Version++
	otherState.previous = &otherPrevious
	otherInput := newPhoneEnrollmentSendInput(otherState)
	for _, tc := range []struct {
		name  string
		root  identity.Command
		input PhoneChangeSendInput
	}{
		{"enrollment operation", foreign, input},
		{"missing original session", unauthenticated, input},
		{"changed predecessor", root, PhoneChangeSendInput{read: func() PhoneEnrollmentSendInput { return otherInput }}},
		{"missing original input", root, PhoneChangeSendInput{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invocation, err := issuer.PrepareGeneration(context.Background(), tc.root, tc.input)
			if !errors.Is(err, ErrInvalidCommand) || invocation.state().state() != nil || calls != 0 {
				t.Fatal("foreign custody reached locale selection or acquired generation", err)
			}
		})
	}
}

func TestPhoneChangePreferenceFailureStopsPreparation(t *testing.T) {
	for _, mode := range []string{"error", "panic", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			config, root, input := phoneChangeLocaleFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			config.PreferredLocale = func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
				if mode == "panic" {
					panic("private phone-change preference failure")
				}
				if mode == "canceled" {
					cancel()
				}
				return "", errors.New("private phone-change preference failure")
			}
			issuer, err := NewPhoneChangeIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			invocation, err := issuer.PrepareGeneration(ctx, root, input)
			want := ErrUnavailable
			if mode == "canceled" {
				want = context.Canceled
			}
			if !errors.Is(err, want) || invocation.state().state() != nil {
				t.Fatal("failed preference lookup returned generation custody or leaked cause", err)
			}
		})
	}
}

func TestPhoneChangePreferredLocalesRequireCompleteCanonicalSMS(t *testing.T) {
	for _, mode := range []string{"missing template", "noncanonical"} {
		t.Run(mode, func(t *testing.T) {
			config, _, _ := phoneChangeLocaleFixture(t)
			if mode == "missing template" {
				config.Templates = config.Templates[:1]
			} else {
				config.LocaleChain[1], config.Templates[1].Locale = "FI", "FI"
			}
			if issuer, err := NewPhoneChangeIssuer(config); err != nil || issuer == nil {
				t.Fatal("unselected phone-change locale configuration changed legacy acceptance", err)
			}
			config.PreferredLocale = func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
				return "fi", nil
			}
			if issuer, err := NewPhoneChangeIssuer(config); !errors.Is(err, ErrInvalidConfiguration) || issuer != nil {
				t.Fatal("phone-change locale policy accepted an incomplete or noncanonical SMS template", err)
			}
		})
	}
}

func TestPhoneChangeUnselectedGenerationRetainsLegacyCustody(t *testing.T) {
	config, root, input := phoneChangeLocaleFixture(t)
	issuer, err := NewPhoneChangeIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	before, err := issuer.Configuration()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := issuer.Generate(context.Background(), root, input, 1)
	if err != nil {
		t.Fatal("legacy phone-change entry point stopped generating", err)
	}
	defer clear(wire)
	config.PreferredLocale = func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
		return "", errors.New("must not run on restore")
	}
	selected, err := NewPhoneChangeIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	after, err := selected.Configuration()
	if err != nil || before != after {
		t.Fatal("optional lookup changed retained phone-change representation", err)
	}
	if _, err := selected.Restore(context.Background(), root, input, 1, wire); err != nil {
		t.Fatal("phone-change restore reread current locale preference", err)
	}
}

func TestPhoneChangeGenerationIsOpaqueAndZeroDenies(t *testing.T) {
	var zero PhoneChangeGeneration
	if _, err := zero.Generate(context.Background(), 1); !errors.Is(err, ErrInvalidCommand) {
		t.Fatal("zero phone-change invocation generated output", err)
	}
	if _, err := json.Marshal(zero); !errors.Is(err, otp.ErrSensitiveSerialization) {
		t.Fatal("phone-change invocation implicitly serialized", err)
	}
	if _, err := zero.MarshalText(); !errors.Is(err, otp.ErrSensitiveSerialization) {
		t.Fatal("phone-change invocation implicitly text-serialized", err)
	}
	if got := fmt.Sprintf("%+v", zero); got != "otp.postgres.PhoneChangeGeneration(redacted)" {
		t.Fatal("phone-change invocation did not redact diagnostics")
	}
}
