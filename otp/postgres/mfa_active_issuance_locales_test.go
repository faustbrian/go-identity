package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func mfaActiveLocaleFixture(t *testing.T, purpose auth.Purpose) (MFAActiveIssuerConfig, identity.Command, MFAEnrollmentSendInput, []byte) {
	t.Helper()
	config, root, input, pendingWire := mfaEnrollmentLocaleFixture(t, delivery.ChannelEmail)
	clear(pendingWire)
	spec, _ := root.Feature()
	bearer, _ := root.SessionToken()
	spec.Operation = mfaActiveSendOperation()
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	spec.Fields = []identity.FeatureField{{Name: "factor.action", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(purpose)}}}
	var err error
	root, err = identity.NewFeatureSessionCommand(spec, bearer)
	if err != nil {
		t.Fatal(err)
	}
	continuation, _ := input.Continuation.Bindings()
	continuation.Scope.Purpose, continuation.Scope.AuthorizationBinding = otp.PurposeStepUp, [32]byte{}
	input.Continuation, err = otp.NewContinuation(continuation.Scope, continuation.Authorization, continuation.RememberPolicy)
	if err != nil {
		t.Fatal(err)
	}
	profile, checks, _ := config.Policy.Bindings()
	profile.Purpose = otp.PurposeStepUp
	codeProfile, err := otp.NewCodeProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	config.Policy, err = otp.NewAttemptPolicy(codeProfile, checks)
	if err != nil {
		t.Fatal(err)
	}
	record, err := input.record(config.Policy, spec.Binding)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := encodeSendRequestRecord(record, spec.Binding)
	if err != nil {
		t.Fatal(err)
	}
	return MFAActiveIssuerConfig(config), root, input, wire
}

func TestMFAActivePreferredLocaleGenerationAndRetainedDelivery(t *testing.T) {
	for _, purpose := range []auth.Purpose{"identity.mfa.factor-update", "identity.mfa.disable"} {
		for _, tc := range []struct{ name, preference, want string }{
			{"saved Finnish", "fi", "fi"}, {"absent preference", "", "en"}, {"unsupported preference", "de", "en"}, {"noncanonical preference", "FI", "en"},
		} {
			t.Run(string(purpose)+"/"+tc.name, func(t *testing.T) {
				config, root, input, inputWire := mfaActiveLocaleFixture(t, purpose)
				defer clear(inputWire)
				originalWire := bytes.Clone(inputWire)
				defer clear(originalWire)
				purposes := []auth.Purpose{purpose}
				spec, _ := root.Feature()
				bearer, _ := root.SessionToken()
				preference, calls := tc.preference, 0
				issuer, err := NewMFAActiveIssuerForPurposesWithPreferredLocale(config, purposes, func(ctx context.Context, tenant identity.TenantID, user identity.UserID, credential authentication.BearerCredential) (string, error) {
					calls++
					if tenant != spec.Binding.TenantID || user != spec.Binding.UserID || credential.Token() != bearer.Token() {
						t.Fatal("preference lookup lost original authenticated scope")
					}
					return preference, ctx.Err()
				})
				if err != nil {
					t.Fatal(err)
				}
				legacy, err := NewMFAActiveIssuerForPurposes(config, purposes)
				if err != nil {
					t.Fatal(err)
				}
				before, _ := legacy.Configuration()
				after, _ := issuer.Configuration()
				if before != after {
					t.Fatal("display policy changed retained active owner identity")
				}
				generate, err := issuer.PrepareStepUpGeneration(t.Context(), root, inputWire)
				if err != nil || generate == nil || calls != 1 {
					t.Fatal("preference did not resolve before active generation", err)
				}
				clear(inputWire)
				config.LocaleChain[0], preference, purposes[0] = "de", "en", "identity.mfa.unsupported"
				output, err := generate(t.Context(), 1)
				if err != nil || len(output) == 0 {
					t.Fatal("frozen original active generation failed", err)
				}
				defer clear(output)
				prepared, err := issuer.native.Restore(t.Context(), root, input, 1, output)
				if err != nil {
					t.Fatal("original localized active output did not restore", err)
				}
				message := mfaEnrollmentLocaleMessage(t, issuer.native, prepared)
				prefix := "English "
				if tc.want == "fi" {
					prefix = "Suomi "
				}
				if message.Channel != delivery.ChannelEmail || message.Locale != tc.want || message.Address != input.Recipient.Identifier.CanonicalValue || !strings.HasPrefix(message.Body, prefix) {
					t.Fatal("actual encrypted delivery changed selected language, channel or destination")
				}
				code, codeErr := auth.NewOneTimeCode(strings.TrimPrefix(message.Body, prefix))
				custody, _, err := issuer.native.store.authenticateIssuance(t.Context(), prepared.generated)
				if codeErr != nil || err != nil {
					t.Fatal("localized active delivery lost its code custody")
				}
				challenge, _ := custody.challenge.Bindings()
				scope, _ := input.Continuation.DigestScope()
				matches, err := issuer.native.store.codec.verifier.Compare(scope, challenge.Digest, code)
				if err != nil || !matches {
					t.Fatal("localized active delivery code does not match retained digest")
				}
				again, err := legacy.native.Restore(t.Context(), root, input, 1, output)
				if err != nil {
					t.Fatal("ordinary issuer cannot restore localized active output", err)
				}
				first, _ := prepared.Plan()
				second, _ := again.Plan()
				if calls != 1 || !reflect.DeepEqual(first, second) {
					t.Fatal("active replay reread preference or changed original delivery")
				}
				if restored, err := issuer.RestoreStepUpSend(t.Context(), root, originalWire, 1, output); err != nil || restored == nil {
					t.Fatal("native active send port cannot restore localized output", err)
				}
				verification, err := issuer.RestoreStepUpVerification(t.Context(), root, originalWire, 1, output)
				if err != nil || verification == nil {
					t.Fatal("localized active send lost consuming verification", err)
				}
				verifySpec := spec
				verifySpec.Operation.OperationID, verifySpec.Operation.SchemaID = "identity.mfa.otp-verify", "mfa-otp-step-up"
				verifySpec.Binding.OperationID, verifySpec.Binding.SchemaID = verifySpec.Operation.OperationID, verifySpec.Operation.SchemaID
				verifySpec.Binding.CommandID = "BQUFBQUFBQUFBQUFBQUFBQ"
				verifySpec.Binding.CorrelationID = string(verifySpec.Binding.CommandID)
				verifyRoot, err := identity.NewFeatureSessionCommand(verifySpec, bearer)
				if err != nil {
					t.Fatal(err)
				}
				mapped, attempt, err := verification.(*mfaEnrollmentConfirmation).prepare(t.Context(), verifyRoot, code, 1, 7)
				if err != nil || attempt.Mode != kernel.OTPConsume || attempt.ChallengeID != string(spec.Binding.CommandID) {
					t.Fatal("localized active verification lost consuming original challenge", err)
				}
				projected, _ := mapped.Feature()
				if projected.Operation != verifySpec.Operation || projected.Binding != verifySpec.Binding {
					t.Fatal("localized active verification changed actor or operation")
				}
				legacyOutput, err := legacy.GenerateStepUpSend(t.Context(), root, originalWire, 1)
				if err != nil {
					t.Fatal("ordinary active direct generation changed", err)
				}
				defer clear(legacyOutput)
				if restored, err := issuer.RestoreStepUpSend(t.Context(), root, originalWire, 1, legacyOutput); err != nil || restored == nil || calls != 1 {
					t.Fatal("selected active restore reread preference or rejected ordinary original output", err)
				}
				if _, err := issuer.RestoreStepUpSend(t.Context(), root, originalWire, 2, output); err == nil {
					t.Fatal("localized active replay renewed generation")
				}
				if out, err := issuer.GenerateStepUpSend(t.Context(), root, originalWire, 1); err == nil || len(out) != 0 {
					t.Fatal("selected direct active generation silently chose defaults")
				}
				if out, err := generate(t.Context(), 0); err == nil || len(out) != 0 {
					t.Fatal("frozen active generation accepted an unacknowledged generation")
				}
				canceled, cancel := context.WithCancel(t.Context())
				cancel()
				if out, err := generate(canceled, 1); !errors.Is(err, context.Canceled) || len(out) != 0 {
					t.Fatal("frozen active generation ignored cancellation")
				}
				if !reflect.DeepEqual(issuer.native.store.send.locales, []string{"en", "fi"}) {
					t.Fatal("active preparation mutated shared locale defaults")
				}
			})
		}
	}
}

func TestMFAActivePreferredLocaleFailuresStopPreparation(t *testing.T) {
	for _, mode := range []string{"error", "panic", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			config, root, _, wire := mfaActiveLocaleFixture(t, "identity.mfa.factor-update")
			defer clear(wire)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			issuer, err := NewMFAActiveIssuerForPurposesWithPreferredLocale(config, nil, func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
				if mode == "panic" {
					panic("private active preference failure")
				}
				if mode == "canceled" {
					cancel()
				}
				return "", errors.New("private active preference failure")
			})
			if err != nil {
				t.Fatal(err)
			}
			generate, err := issuer.PrepareStepUpGeneration(ctx, root, wire)
			want := ErrUnavailable
			if mode == "canceled" {
				want = context.Canceled
			}
			if !errors.Is(err, want) || generate != nil || strings.Contains(err.Error(), "private") {
				t.Fatal("active preference failure returned custody or leaked diagnostics", err)
			}
		})
	}
}

func TestMFAActivePreferredLocaleAuthenticatesOriginalBeforeLookup(t *testing.T) {
	config, root, input, wire := mfaActiveLocaleFixture(t, "identity.mfa.factor-update")
	defer clear(wire)
	calls := 0
	issuer, err := NewMFAActiveIssuerForPurposesWithPreferredLocale(config, nil, func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
		calls++
		return "fi", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := root.Feature()
	bearer, _ := root.SessionToken()
	wrongBearer := authentication.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xdb}, 32)))
	substituted, err := identity.NewFeatureSessionCommand(spec, wrongBearer)
	if err != nil {
		t.Fatal(err)
	}
	changed := spec
	changed.Binding.RecordID = "BgYGBgYGBgYGBgYGBgYGBg"
	wrongRecord, err := identity.NewFeatureSessionCommand(changed, bearer)
	if err != nil {
		t.Fatal(err)
	}
	changed = spec
	changed.Fields = []identity.FeatureField{{Name: "factor.action", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "identity.mfa.disable"}}}
	wrongAction, err := identity.NewFeatureSessionCommand(changed, bearer)
	if err != nil {
		t.Fatal(err)
	}
	changedInput := input
	changedInput.Authority.UserAuthorityVersion++
	record, err := changedInput.record(config.Policy, spec.Binding)
	if err != nil {
		t.Fatal(err)
	}
	changedWire, err := encodeSendRequestRecord(record, spec.Binding)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(changedWire)
	_, pendingRoot, _, pendingWire := mfaEnrollmentLocaleFixture(t, delivery.ChannelEmail)
	defer clear(pendingWire)
	for _, invalid := range []struct {
		root identity.Command
		wire []byte
	}{
		{substituted, wire}, {wrongRecord, wire}, {wrongAction, wire}, {root, []byte("malformed")}, {root, changedWire}, {pendingRoot, pendingWire},
	} {
		if generate, err := issuer.PrepareStepUpGeneration(t.Context(), invalid.root, invalid.wire); err == nil || generate != nil {
			t.Fatal("invalid original reached active preference lookup")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if generate, err := issuer.PrepareStepUpGeneration(canceled, root, wire); !errors.Is(err, context.Canceled) || generate != nil {
		t.Fatal("canceled original reached active preparation")
	}
	if generate, err := issuer.PrepareStepUpGeneration(nil, root, wire); err == nil || generate != nil {
		t.Fatal("nil active context returned generation custody")
	}
	var zero *MFAActiveIssuer
	if generate, err := zero.PrepareStepUpGeneration(t.Context(), root, wire); err == nil || generate != nil {
		t.Fatal("nil active issuer returned generation custody")
	}
	if calls != 0 {
		t.Fatal("preference callback observed unauthenticated active input")
	}
}

func TestMFAActivePreferredLocaleRequiresEligibleEmailTemplates(t *testing.T) {
	for _, mode := range []string{"missing locale", "wrong channel", "code absent"} {
		t.Run(mode, func(t *testing.T) {
			config, root, _, wire := mfaActiveLocaleFixture(t, "identity.mfa.factor-update")
			defer clear(wire)
			if mode == "missing locale" {
				config.Templates = config.Templates[:1]
			} else if mode == "wrong channel" {
				config.Templates[1].Channel, config.Templates[1].Subject = delivery.ChannelSMS, ""
			} else {
				config.Templates[1].Body = "No verification code"
			}
			calls := 0
			issuer, err := NewMFAActiveIssuerForPurposesWithPreferredLocale(config, nil, func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
				calls++
				return "", nil
			})
			if err == nil {
				if generate, err := issuer.PrepareStepUpGeneration(t.Context(), root, wire); err == nil || generate != nil {
					t.Fatal("ineligible configured locale returned active generation custody")
				}
			}
			if calls != 0 {
				t.Fatal("invalid active templates reached preference callback")
			}
		})
	}
	config, _, _, wire := mfaActiveLocaleFixture(t, "identity.mfa.factor-update")
	defer clear(wire)
	preferred := func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
		return "fi", nil
	}
	if issuer, err := NewMFAActiveIssuerForPurposesWithPreferredLocale(config, nil, nil); !errors.Is(err, ErrInvalidConfiguration) || issuer != nil {
		t.Fatal("explicit active locale constructor accepted absent callback")
	}
	for _, purposes := range [][]auth.Purpose{{"identity.mfa.unsupported"}, {"identity.mfa.disable", "identity.mfa.disable"}} {
		if issuer, err := NewMFAActiveIssuerForPurposesWithPreferredLocale(config, purposes, preferred); !errors.Is(err, ErrInvalidConfiguration) || issuer != nil {
			t.Fatal("active locale constructor accepted invalid purpose selection")
		}
	}
	config.LocaleChain[1], config.Templates[1].Locale = "FI", "FI"
	if issuer, err := NewMFAActiveIssuerForPurposesWithPreferredLocale(config, nil, preferred); !errors.Is(err, ErrInvalidConfiguration) || issuer != nil {
		t.Fatal("active locale constructor accepted noncanonical configured locale")
	}
}

// An action the issuer does not select or allow is a definite refusal before
// generation: typed Forbidden, still an ErrInvalidCommand. Generation keeps
// the plain custody error as its backstop, since it runs after the checkpoint.
func TestMFAActiveStepUpAdmissionRefusesUnselectedActions(t *testing.T) {
	for _, action := range []auth.Purpose{"identity.mfa.disable", "identity.mfa.unsupported", ""} {
		t.Run(string(action), func(t *testing.T) {
			config, root, _, wire := mfaActiveLocaleFixture(t, action)
			defer clear(wire)
			issuer, err := NewMFAActiveIssuerForPurposes(config, []auth.Purpose{"identity.mfa.factor-update"})
			if err != nil {
				t.Fatal(err)
			}
			refused := func(err error) bool {
				var forbidden identity.ForbiddenError
				return errors.As(err, &forbidden) && errors.Is(err, ErrMFAStepUpActionRefused) && errors.Is(err, ErrInvalidCommand)
			}
			if err := issuer.AdmitStepUpSend(t.Context(), root, wire); !refused(err) {
				t.Fatal("unselected active action was not a typed admission refusal", err)
			}
			if generate, err := issuer.PrepareStepUpGeneration(t.Context(), root, wire); !refused(err) || generate != nil {
				t.Fatal("unselected active action was not a typed preparation refusal", err)
			}
			output, err := issuer.GenerateStepUpSend(t.Context(), root, wire, 1)
			var forbidden identity.ForbiddenError
			if output != nil || !errors.Is(err, ErrInvalidCommand) || errors.As(err, &forbidden) {
				t.Fatal("post-checkpoint generation changed its backstop refusal", err)
			}
		})
	}
	config, root, _, wire := mfaActiveLocaleFixture(t, "identity.mfa.factor-update")
	defer clear(wire)
	issuer, err := NewMFAActiveIssuerForPurposes(config, []auth.Purpose{"identity.mfa.factor-update"})
	if err != nil {
		t.Fatal(err)
	}
	if err := issuer.AdmitStepUpSend(t.Context(), root, wire); err != nil {
		t.Fatal("selected active action was refused at admission", err)
	}
	var zero *MFAActiveIssuer
	if err := zero.AdmitStepUpSend(t.Context(), root, wire); !errors.Is(err, ErrInvalidCommand) {
		t.Fatal("zero active issuer admitted a send", err)
	}
}

// A missing, repeated or non-text factor action is malformed custody, not an
// unselected action: admission keeps the plain custody error, never Forbidden.
func TestMFAActiveStepUpAdmissionKeepsMalformedActionsAsCustody(t *testing.T) {
	text := func(v string) identity.FeatureField {
		return identity.FeatureField{Name: "factor.action", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: v}}
	}
	for _, tc := range []struct {
		name string
		// repeated fields never reach the issuer: the command constructor
		// refuses duplicate names, so the row asserts that refusal instead.
		constructorRefuses bool
		fields             []identity.FeatureField
	}{
		{"well-formed unselected control", false, []identity.FeatureField{text("identity.mfa.disable")}},
		{"missing", false, nil},
		{"repeated", true, []identity.FeatureField{text("identity.mfa.factor-update"), text("identity.mfa.factor-update")}},
		{"repeated unselected last", true, []identity.FeatureField{text("identity.mfa.factor-update"), text("identity.mfa.disable")}},
		{"non-text", false, []identity.FeatureField{{Name: "factor.action", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, root, _, wire := mfaActiveLocaleFixture(t, "identity.mfa.factor-update")
			defer clear(wire)
			spec, _ := root.Feature()
			bearer, _ := root.SessionToken()
			spec.Fields = tc.fields
			malformed, err := identity.NewFeatureSessionCommand(spec, bearer)
			if tc.constructorRefuses {
				if err == nil {
					t.Fatal("a repeated factor action built a command")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := NewMFAActiveIssuerForPurposes(config, []auth.Purpose{"identity.mfa.factor-update"})
			if err != nil {
				t.Fatal(err)
			}
			var forbidden identity.ForbiddenError
			if tc.name == "well-formed unselected control" {
				// The rebuilt root reaches original(): only the action differs.
				if err := issuer.AdmitStepUpSend(t.Context(), malformed, wire); !errors.As(err, &forbidden) || !errors.Is(err, ErrMFAStepUpActionRefused) {
					t.Fatal("a rebuilt well-formed root did not reach the action selection", err)
				}
				return
			}
			if err := issuer.AdmitStepUpSend(t.Context(), malformed, wire); !errors.Is(err, ErrInvalidCommand) || errors.As(err, &forbidden) || errors.Is(err, ErrMFAStepUpActionRefused) {
				t.Fatal("malformed active action was reported as an unselected action", err)
			}
			if generate, err := issuer.PrepareStepUpGeneration(t.Context(), malformed, wire); generate != nil || !errors.Is(err, ErrInvalidCommand) || errors.As(err, &forbidden) {
				t.Fatal("malformed active action prepared or was reported as Forbidden", err)
			}
		})
	}
}

// The issuer reports exactly the actions it sends challenges for, sorted,
// and factor-update alone when none were selected.
func TestMFAActiveIssuerStepUpPurposes(t *testing.T) {
	config, _, _, wire := mfaActiveLocaleFixture(t, "identity.mfa.factor-update")
	defer clear(wire)
	for _, tc := range []struct {
		selected, want []auth.Purpose
	}{
		{nil, []auth.Purpose{"identity.mfa.factor-update"}},
		{[]auth.Purpose{"identity.organization.archive", "identity.mfa.disable"}, []auth.Purpose{"identity.mfa.disable", "identity.organization.archive"}},
	} {
		issuer, err := NewMFAActiveIssuerForPurposes(config, tc.selected)
		if err != nil {
			t.Fatal(err)
		}
		got, err := issuer.StepUpPurposes()
		if err != nil || !slices.Equal(got, tc.want) {
			t.Fatal("issuer reported other step-up purposes", got, err)
		}
		got[0] = "identity.mfa.changed"
		if again, _ := issuer.StepUpPurposes(); !slices.Equal(again, tc.want) {
			t.Fatal("caller mutation reached the issuer's purposes")
		}
	}
	var zero *MFAActiveIssuer
	if got, err := zero.StepUpPurposes(); got != nil || !errors.Is(err, ErrInvalidCommand) {
		t.Fatal("zero issuer reported purposes", err)
	}
}
