package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func mfaEnrollmentLocaleFixture(t *testing.T, channel delivery.Channel) (MFAEnrollmentIssuerConfig, identity.Command, MFAEnrollmentSendInput, []byte) {
	t.Helper()
	codec, draft, spec, bearer, authority := mfaEnrollmentIssuanceFixture(t)
	native, _, _, _ := nativeSessionFixture(t)
	native.Codec = codec
	challenge, _ := draft.Bindings()
	continuation, _ := challenge.Continuation.Bindings()
	kind := identity.IdentifierEmail
	if channel == delivery.ChannelSMS {
		kind = identity.IdentifierPhone
		continuation.Scope.Channel = otp.ChannelSMS
		continuation.Scope.Destination, _ = otp.NewDestinationInput("+12025550123")
		continuation.Scope.AuthorizationBinding = [32]byte{}
		var err error
		challenge.Continuation, err = otp.NewContinuation(continuation.Scope, continuation.Authorization, continuation.RememberPolicy)
		if err != nil {
			t.Fatal(err)
		}
	}
	spec.Fields = []identity.FeatureField{{Name: "factor.parent-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "BAQEBAQEBAQEBAQEBAQEBA"}}}
	root, err := identity.NewFeatureSessionCommand(spec, bearer)
	if err != nil {
		t.Fatal(err)
	}
	recipient := kernel.RecipientRecord{
		Query:                kernel.RecipientQuery{TenantID: spec.Binding.TenantID, UserID: spec.Binding.UserID, Kind: kind, CanonicalValue: continuation.Scope.Destination.Value(), Eligibility: kernel.RecipientVerified},
		User:                 identity.User{ID: spec.Binding.UserID, TenantID: spec.Binding.TenantID, Status: identity.StatusActive, Version: 7},
		Identifier:           identity.Identifier{ID: "recipient", UserID: spec.Binding.UserID, Kind: kind, CanonicalValue: continuation.Scope.Destination.Value(), Verified: true, Version: 9},
		Verification:         identity.Verification{IdentifierID: "recipient", State: identity.VerificationVerified, VerifiedAt: challenge.IssuedAt, Version: 3},
		UserAuthorityVersion: 11, IdentifierAuthorityVersion: 12, CredentialAuthorityVersion: 13, ObservedAt: challenge.IssuedAt,
	}
	templates := preparedSendTemplates("English {{.code}}")
	templates[0].Channel = channel
	if channel == delivery.ChannelSMS {
		templates[0].Subject = ""
	}
	finnish := templates[0]
	finnish.Locale, finnish.Body = "fi", "Suomi {{.code}}"
	config := MFAEnrollmentIssuerConfig{Store: native.ContributorConfig, Session: *native.Session, Delivery: issuanceDeliveryOwner(t), Policy: challenge.Policy, TemplateID: "otp-code", TemplateVersion: 1, ProviderVersion: 1, LocaleChain: []string{"en", "fi"}, Templates: append(templates, finnish)}
	input := MFAEnrollmentSendInput{Continuation: challenge.Continuation, Authority: authority, Recipient: recipient, IssuedAt: challenge.IssuedAt, ExpiresAt: challenge.ExpiresAt}
	record, err := input.record(config.Policy, spec.Binding)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := encodeSendRequestRecord(record, spec.Binding)
	if err != nil {
		t.Fatal(err)
	}
	return config, root, input, wire
}

func TestMFAEnrollmentPreferredLocaleGenerationAndRetainedDelivery(t *testing.T) {
	for _, channel := range []delivery.Channel{delivery.ChannelEmail, delivery.ChannelSMS} {
		for _, tc := range []struct{ name, preference, want string }{
			{"saved Finnish", "fi", "fi"}, {"absent preference", "", "en"}, {"unsupported preference", "de", "en"}, {"noncanonical preference", "FI", "en"},
		} {
			t.Run(string(channel)+"/"+tc.name, func(t *testing.T) {
				config, root, input, inputWire := mfaEnrollmentLocaleFixture(t, channel)
				defer clear(inputWire)
				spec, _ := root.Feature()
				bearer, _ := root.SessionToken()
				preference, calls := tc.preference, 0
				issuer, err := NewMFAEnrollmentIssuerWithPreferredLocale(config, func(ctx context.Context, tenant identity.TenantID, user identity.UserID, credential authentication.BearerCredential) (string, error) {
					calls++
					if tenant != spec.Binding.TenantID || user != spec.Binding.UserID || credential.Token() != bearer.Token() {
						t.Fatal("preference lookup lost original authenticated scope")
					}
					return preference, ctx.Err()
				})
				if err != nil {
					t.Fatal(err)
				}
				legacy, err := NewMFAEnrollmentIssuer(config)
				if err != nil {
					t.Fatal(err)
				}
				before, _ := legacy.Configuration()
				after, _ := issuer.Configuration()
				if before != after {
					t.Fatal("display policy changed retained configuration identity")
				}
				generate, err := issuer.PrepareEnrollmentGeneration(context.Background(), root, inputWire)
				if err != nil || generate == nil || calls != 1 {
					t.Fatal("preference did not resolve before generation", err)
				}
				clear(inputWire)
				config.LocaleChain[0], preference = "de", "en"
				output, err := generate(context.Background(), 1)
				if err != nil || len(output) == 0 {
					t.Fatal("frozen original generation failed", err)
				}
				defer clear(output)
				prepared, err := issuer.Restore(context.Background(), root, input, 1, output)
				if err != nil {
					t.Fatal("original localized output did not restore", err)
				}
				message := mfaEnrollmentLocaleMessage(t, issuer, prepared)
				prefix := "English "
				if tc.want == "fi" {
					prefix = "Suomi "
				}
				if message.Channel != channel || message.Locale != tc.want || message.Address != input.Recipient.Identifier.CanonicalValue || !strings.HasPrefix(message.Body, prefix) {
					t.Fatal("actual encrypted delivery changed selected language, channel or destination")
				}
				code, codeErr := auth.NewOneTimeCode(strings.TrimPrefix(message.Body, prefix))
				custody, _, err := issuer.store.authenticateIssuance(context.Background(), prepared.generated)
				if codeErr != nil || err != nil {
					t.Fatal("localized delivery lost its code custody")
				}
				challenge, _ := custody.challenge.Bindings()
				scope, _ := input.Continuation.DigestScope()
				matches, err := issuer.store.codec.verifier.Compare(scope, challenge.Digest, code)
				if err != nil || !matches {
					t.Fatal("localized delivery code does not match the retained digest")
				}
				again, err := legacy.Restore(context.Background(), root, input, 1, output)
				first, _ := prepared.Plan()
				second, _ := again.Plan()
				if err != nil || calls != 1 || !reflect.DeepEqual(first, second) {
					t.Fatal("replay reread preference or changed original delivery", err)
				}
				if _, err := issuer.Restore(context.Background(), root, input, 2, output); err == nil {
					t.Fatal("localized replay renewed generation")
				}
				legacyOutput, err := legacy.Generate(context.Background(), root, input, 1)
				if err != nil {
					t.Fatal("ordinary issuer changed generation behavior", err)
				}
				defer clear(legacyOutput)
				if _, err := issuer.Restore(context.Background(), root, input, 1, legacyOutput); err != nil || calls != 1 {
					t.Fatal("selected issuer cannot restore original ordinary output without lookup", err)
				}
				if output, err := generate(context.Background(), 0); err == nil || len(output) != 0 {
					t.Fatal("frozen generation accepted an unacknowledged generation")
				}
				canceled, cancel := context.WithCancel(context.Background())
				cancel()
				if output, err := generate(canceled, 1); !errors.Is(err, context.Canceled) || len(output) != 0 {
					t.Fatal("frozen generation ignored caller cancellation")
				}
				if !reflect.DeepEqual(issuer.store.send.locales, []string{"en", "fi"}) {
					t.Fatal("invocation mutated shared locale defaults")
				}
			})
		}
	}
}

func TestMFAEnrollmentPreferredLocaleFailureStopsPreparation(t *testing.T) {
	for _, mode := range []string{"error", "panic", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			config, root, _, inputWire := mfaEnrollmentLocaleFixture(t, delivery.ChannelEmail)
			defer clear(inputWire)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			issuer, err := NewMFAEnrollmentIssuerWithPreferredLocale(config, func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
				if mode == "panic" {
					panic("private preference failure")
				}
				if mode == "canceled" {
					cancel()
				}
				return "", errors.New("private preference failure")
			})
			if err != nil {
				t.Fatal(err)
			}
			generate, err := issuer.PrepareEnrollmentGeneration(ctx, root, inputWire)
			want := ErrUnavailable
			if mode == "canceled" {
				want = context.Canceled
			}
			if !errors.Is(err, want) || generate != nil || strings.Contains(err.Error(), "private") {
				t.Fatal("preference failure returned generation custody or leaked diagnostics", err)
			}
		})
	}
}

func TestMFAEnrollmentPreferredLocaleAuthenticatesBeforeLookup(t *testing.T) {
	config, root, input, inputWire := mfaEnrollmentLocaleFixture(t, delivery.ChannelEmail)
	defer clear(inputWire)
	calls := 0
	issuer, err := NewMFAEnrollmentIssuerWithPreferredLocale(config, func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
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
		t.Fatal("construct valid command carrying a different session bearer", err)
	}
	changed := spec
	changed.Binding.RecordID = "BgYGBgYGBgYGBgYGBgYGBg"
	changedRoot, err := identity.NewFeatureSessionCommand(changed, bearer)
	if err != nil {
		t.Fatal("construct valid command carrying a different record binding", err)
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
	for _, invalid := range []struct {
		root identity.Command
		wire []byte
	}{
		{substituted, inputWire}, {changedRoot, inputWire}, {root, []byte("malformed")}, {root, changedWire},
	} {
		if generate, err := issuer.PrepareEnrollmentGeneration(context.Background(), invalid.root, invalid.wire); err == nil || generate != nil {
			t.Fatal("invalid original reached generation preparation")
		}
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if generate, err := issuer.PrepareEnrollmentGeneration(canceled, root, inputWire); !errors.Is(err, context.Canceled) || generate != nil {
		t.Fatal("canceled original reached preference lookup")
	}
	if calls != 0 {
		t.Fatal("preference callback observed unauthenticated input")
	}
	if generate, err := issuer.PrepareEnrollmentGeneration(nil, root, inputWire); err == nil || generate != nil {
		t.Fatal("nil preparation context returned generation custody")
	}
	var zero *MFAEnrollmentIssuer
	if generate, err := zero.PrepareEnrollmentGeneration(context.Background(), root, inputWire); err == nil || generate != nil {
		t.Fatal("nil issuer returned generation custody")
	}
	if output, err := issuer.Generate(context.Background(), root, input, 1); err == nil || len(output) != 0 {
		t.Fatal("locale-enabled direct generation silently chose the default")
	}
	if output, err := issuer.GenerateEnrollmentSend(context.Background(), root, inputWire, 1); err == nil || len(output) != 0 {
		t.Fatal("locale-enabled native direct generation silently chose the default")
	}
}

func TestMFAEnrollmentPreferredLocaleRequiresEligibleOriginalChannelTemplates(t *testing.T) {
	for _, mode := range []string{"missing locale", "wrong channel", "code absent"} {
		t.Run(mode, func(t *testing.T) {
			config, root, _, inputWire := mfaEnrollmentLocaleFixture(t, delivery.ChannelEmail)
			defer clear(inputWire)
			if mode == "missing locale" {
				config.Templates = config.Templates[:1]
			} else if mode == "wrong channel" {
				config.Templates[1].Channel, config.Templates[1].Subject = delivery.ChannelSMS, ""
			} else {
				config.Templates[1].Body = "No verification code"
			}
			issuer, err := NewMFAEnrollmentIssuerWithPreferredLocale(config, func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
				return "", nil
			})
			if err != nil {
				return
			}
			if generate, err := issuer.PrepareEnrollmentGeneration(context.Background(), root, inputWire); err == nil || generate != nil {
				t.Fatal("ineligible configured locale returned generation custody")
			}
		})
	}
	config, _, _, _ := mfaEnrollmentLocaleFixture(t, delivery.ChannelEmail)
	if issuer, err := NewMFAEnrollmentIssuerWithPreferredLocale(config, nil); !errors.Is(err, ErrInvalidConfiguration) || issuer != nil {
		t.Fatal("explicit saved-language constructor accepted an absent callback")
	}
	config.LocaleChain[1], config.Templates[1].Locale = "FI", "FI"
	if issuer, err := NewMFAEnrollmentIssuerWithPreferredLocale(config, func(context.Context, identity.TenantID, identity.UserID, authentication.BearerCredential) (string, error) {
		return "fi", nil
	}); !errors.Is(err, ErrInvalidConfiguration) || issuer != nil {
		t.Fatal("saved-language constructor accepted a noncanonical configured locale")
	}
}

// Inspect the existing authenticated checkpoint and fixed test envelope, so the
// assertions observe the sole native generator's actual encrypted delivery.
func mfaEnrollmentLocaleMessage(t *testing.T, issuer *MFAEnrollmentIssuer, prepared PreparedMFAEnrollmentSend) struct {
	Channel               delivery.Channel
	Address, Locale, Body string
} {
	t.Helper()
	ctx := context.Background()
	wire, err := issuer.DeliveryContributor().CheckpointPreparation(ctx, prepared.phase.prepared, 1)
	if err != nil || len(wire) < 19 || string(wire[:5]) != "IDDP1" || binary.BigEndian.Uint16(wire[17:19]) != 1 {
		t.Fatal("invalid actual delivery checkpoint", err)
	}
	defer clear(wire)
	rest := wire[19:]
	read := func() []byte {
		if len(rest) < 4 {
			t.Fatal("truncated actual delivery checkpoint")
		}
		n := uint64(binary.BigEndian.Uint32(rest[:4]))
		rest = rest[4:]
		if n > uint64(len(rest)) {
			t.Fatal("invalid actual delivery checkpoint length")
		}
		field := rest[:n]
		rest = rest[n:]
		return field
	}
	aad := read()
	_ = read()
	ciphertext := read()
	values := map[string]string{}
	for len(aad) > 0 {
		var pair [2]string
		for i := range pair {
			if len(aad) < 4 {
				t.Fatal("truncated delivery context")
			}
			n := uint64(binary.BigEndian.Uint32(aad[:4]))
			aad = aad[4:]
			if n > uint64(len(aad)) {
				t.Fatal("invalid delivery context length")
			}
			pair[i], aad = string(aad[:n]), aad[n:]
		}
		values[pair[0]] = pair[1]
	}
	bound, err := envelope.NewContext(values)
	if err != nil || len(ciphertext) < 41 || string(ciphertext[:5]) != "IDEP1" {
		t.Fatal("invalid existing delivery custody", err)
	}
	sealed, err := envelope.ParseEnvelope(ciphertext[9 : len(ciphertext)-32])
	if err != nil {
		t.Fatal("invalid existing envelope")
	}
	keys, err := keyring.New(map[string][]byte{"issue-envelope": bytes.Repeat([]byte{0x71}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	service, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := service.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: bound})
	defer clear(plain)
	if err != nil {
		t.Fatal("actual encrypted delivery did not decrypt")
	}
	var message struct {
		Channel               delivery.Channel
		Address, Locale, Body string
	}
	if json.Unmarshal(plain, &message) != nil {
		t.Fatal("invalid actual delivery payload")
	}
	return message
}
