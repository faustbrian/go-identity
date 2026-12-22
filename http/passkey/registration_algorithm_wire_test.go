package passkeyhttp

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
	webauthn "github.com/faustbrian/go-webauthn"
)

func TestRegistrationOptionsWireBoundsSupportedAlgorithmLists(t *testing.T) {
	for _, algorithms := range [][]webauthn.Algorithm{nil, {webauthn.EdDSA}, {webauthn.RS256}, {webauthn.ES256, webauthn.EdDSA}, {webauthn.EdDSA, webauthn.RS256, webauthn.ES256}} {
		for _, profile := range []string{"password-enrollment", "signup", "session-enrollment", "password-and-signup", "session-and-signup"} {
			t.Run(fmt.Sprint(algorithms, profile), func(t *testing.T) {
				proveRegistrationAlgorithmWire(t, profile, algorithms)
			})
		}
	}
}

func TestRegistrationAlgorithmsProjectionRequiresValidRegistrationSelection(t *testing.T) {
	c, _, _, _ := signupFixture(t)
	for _, algorithms := range [][]webauthn.Algorithm{{}, {webauthn.ES256, webauthn.ES256}, {-999}, {webauthn.ES256, webauthn.EdDSA, webauthn.RS256, webauthn.ES256}} {
		if _, err := NewFeature(FeatureConfig{Signup: &c, RegistrationAlgorithms: algorithms}); err == nil {
			t.Fatal("invalid registration algorithm projection accepted", algorithms)
		}
	}
	deletion, _, _, _, _ := deletionFixture(t)
	if _, err := NewFeature(FeatureConfig{Delete: &deletion, RegistrationAlgorithms: []webauthn.Algorithm{webauthn.RS256}}); err == nil {
		t.Fatal("registration algorithm projection accepted without a registration route")
	}
}

func proveRegistrationAlgorithmWire(t *testing.T, profile string, algorithms []webauthn.Algorithm) {
	t.Helper()
	selection := FeatureConfig{RegistrationAlgorithms: algorithms}
	switch profile {
	case "password-enrollment", "password-and-signup":
		c, _, _, _, _, _ := registrationFixture(t)
		selection.Registration = &c
	case "session-enrollment", "session-and-signup":
		c, _, _, _, _ := sessionEnrollmentFixture(t)
		selection.SessionEnrollment = &c
	}
	if strings.Contains(profile, "signup") {
		c, _, _, _ := signupFixture(t)
		if selection.Registration != nil {
			c.OptionsRate, c.VerificationRate = selection.Registration.OptionsRate, selection.Registration.VerificationRate
		}
		if selection.SessionEnrollment != nil {
			c.OptionsRate, c.VerificationRate = selection.SessionEnrollment.OptionsRate, selection.SessionEnrollment.VerificationRate
		}
		selection.Signup = &c
	}
	feature, err := NewFeature(selection)
	if err != nil {
		t.Fatal(err)
	}
	_, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Registration algorithms", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := parsed.Raw()
	for _, part := range []string{"paths", "/v1/passkey/register-options", "post", "responses", "200", "content", "application/json", "schema"} {
		var ok bool
		node, ok = node.Lookup(part)
		if !ok {
			t.Fatal("missing selected registration response schema", part)
		}
	}
	selected := algorithms
	if selected == nil {
		selected = []webauthn.Algorithm{webauthn.ES256}
	}
	// Each candidate is valid exactly when it lists every selected algorithm
	// once, as the native owner emits it; shape errors are never valid. These
	// are response instances, not native credentials or authorization.
	for _, candidate := range []struct {
		name, parameters string
		algorithms       []webauthn.Algorithm
	}{
		{"es256", `[{"type":"public-key","alg":-7}]`, []webauthn.Algorithm{webauthn.ES256}},
		{"ed25519", `[{"type":"public-key","alg":-8}]`, []webauthn.Algorithm{webauthn.EdDSA}},
		{"rs256", `[{"type":"public-key","alg":-257}]`, []webauthn.Algorithm{webauthn.RS256}},
		{"es256-ed25519", `[{"type":"public-key","alg":-7},{"type":"public-key","alg":-8}]`, []webauthn.Algorithm{webauthn.ES256, webauthn.EdDSA}},
		{"ed25519-rs256-es256", `[{"type":"public-key","alg":-8},{"type":"public-key","alg":-257},{"type":"public-key","alg":-7}]`, []webauthn.Algorithm{webauthn.EdDSA, webauthn.RS256, webauthn.ES256}},
		{"es256-rs256", `[{"type":"public-key","alg":-7},{"type":"public-key","alg":-257}]`, []webauthn.Algorithm{webauthn.ES256, webauthn.RS256}},
		{"empty", `[]`, nil},
		{"null", `null`, nil},
		{"duplicate-es256", `[{"type":"public-key","alg":-7},{"alg":-7,"type":"public-key"}]`, nil},
		{"duplicate-rs256", `[{"type":"public-key","alg":-257},{"alg":-257,"type":"public-key"}]`, nil},
		{"unknown", `[{"type":"public-key","alg":0}]`, nil},
		{"all-plus-unknown", `[{"type":"public-key","alg":-7},{"type":"public-key","alg":-8},{"type":"public-key","alg":-257},{"type":"public-key","alg":0}]`, nil},
		{"wrong-type", `[{"type":"other","alg":-8}]`, nil},
		{"missing-algorithm", `[{"type":"public-key"}]`, nil},
		{"string-algorithm", `[{"type":"public-key","alg":"-8"}]`, nil},
		{"extra-field", `[{"type":"public-key","alg":-8,"curve":"Ed25519"}]`, nil},
	} {
		want := len(candidate.algorithms) == len(selected)
		for _, algorithm := range candidate.algorithms {
			want = want && slices.Contains(selected, algorithm)
		}
		wire := fmt.Sprintf(`{"commandID":"AAAAAAAAAAAAAAAAAAAAAQ","commitOutcome":"committed","replayed":false,"options":{"publicKey":{"challenge":"%s","timeout":300000,"userVerification":"required","rp":{"id":"tenant.example","name":"Tenant"},"user":{"id":"%s","name":"%s","displayName":"%s"},"pubKeyCredParams":%s,"attestation":"none","authenticatorSelection":{"userVerification":"required","residentKey":"required","requireResidentKey":true}}}}`, strings.Repeat("A", 43), strings.Repeat("A", 43), strings.Repeat("A", 43), strings.Repeat("A", 43), candidate.parameters)
		instance, err := parse.JSON(t.Context(), strings.NewReader(wire), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
		if err != nil || report.Valid() != want {
			t.Fatalf("%s: selected registration response valid=%v, want %v: %v", candidate.name, report.Valid(), want, err)
		}
	}
}
