package passkeyhttp

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
	webauthn "github.com/faustbrian/go-webauthn"
)

func TestRegistrationOptionsWireBindsSelectedAttestation(t *testing.T) {
	for _, profile := range []struct {
		name       string
		policy     webauthn.AttestationPolicy
		advertised string
	}{{"default-none", webauthn.NoneAttestation, "none"}, {"packed-self", webauthn.PackedSelfAttestation, "direct"}} {
		t.Run(profile.name, func(t *testing.T) {
			c, _, _, _ := signupFixture(t)
			feature, err := NewFeature(FeatureConfig{Signup: &c, RegistrationAttestation: profile.policy})
			if err != nil {
				t.Fatal(err)
			}
			_, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Registration attestation", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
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
					t.Fatal("missing selected response schema", part)
				}
			}
			for _, value := range []string{"none", "direct", "indirect", "enterprise", "unknown"} {
				t.Run(value, func(t *testing.T) {
					wire := fmt.Sprintf(`{"commandID":"AAAAAAAAAAAAAAAAAAAAAQ","commitOutcome":"committed","replayed":false,"options":{"publicKey":{"challenge":"%s","timeout":300000,"userVerification":"required","rp":{"id":"tenant.example","name":"Tenant"},"user":{"id":"%s","name":"%s","displayName":"%s"},"pubKeyCredParams":[{"type":"public-key","alg":-7}],"attestation":%q,"authenticatorSelection":{"userVerification":"required","residentKey":"required","requireResidentKey":true}}}}`, strings.Repeat("A", 43), strings.Repeat("A", 43), strings.Repeat("A", 43), strings.Repeat("A", 43), value)
					instance, err := parse.JSON(t.Context(), strings.NewReader(wire), parse.DefaultLimits())
					if err != nil {
						t.Fatal(err)
					}
					report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
					if err != nil || report.Valid() != (value == profile.advertised) {
						t.Fatalf("selected %s response validity=%v: %v", profile.advertised, report.Valid(), err)
					}
				})
			}
		})
	}
}

func TestRegistrationAttestationMetadataRejectsInvalidOrAbsentRoute(t *testing.T) {
	c, _, _, _ := signupFixture(t)
	for _, selection := range []FeatureConfig{
		{Signup: &c, RegistrationAttestation: webauthn.AttestationPolicy(255)},
		{RegistrationAttestation: webauthn.PackedSelfAttestation},
	} {
		if _, err := NewFeature(selection); err == nil {
			t.Fatal("invalid or unselected registration policy acquired response metadata")
		}
	}
}
