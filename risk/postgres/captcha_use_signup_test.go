package postgres

import (
	"bytes"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestCaptchaUseNativeSignupPreservesOpaqueCustody(t *testing.T) {
	flow := captchaFlowFixture()
	flow.Operation = "identity.password.signup"
	use, key, _, spec := captchaUseCommandFixture(t, flow)
	spec.Binding.RecordID, spec.Binding.SchemaID = "", "password-signup"
	spec.Operation.RecordRequirement, spec.Operation.SchemaID = identity.FeatureRecordOmitted, spec.Binding.SchemaID
	cookie := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	const originalPassword = "synthetic-original-password"
	secret, err := primitive.NewSecret([]byte(originalPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	const hash = "synthetic-encoded-verifier"
	for _, tc := range []struct {
		name  string
		build func(identity.FeatureCommandSpec) (identity.Command, error)
		read  func(identity.Command) (identity.FeatureCommandSpec, bool)
	}{
		{"original", func(input identity.FeatureCommandSpec) (identity.Command, error) {
			return identity.NewFeaturePasswordSignupInputCommand(input, secret, cookie)
		}, identity.Command.PasswordSignupInputFeature},
		{"generated", func(input identity.FeatureCommandSpec) (identity.Command, error) {
			return identity.NewFeaturePasswordSignupCommand(input, hash, cookie)
		}, identity.Command.PasswordSignupFeature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original, err := tc.build(spec)
			if err != nil {
				t.Fatal(err)
			}
			mapped, plan, err := MapCaptchaUsePasswordSignup(use, original)
			if err != nil || plan != captchaUsePlan(use.Prepared()) {
				t.Fatal("signup did not retain its exact signed CAPTCHA plan", err)
			}
			projection, ok := tc.read(mapped)
			if !ok || projection.Binding != spec.Binding || projection.Operation != spec.Operation || len(projection.Fields) <= len(spec.Fields) {
				t.Fatal("CAPTCHA mapping discarded the original signup variant or binding")
			}
			if _, ok := mapped.Feature(); ok {
				t.Fatal("ordinary feature access bypassed opaque signup custody")
			}
			if tc.name == "original" {
				borrowed, originalCookie, ok := mapped.PasswordSignupInputCustody()
				if !ok || originalCookie.Token() != cookie.Token() {
					t.Fatal("CAPTCHA mapping changed original password or cookie custody")
				}
				if err := borrowed.Use(func(raw []byte) error {
					if !bytes.Equal(raw, []byte(originalPassword)) {
						return errors.New("unexpected borrowed bytes")
					}
					return nil
				}); err != nil {
					t.Fatal("CAPTCHA mapping changed original password custody", err)
				}
			} else {
				encoded, originalCookie, ok := mapped.PasswordSignupCustody()
				if !ok || encoded != hash || originalCookie.Token() != cookie.Token() {
					t.Fatal("CAPTCHA mapping changed prepared verifier or cookie custody")
				}
			}
			claim, err := restoreCaptchaUseCommand(mapped, []risk.EvidenceKey{key}, 3)
			if err != nil || !reflect.DeepEqual(claim.Prepared(), use.Prepared()) {
				t.Fatal("native risk cannot recover exact signed CAPTCHA custody from signup", err)
			}
			wrong := spec
			wrong.Binding.CommandID = "AwMDAwMDAwMDAwMDAwMDAw"
			foreign, err := tc.build(wrong)
			if err != nil {
				t.Fatal(err)
			}
			for _, reject := range []identity.Command{foreign, mapped, {}} {
				out, got, err := MapCaptchaUsePasswordSignup(use, reject)
				if !errors.Is(err, risk.ErrInvalidEvidenceExecution) || out != (identity.Command{}) || got != (identitypostgres.CaptchaEvidencePlan{}) {
					t.Fatal("CAPTCHA mapping admitted a changed command, duplicate fields or empty custody", err)
				}
			}
		})
	}
}
