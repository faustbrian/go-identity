package postgres

import (
	"bytes"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	primitive "github.com/faustbrian/go-password/v2"
)

func captchaSigninCommandFixture(t *testing.T) (risk.CaptchaEvidenceUse, risk.EvidenceKey, identity.FeatureCommandSpec, primitive.Secret, auth.BearerCredential) {
	t.Helper()
	use, key, _, spec := captchaUseCommandFixture(t, captchaFlowFixture())
	spec.Binding.RecordID, spec.Binding.SchemaID = "", "password-signin"
	spec.Operation.RecordRequirement, spec.Operation.SchemaID = identity.FeatureRecordOmitted, spec.Binding.SchemaID
	secret, err := primitive.NewSecret([]byte("synthetic-original-signin-password"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secret.Destroy)
	cookie := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	return use, key, spec, secret, cookie
}

func TestCaptchaUseNativeSigninPreservesOpaqueCustody(t *testing.T) {
	use, key, spec, secret, cookie := captchaSigninCommandFixture(t)
	original, err := identity.NewFeaturePasswordSigninCommand(spec, secret, cookie)
	if err != nil {
		t.Fatal(err)
	}
	mapped, plan, err := MapCaptchaUsePasswordSignin(use, original)
	if err != nil || plan != captchaUsePlan(use.Prepared()) {
		t.Fatal("signin did not retain the exact signed CAPTCHA plan", err)
	}
	projection, ok := mapped.PasswordSigninFeature()
	if !ok || projection.Binding != spec.Binding || projection.Operation != spec.Operation || len(projection.Fields) <= len(spec.Fields) {
		t.Fatal("CAPTCHA mapping discarded the original signin variant or binding")
	}
	originalProjection, _ := original.PasswordSigninFeature()
	protectedFields := make([]identity.FeatureField, 0, len(originalProjection.Fields))
	for _, field := range projection.Fields {
		if field.Name != "captcha" && !strings.HasPrefix(field.Name, "captcha.") {
			protectedFields = append(protectedFields, field)
		}
	}
	if !reflect.DeepEqual(protectedFields, originalProjection.Fields) {
		t.Fatal("CAPTCHA mapping changed original protected signin fields")
	}
	if _, ok := mapped.Feature(); ok {
		t.Fatal("ordinary feature access bypassed opaque signin custody")
	}
	borrowed, originalCookie, ok := mapped.PasswordSigninCustody()
	if !ok || originalCookie.Token() != cookie.Token() {
		t.Fatal("CAPTCHA mapping changed original pre-auth cookie custody")
	}
	if err := borrowed.Use(func(raw []byte) error {
		if !bytes.Equal(raw, []byte("synthetic-original-signin-password")) {
			return errors.New("unexpected borrowed password")
		}
		return nil
	}); err != nil {
		t.Fatal("CAPTCHA mapping changed original password custody", err)
	}
	claim, err := restoreCaptchaUseCommand(mapped, []risk.EvidenceKey{key}, 3)
	if err != nil || !reflect.DeepEqual(claim.Prepared(), use.Prepared()) {
		t.Fatal("native reservation cannot recover exact signed CAPTCHA custody from signin", err)
	}
	if _, ok := captchaUseFeature(mapped); !ok {
		t.Fatal("native reservation does not select protected signin")
	}
	secret.Destroy()
	if borrowed.Use(func([]byte) error { return nil }) == nil {
		t.Fatal("CAPTCHA mapping detached password custody from its original destruction owner")
	}
}

func TestCaptchaUseNativeSigninRejectsSubstitution(t *testing.T) {
	use, _, spec, secret, cookie := captchaSigninCommandFixture(t)
	for _, tc := range []struct {
		name   string
		mutate func(*identity.FeatureCommandSpec)
	}{
		{"command", func(s *identity.FeatureCommandSpec) { s.Binding.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" }},
		{"actor", func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "foreign" }},
		{"tenant", func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "foreign" }},
		{"anonymous flow", func(s *identity.FeatureCommandSpec) { s.Binding.AnonymousFlowID = "foreign" }},
		{"reserved namespace", func(s *identity.FeatureCommandSpec) {
			s.Fields = append(s.Fields, textField("captcha.foreign", "foreign"))
		}},
		{"username profile", func(s *identity.FeatureCommandSpec) {
			s.Operation.Owner, s.Operation.OperationID, s.Operation.SchemaID = "identity/username", "identity.username.signin", "username-signin"
			s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
		}},
		{"phone profile", func(s *identity.FeatureCommandSpec) {
			s.Operation.Owner, s.Operation.OperationID, s.Operation.SchemaID = "identity/phone", "identity.phone.password-signin", "phone-password-signin"
			s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
		}},
		{"user subject", func(s *identity.FeatureCommandSpec) {
			s.Operation.SubjectRequirement = identity.FeatureSubjectUser
			s.Binding.UserID, s.Binding.AnonymousFlowID = "subject", ""
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := spec
			changed.Fields = append([]identity.FeatureField(nil), spec.Fields...)
			tc.mutate(&changed)
			command, err := identity.NewFeaturePasswordSigninCommand(changed, secret, cookie)
			if err != nil {
				t.Fatal("substitution did not reach typed mapper", err)
			}
			out, plan, err := MapCaptchaUsePasswordSignin(use, command)
			if !errors.Is(err, risk.ErrInvalidEvidenceExecution) || out != (identity.Command{}) || plan != (identitypostgres.CaptchaEvidencePlan{}) {
				t.Fatal("CAPTCHA mapping admitted a substituted binding, unsupported profile or foreign custody", err)
			}
		})
	}

	original, err := identity.NewFeaturePasswordSigninCommand(spec, secret, cookie)
	if err != nil {
		t.Fatal(err)
	}
	mapped, _, err := MapCaptchaUsePasswordSignin(use, original)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []identity.Command{mapped, ordinary, {}} {
		out, plan, err := MapCaptchaUsePasswordSignin(use, command)
		if !errors.Is(err, risk.ErrInvalidEvidenceExecution) || out != (identity.Command{}) || plan != (identitypostgres.CaptchaEvidencePlan{}) {
			t.Fatal("CAPTCHA mapping admitted duplicate fields or absent typed custody", err)
		}
	}
	if out, plan, err := MapCaptchaUsePasswordSignin(risk.CaptchaEvidenceUse{}, original); !errors.Is(err, risk.ErrInvalidEvidenceExecution) || out != (identity.Command{}) || plan != (identitypostgres.CaptchaEvidencePlan{}) {
		t.Fatal("CAPTCHA mapping admitted unsigned use", err)
	}
}

func TestCaptchaUseNativeSigninRejectsUnsupportedMatchedProfiles(t *testing.T) {
	for _, tc := range []struct {
		name, owner, action, schema string
		subject                     bool
		restorable                  bool
	}{
		{"username", "identity/username", "identity.username.signin", "username-signin", false, true},
		{"user subject", "identity/password", "identity.password.signin", "password-signin", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flow := captchaFlowFixture()
			flow.Operation = risk.Action(tc.action)
			if tc.subject {
				flow.Subject, flow.AnonymousFlow = "subject", ""
			}
			use, key, _, spec := captchaUseCommandFixture(t, flow)
			spec.Binding.RecordID, spec.Binding.SchemaID = "", tc.schema
			spec.Operation.Owner, spec.Operation.SchemaID = tc.owner, tc.schema
			spec.Operation.RecordRequirement = identity.FeatureRecordOmitted
			_, _, _, secret, cookie := captchaSigninCommandFixture(t)
			command, err := identity.NewFeaturePasswordSigninCommand(spec, secret, cookie)
			if err != nil {
				t.Fatal("unsupported matched profile did not reach typed mapper", err)
			}
			out, plan, err := MapCaptchaUsePasswordSignin(use, command)
			if !errors.Is(err, risk.ErrInvalidEvidenceExecution) || out != (identity.Command{}) || plan != (identitypostgres.CaptchaEvidencePlan{}) {
				t.Fatal("typed mapper admitted an unsupported profile with matching signed evidence", err)
			}
			if _, ok := captchaUseFeature(command); ok != tc.restorable {
				t.Fatal("native reservation selected the wrong typed profile")
			}
			// Username has its own explicit mapper and shares signed restoration,
			// but remains unsupported by the email mapper above. User-subject
			// custody remains unsupported even with matching signed evidence.
			wrapped, _, err := mapCaptchaUseCommand(use, spec, func(s identity.FeatureCommandSpec) (identity.Command, error) {
				return identity.NewFeaturePasswordSigninCommand(s, secret, cookie)
			})
			if err != nil {
				t.Fatal("fixture did not attach matching signed custody", err)
			}
			claim, err := restoreCaptchaUseCommand(wrapped, []risk.EvidenceKey{key}, 3)
			if tc.restorable {
				if err != nil || !reflect.DeepEqual(claim.Prepared(), use.Prepared()) {
					t.Fatal("native reservation did not restore exact supported typed custody", err)
				}
			} else if !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
				t.Fatal("native reservation restored unsupported typed custody", err)
			}
		})
	}
}

func TestCaptchaUseNativeSigninRejectsAdministratorCustody(t *testing.T) {
	flow := captchaFlowFixture()
	flow.Kind, flow.PreAuthTransaction, flow.Actor = risk.FlowAdministrator, "", "administrator"
	use, key, _, spec := captchaUseCommandFixture(t, flow)
	spec.Binding.RecordID, spec.Binding.SchemaID = "", "password-signin"
	spec.Operation.RecordRequirement, spec.Operation.SchemaID = identity.FeatureRecordOmitted, spec.Binding.SchemaID
	_, _, _, secret, cookie := captchaSigninCommandFixture(t)
	command, err := identity.NewFeaturePasswordSigninCommand(spec, secret, cookie)
	if err != nil {
		t.Fatal(err)
	}
	out, plan, err := MapCaptchaUsePasswordSignin(use, command)
	if !errors.Is(err, risk.ErrInvalidEvidenceExecution) || out != (identity.Command{}) || plan != (identitypostgres.CaptchaEvidencePlan{}) {
		t.Fatal("signin mapper admitted administrator evidence instead of original pre-auth custody", err)
	}
	wrapped, _, err := mapCaptchaUseCommand(use, spec, func(s identity.FeatureCommandSpec) (identity.Command, error) {
		return identity.NewFeaturePasswordSigninCommand(s, secret, cookie)
	})
	if err != nil {
		t.Fatal("fixture did not attach matching administrator custody", err)
	}
	if _, err := restoreCaptchaUseCommand(wrapped, []risk.EvidenceKey{key}, 3); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("native reservation restored administrator custody as password signin", err)
	}
}
