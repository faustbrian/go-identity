package postgres

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

func captchaPhoneSigninCommandFixture(t *testing.T, flow risk.FlowContextInput) (risk.CaptchaEvidenceUse, risk.EvidenceKey, risk.CaptchaEvidenceIssuerConfig, identity.Command) {
	t.Helper()
	use, key, cfg, spec := captchaUseCommandFixture(t, flow)
	spec.Binding.RecordID, spec.Binding.SchemaID = "", "phone-password-signin"
	spec.Operation.Owner, spec.Operation.SchemaID = "identity/phone", spec.Binding.SchemaID
	spec.Operation.RecordRequirement = identity.FeatureRecordOmitted
	_, _, _, secret, cookie := captchaSigninCommandFixture(t)
	command, err := identity.NewFeaturePasswordSigninCommand(spec, secret, cookie)
	if err != nil {
		t.Fatal(err)
	}
	return use, key, cfg, command
}

func captchaPhoneSigninFlow() risk.FlowContextInput {
	flow := captchaFlowFixture()
	flow.Operation = "identity.phone.password-signin"
	return flow
}

func TestCaptchaUseNativePhoneSigninPreservesOpaqueCustody(t *testing.T) {
	use, key, _, original := captchaPhoneSigninCommandFixture(t, captchaPhoneSigninFlow())
	mapped, plan, err := MapCaptchaUsePhonePasswordSignin(use, original)
	if err != nil || plan != captchaUsePlan(use.Prepared()) {
		t.Fatal("phone signin did not retain the exact signed CAPTCHA plan", err)
	}
	want, _ := original.PasswordSigninFeature()
	got, ok := mapped.PasswordSigninFeature()
	if !ok || got.Binding != want.Binding || got.Operation != want.Operation {
		t.Fatal("CAPTCHA mapping replaced the phone signin profile or binding")
	}
	var protected []identity.FeatureField
	for _, field := range got.Fields {
		if field.Name != "captcha" && !strings.HasPrefix(field.Name, "captcha.") {
			protected = append(protected, field)
		}
	}
	if !reflect.DeepEqual(protected, want.Fields) {
		t.Fatal("CAPTCHA mapping changed original protected phone signin fields")
	}
	if _, ok := mapped.Feature(); ok {
		t.Fatal("ordinary feature access exposed phone signin custody")
	}
	originalSecret, originalCookie, _ := original.PasswordSigninCustody()
	borrowed, cookie, owned := mapped.PasswordSigninCustody()
	if !owned || cookie.Token() != originalCookie.Token() {
		t.Fatal("CAPTCHA mapping changed the original pre-auth cookie")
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
		t.Fatal("native reservation did not restore exact signed phone signin custody", err)
	}
	if _, ok := captchaUseFeature(mapped); !ok {
		t.Fatal("native reservation did not select protected phone signin")
	}
	if claim.Validate(plan.CheckedAt) != nil || claim.Validate(plan.ExpiresAt) == nil {
		t.Fatal("phone signin restoration renewed original evidence validity")
	}
	if out, p, err := MapCaptchaUsePasswordSignin(use, original); !errors.Is(err, risk.ErrInvalidEvidenceExecution) || out != (identity.Command{}) || p != (identitypostgres.CaptchaEvidencePlan{}) {
		t.Fatal("email-only mapper accepted the matched phone profile", err)
	}
	originalSecret.Destroy()
	if borrowed.Use(func([]byte) error { return nil }) == nil {
		t.Fatal("phone mapping detached password destruction ownership")
	}
}

func TestCaptchaUseNativePhoneSigninRejectsSubstitution(t *testing.T) {
	use, _, _, original := captchaPhoneSigninCommandFixture(t, captchaPhoneSigninFlow())
	spec, _ := original.PasswordSigninFeature()
	secret, cookie, _ := original.PasswordSigninCustody()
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := spec
			changed.Fields = append([]identity.FeatureField(nil), spec.Fields...)
			tc.mutate(&changed)
			command, err := identity.NewFeaturePasswordSigninCommand(changed, secret, cookie)
			if err != nil {
				t.Fatal("fixture did not reach typed mapper", err)
			}
			out, plan, err := MapCaptchaUsePhonePasswordSignin(use, command)
			if !errors.Is(err, risk.ErrInvalidEvidenceExecution) || out != (identity.Command{}) || plan != (identitypostgres.CaptchaEvidencePlan{}) {
				t.Fatal("phone mapping accepted substituted binding or profile", err)
			}
		})
	}
	mapped, _, err := MapCaptchaUsePhonePasswordSignin(use, original)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []identity.Command{mapped, ordinary, {}} {
		out, plan, err := MapCaptchaUsePhonePasswordSignin(use, command)
		if !errors.Is(err, risk.ErrInvalidEvidenceExecution) || out != (identity.Command{}) || plan != (identitypostgres.CaptchaEvidencePlan{}) {
			t.Fatal("phone mapping accepted duplicate CAPTCHA fields or absent typed custody", err)
		}
	}
	if out, plan, err := MapCaptchaUsePhonePasswordSignin(risk.CaptchaEvidenceUse{}, original); !errors.Is(err, risk.ErrInvalidEvidenceExecution) || out != (identity.Command{}) || plan != (identitypostgres.CaptchaEvidencePlan{}) {
		t.Fatal("phone mapping accepted unsigned use", err)
	}
}

func TestCaptchaUseNativePhoneSigninRejectsUnsupportedMatchedProfiles(t *testing.T) {
	for _, tc := range []struct {
		name, owner, action, schema string
	}{
		{"email", "identity/password", "identity.password.signin", "password-signin"},
		{"username", "identity/username", "identity.username.signin", "username-signin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flow := captchaFlowFixture()
			flow.Operation = risk.Action(tc.action)
			use, _, _, spec := captchaUseCommandFixture(t, flow)
			spec.Binding.RecordID = ""
			spec.Operation.Owner, spec.Operation.SchemaID, spec.Binding.SchemaID = tc.owner, tc.schema, tc.schema
			spec.Operation.RecordRequirement = identity.FeatureRecordOmitted
			_, _, _, secret, cookie := captchaSigninCommandFixture(t)
			command, err := identity.NewFeaturePasswordSigninCommand(spec, secret, cookie)
			if err != nil {
				t.Fatal(err)
			}
			out, plan, err := MapCaptchaUsePhonePasswordSignin(use, command)
			if !errors.Is(err, risk.ErrInvalidEvidenceExecution) || out != (identity.Command{}) || plan != (identitypostgres.CaptchaEvidencePlan{}) {
				t.Fatal("phone mapper accepted another matched operation", err)
			}
		})
	}
}

func TestCaptchaUseNativePhoneSigninRejectsNonPreAuthCustody(t *testing.T) {
	for _, kind := range []risk.FlowKind{risk.FlowPreAuth, risk.FlowAuthenticated, risk.FlowAdministrator} {
		t.Run(string(kind), func(t *testing.T) {
			flow := captchaPhoneSigninFlow()
			flow.Kind = kind
			switch kind {
			case risk.FlowPreAuth:
				flow.Subject, flow.AnonymousFlow = "subject", ""
			case risk.FlowAuthenticated:
				flow.Subject, flow.AnonymousFlow, flow.PreAuthTransaction, flow.Session = "subject", "", "", "session"
			case risk.FlowAdministrator:
				flow.PreAuthTransaction, flow.Actor = "", "administrator"
			}
			use, key, _, command := captchaPhoneSigninCommandFixture(t, flow)
			out, plan, err := MapCaptchaUsePhonePasswordSignin(use, command)
			if !errors.Is(err, risk.ErrInvalidEvidenceExecution) || out != (identity.Command{}) || plan != (identitypostgres.CaptchaEvidencePlan{}) {
				t.Fatal("phone mapper accepted non-anonymous-pre-auth custody", err)
			}
			spec, _ := command.PasswordSigninFeature()
			secret, cookie, _ := command.PasswordSigninCustody()
			wrapped, _, err := mapCaptchaUseCommand(use, spec, func(s identity.FeatureCommandSpec) (identity.Command, error) {
				return identity.NewFeaturePasswordSigninCommand(s, secret, cookie)
			})
			if err != nil {
				t.Fatal("fixture did not attach matching signed custody", err)
			}
			if _, err := restoreCaptchaUseCommand(wrapped, []risk.EvidenceKey{key}, 3); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
				t.Fatal("restoration accepted non-anonymous-pre-auth phone custody", err)
			}
		})
	}
}

func TestCaptchaUseNativePhoneSigninSelectedProfileAndSignedRestoration(t *testing.T) {
	use, key, cfg, original := captchaPhoneSigninCommandFixture(t, captchaPhoneSigninFlow())
	command, plan, err := MapCaptchaUsePhonePasswordSignin(use, original)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := risk.NewCaptchaEvidenceCustody(cfg)
	if err != nil {
		t.Fatal(err)
	}
	config := Config{Schema: "risk_store", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}}
	repository, err := NewRepository(config)
	if err != nil || repository.ValidateCaptchaUseCommand(command, plan) != nil {
		t.Fatal("selected verifier rejected exact phone custody", err)
	}
	wrong := plan
	wrong.Signature[0] ^= 1
	if !errors.Is(repository.ValidateCaptchaUseCommand(command, wrong), risk.ErrInvalidEvidenceExecution) {
		t.Fatal("phone admission accepted substituted plan")
	}
	config.CaptchaCustody = nil
	unselected, err := NewRepository(config)
	if err != nil || !errors.Is(unselected.ValidateCaptchaUseCommand(command, plan), risk.ErrInvalidEvidenceExecution) {
		t.Fatal("unselected CAPTCHA profile admitted phone custody", err)
	}
	cfg.Hostnames = []string{"foreign.example"}
	foreign, err := risk.NewCaptchaEvidenceCustody(cfg)
	if err != nil {
		t.Fatal(err)
	}
	config.CaptchaCustody = []risk.CaptchaEvidenceCustody{foreign}
	unselected, err = NewRepository(config)
	if err != nil || !errors.Is(unselected.ValidateCaptchaUseCommand(command, plan), risk.ErrInvalidEvidenceExecution) {
		t.Fatal("phone admission accepted a foreign current verifier profile", err)
	}
	if _, err := restoreCaptchaUseCommand(command, nil, 3); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("restoration accepted missing evidence keys")
	}
	if _, err := restoreCaptchaUseCommand(command, []risk.EvidenceKey{key}, 4); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("restoration accepted a foreign risk policy")
	}
	for _, name := range []string{"captcha.use-signature", "captcha.signature", "captcha.proof", "captcha.use-evidence", "captcha.request", "captcha.issuance-command"} {
		spec, _ := command.PasswordSigninFeature()
		for i := range spec.Fields {
			if spec.Fields[i].Name == name {
				if spec.Fields[i].Value.Kind == identity.FeatureBytes {
					spec.Fields[i].Value.Bytes[0] ^= 1
				} else {
					spec.Fields[i].Value.Text = "AwMDAwMDAwMDAwMDAwMDAw"
				}
			}
		}
		secret, cookie, _ := command.PasswordSigninCustody()
		altered, err := identity.NewFeaturePasswordSigninCommand(spec, secret, cookie)
		if err != nil {
			t.Fatal("altered custody did not reach restoration", err)
		}
		if _, err := restoreCaptchaUseCommand(altered, []risk.EvidenceKey{key}, 3); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
			t.Fatal("restoration accepted changed signed phone custody", name, err)
		}
	}
}
