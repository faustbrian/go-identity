package postgres

import (
	"context"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func otpReplacementAgreementFixture(t *testing.T) (*Contributor, identity.FeatureCommandSpec, kernel.OTPAttemptPlan, bearerauth.BearerCredential, nativeCustody, nativeFlow) {
	t.Helper()
	config, original, _ := otpReplacementSessionFixture(t)
	issuer, err := NewMFAOTPReplacementIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	root, input := otpReplacementSendFixture(t, original)
	wire, err := issuer.Generate(t.Context(), root, input, 1)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := issuer.Restore(t.Context(), root, input, 1, wire)
	if err != nil {
		t.Fatal(err)
	}
	record, err := input.record(config.Policy, prepared.root.Binding)
	if err != nil {
		t.Fatal(err)
	}
	inputWire, err := encodeSendRequestRecord(record, prepared.root.Binding)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(inputWire)
	confirmation, err := issuer.RestoreEnrollmentConfirmation(t.Context(), root, inputWire, 1, wire)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := root.Feature()
	spec.Operation = mfaEnrollmentConfirmationOperation()
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	spec.Binding.CommandID = "BQUFBQUFBQUFBQUFBQUFBQ"
	spec.Binding.CorrelationID = string(spec.Binding.CommandID)
	spec.Fields = append(spec.Fields,
		identity.FeatureField{Name: "factor.parent-purpose", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "identity.mfa.factor-update"}},
		identity.FeatureField{Name: "factor.otp.channel", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "email"}},
		identity.FeatureField{Name: "factor.source-send", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(prepared.root.Binding.CommandID)}},
	)
	bearer, _ := root.SessionToken()
	verify, err := identity.NewFeatureSessionCommand(spec, bearer)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := auth.NewOneTimeCode("123456")
	command, plan, err := confirmation.(*mfaEnrollmentConfirmation).prepare(t.Context(), verify, code, 1, 7)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ = command.Feature()
	custody, flow, err := issuer.store.consumingOriginal(t.Context(), spec, plan, bearer)
	if err != nil {
		t.Fatal("original completed password/OTP custody did not authenticate", err)
	}
	return issuer.store, spec, plan, bearer, custody, flow
}

func TestOTPReplacementAgreementPreservesAuthenticatedFullOriginalSource(t *testing.T) {
	p, spec, plan, bearer, custody, flow := otpReplacementAgreementFixture(t)
	source, selected, err := p.otpReplacementSessionSource(spec, custody, flow)
	want, wantErr := sessionpg.MFAOTPReplacementSessionSource(flow.session)
	if err != nil || wantErr != nil || !selected || source != want {
		t.Fatal("exact native replacement lost its complete authenticated original source", err, wantErr)
	}
	if _, _, err := p.consumingOriginal(t.Context(), spec, plan, bearerauth.NewBearerCredential("invalid")); err == nil {
		t.Fatal("replacement classification authenticated an invalid submitted bearer")
	}
	changedPlan := plan
	changedPlan.ScopeDigest[0] ^= 1
	if _, _, err := p.consumingOriginal(t.Context(), spec, changedPlan, bearer); err == nil {
		t.Fatal("replacement classification adopted a changed original challenge scope")
	}
	sessionSpec, _ := flow.session.Bindings()
	sessionSpec.LastActivityAt = sessionSpec.LastActivityAt.Add(time.Nanosecond)
	changed, err := session.NewSessionWithPasswordMFA(sessionSpec, flow.session.MFAAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	flow.session = changed
	if got, selected, err := p.otpReplacementSessionSource(spec, custody, flow); err == nil || !selected || got != (kernel.OTPReplacementSessionSource{}) {
		t.Fatal("same ID/version substituted a different immutable original session")
	}
}

func TestOTPReplacementAgreementRejectsMalformedReplacementWithoutFallback(t *testing.T) {
	p, spec, _, _, custody, flow := otpReplacementAgreementFixture(t)
	for _, test := range []struct {
		name   string
		change func(*identity.FeatureCommandSpec, *nativeCustody, *nativeFlow)
	}{
		{"missing parent", func(s *identity.FeatureCommandSpec, _ *nativeCustody, _ *nativeFlow) { s.Fields[0].Value.Text = "" }},
		{"confirmation as parent", func(s *identity.FeatureCommandSpec, _ *nativeCustody, _ *nativeFlow) {
			s.Fields[0].Value.Text = string(s.Binding.CommandID)
		}},
		{"record as parent", func(s *identity.FeatureCommandSpec, _ *nativeCustody, _ *nativeFlow) {
			s.Fields[0].Value.Text = s.Binding.RecordID
		}},
		{"enable purpose", func(s *identity.FeatureCommandSpec, _ *nativeCustody, _ *nativeFlow) {
			s.Fields[1].Value.Text = "identity.mfa.enable"
		}},
		{"sms channel", func(s *identity.FeatureCommandSpec, _ *nativeCustody, _ *nativeFlow) { s.Fields[2].Value.Text = "sms" }},
		{"wrong field kind", func(s *identity.FeatureCommandSpec, _ *nativeCustody, _ *nativeFlow) {
			s.Fields[2].Value.Kind = identity.FeatureBytes
		}},
		{"duplicate channel", func(s *identity.FeatureCommandSpec, _ *nativeCustody, _ *nativeFlow) {
			s.Fields = append(s.Fields, s.Fields[2])
		}},
		{"foreign record", func(s *identity.FeatureCommandSpec, _ *nativeCustody, _ *nativeFlow) {
			s.Binding.RecordID = "BgYGBgYGBgYGBgYGBgYGBg"
		}},
		{"absent retained authority", func(_ *identity.FeatureCommandSpec, c *nativeCustody, _ *nativeFlow) { c.authority = nil }},
		{"absent authenticated source", func(_ *identity.FeatureCommandSpec, _ *nativeCustody, f *nativeFlow) { f.session = session.Session{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate, original, admitted := spec, custody, flow
			candidate.Fields = append([]identity.FeatureField(nil), spec.Fields...)
			test.change(&candidate, &original, &admitted)
			got, selected, err := p.otpReplacementSessionSource(candidate, original, admitted)
			if err == nil || !selected || got != (kernel.OTPReplacementSessionSource{}) {
				t.Fatal("malformed replacement selected ordinary admission or retained source")
			}
		})
	}
}

func TestOTPReplacementAgreementIsNotSelectedByOrdinaryOTPOrAnotherSchema(t *testing.T) {
	p, spec, _, _, custody, flow := otpReplacementAgreementFixture(t)
	profile := *p.session
	profile.otpReplacement = false
	ordinary := *p
	ordinary.session = &profile
	if got, selected, err := ordinary.otpReplacementSessionSource(spec, custody, flow); err != nil || selected || got != (kernel.OTPReplacementSessionSource{}) {
		t.Fatal("command fields selected replacement without the native issuer")
	}
	for _, schema := range []string{"mfa-otp-verify", "mfa-otp-step-up", "mfa-otp-send"} {
		candidate := spec
		candidate.Operation.SchemaID, candidate.Binding.SchemaID = schema, schema
		if got, selected, err := p.otpReplacementSessionSource(candidate, custody, flow); err != nil || selected || got != (kernel.OTPReplacementSessionSource{}) {
			t.Fatal("replacement agreement crossed into another OTP schema", schema)
		}
	}
}

func TestOTPReplacementAgreementCheckAndFinalizeRequireActualProtectedWork(t *testing.T) {
	p, spec, plan, _, custody, flow := otpReplacementAgreementFixture(t)
	binding := kernel.OTPReservationBinding{Command: spec.Binding, Plan: plan}
	if err := p.checkOTPConsumingFlow(context.Background(), kernel.OTPApplyWork{}, binding, spec, custody, flow); err == nil {
		t.Fatal("terminal Check accepted source metadata without live same-Work evidence")
	}
	if err := p.finalizeOTPConsumingFlow(context.Background(), kernel.OTPFinalizeWork{}, binding, spec, custody, flow); err == nil {
		t.Fatal("Finalize accepted source metadata without independent same-Work evidence")
	}
	if err := p.CheckOTP(t.Context(), kernel.OTPApplyWork{}); err == nil {
		t.Fatal("native Check accepted an unbound protected invocation")
	}
	if err := p.FinalizeOTP(t.Context(), kernel.OTPFinalizeWork{}); err == nil {
		t.Fatal("native Finalize accepted an unbound protected invocation")
	}
}
