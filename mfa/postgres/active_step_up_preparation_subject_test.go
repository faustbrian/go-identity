package mfapostgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// Only Original is used here. Current-authority admission requires separate
// real native primary/Coordinator integration tests, not this selector.
type stepUpSubjectPrimary struct {
	TOTPActivePrimary
	original session.Session
}

func (p stepUpSubjectPrimary) Original() (session.Session, error) { return p.original, nil }

func stepUpSubjectFixture(t *testing.T) *activeStepUpPhase {
	t.Helper()
	original := passwordMFALocaleFactorSession(t, "totp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	s, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	op := activeStepUpOperation()
	b := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: s.TenantID, UserID: s.UserID,
		ActorID: identity.ActorID(s.UserID), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: "mfa-policy", PolicyVersion: 1, CorrelationID: "AAAAAAAAAAAAAAAAAAAAAQ",
		RecordID: "BgYGBgYGBgYGBgYGBgYGBg",
	}
	c, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op})
	if err != nil {
		t.Fatal(err)
	}
	return &activeStepUpPhase{command: c, primary: stepUpSubjectPrimary{original: original},
		input: &activeStepUpInput{Binding: b, Factor: TOTPActiveFactorMetadata{
			Factor:    TOTPFactorMetadata{TenantID: b.TenantID, UserID: b.UserID, FactorID: b.RecordID},
			SessionID: s.SessionID, SessionVersion: s.Version,
		}},
	}
}

func TestActiveStepUpPreparationSubjectRetainsOriginalNativeSessionIdentity(t *testing.T) {
	p := stepUpSubjectFixture(t)
	got, err := p.FeaturePreparationSubject(p.command)
	if err != nil || got != "user-a" {
		t.Fatal("original authenticated subject unavailable before generation", err)
	}
	// This getter must not read encrypted snapshot bytes, decrypt a factor or
	// infer a subject from the request. The fixture has none of that custody.
	if p.input.Primary != nil || p.input.Wire != nil || p.request.Caller.Request.Subject.ID != "" {
		t.Fatal("fixture unexpectedly supplies request or ciphertext fallback")
	}
	foreign := stepUpSubjectFixture(t)
	if got, err := p.FeaturePreparationSubject(foreign.command); err == nil || got != "" {
		t.Fatal("separately constructed command acquired original association")
	}
}

func TestActiveStepUpPreparationSubjectRejectsChangedAssociation(t *testing.T) {
	for name, edit := range map[string]func(*activeStepUpPhase){
		"missing input":   func(p *activeStepUpPhase) { p.input = nil },
		"missing primary": func(p *activeStepUpPhase) { p.primary = nil },
		"empty original":  func(p *activeStepUpPhase) { p.primary = stepUpSubjectPrimary{} },
		"tenant":          func(p *activeStepUpPhase) { p.input.Factor.Factor.TenantID = "other" },
		"user":            func(p *activeStepUpPhase) { p.input.Factor.Factor.UserID = "other" },
		"factor":          func(p *activeStepUpPhase) { p.input.Factor.Factor.FactorID = "AAAAAAAAAAAAAAAAAAAAAg" },
		"session":         func(p *activeStepUpPhase) { p.input.Factor.SessionID = "other" },
		"session version": func(p *activeStepUpPhase) { p.input.Factor.SessionVersion++ },
		"binding":         func(p *activeStepUpPhase) { p.input.Binding.UserID = "other" },
		"coherent foreign binding": func(p *activeStepUpPhase) {
			p.input.Binding.UserID = "other"
			p.input.Binding.ActorID = "other"
			p.input.Factor.Factor.UserID = "other"
			spec, _ := p.command.Feature()
			spec.Binding = p.input.Binding
			var err error
			p.command, err = identity.NewFeatureCommand(spec)
			if err != nil {
				t.Fatal(err)
			}
		},
		"wrong operation": func(p *activeStepUpPhase) {
			spec, _ := p.command.Feature()
			spec.Operation.OperationID = "identity.mfa.totp-uri"
			spec.Operation.SchemaID = "mfa-totp-uri"
			spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
			p.input.Binding = spec.Binding
			var err error
			p.command, err = identity.NewFeatureCommand(spec)
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := stepUpSubjectFixture(t)
			edit(p)
			if got, err := p.FeaturePreparationSubject(p.command); err == nil || got != "" {
				t.Fatal("changed or unauthenticated association returned a subject")
			}
		})
	}
	var p *activeStepUpPhase
	if got, err := p.FeaturePreparationSubject(identity.Command{}); err == nil || got != "" {
		t.Fatal("absent native owner returned a subject")
	}
}
