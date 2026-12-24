package mfapostgres

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestOrganizationActionFactorMigrationFollowsTrustedDeviceCutover(t *testing.T) {
	base := TrustedDeviceRevokeFactorMigrationSource{Base: trustedDeviceRevokeFactorPredecessor(), Version: 9, ValidationVersion: 10, CutoverVersion: 11}
	prior, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	history, err := (OrganizationActionFactorMigrationSource{Base: base, Version: 12, ValidationVersion: 13, CutoverVersion: 14}).Load(t.Context())
	if err != nil || len(history) != len(prior)+3 {
		t.Fatal("missing separate expansion, validation or cutover", err)
	}
	for i, old := range prior {
		if old != history[i] {
			t.Fatal("installed factor proof history changed")
		}
	}
	for i, version := range []migrations.Version{12, 13, 14} {
		step := history[len(prior)+i]
		if step.Version() != version || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
			t.Fatal("invalid forward-only transactional proof migration")
		}
	}
	for name, s := range map[string]OrganizationActionFactorMigrationSource{
		"missing base":        {Version: 12, ValidationVersion: 13, CutoverVersion: 14},
		"installed version":   {Base: base, Version: 11, ValidationVersion: 13, CutoverVersion: 14},
		"validation overlaps": {Base: base, Version: 12, ValidationVersion: 12, CutoverVersion: 14},
		"cutover overlaps":    {Base: base, Version: 12, ValidationVersion: 13, CutoverVersion: 13},
	} {
		if history, err := s.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid organization factor history accepted", name)
		}
	}
}

func TestOrganizationActionFactorSourceRequiresItsSelectedAction(t *testing.T) {
	selected := &activeStepUpState{config: TOTPActiveStepUpConfig{OrganizationActions: []auth.Purpose{"identity.organization.archive"}}}
	if !selected.permitsPurpose("identity.organization.archive") || selected.permitsPurpose("identity.organization.restore") || selected.permitsPurpose("identity.email.change-request") {
		t.Fatal("step-up issued an unselected organization or email action")
	}
	if (&activeStepUpState{}).permitsPurpose("identity.organization.archive") {
		t.Fatal("organization action admitted by default")
	}
	stepup := &TOTPActiveStepUpService{state: func() *activeStepUpState { return selected }}
	for _, action := range []auth.Purpose{"identity.organization.restore", "identity.organization.update", "identity.email.change-request", ""} {
		if source, err := NewOrganizationActionFactorSource(stepup, action); err == nil || source != nil {
			t.Fatal("unselected or foreign organization action source", action)
		}
	}
	if _, err := NewOrganizationActionFactorSource(nil, "identity.organization.archive"); err == nil {
		t.Fatal("missing step-up accepted")
	}
	if (&EmailChangeFactorSource{action: emailChangeAction}).maximumAge() != 5*time.Minute || (&EmailChangeFactorSource{action: "identity.organization.archive"}).maximumAge() != 15*time.Minute {
		t.Fatal("proof age bound changed")
	}
	for _, action := range []string{"identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer"} {
		if op, ok := organizationActionOperation(action); !ok || op.Owner != "organization" || op.OperationID != action || op.RecordRequirement != identity.FeatureRecordRequired {
			t.Fatal("organization action operation", action)
		}
	}
	if _, ok := organizationActionOperation(emailChangeAction); ok {
		t.Fatal("email change mapped to an organization operation")
	}
}

func TestTOTPActiveStepUpConfigOrganizationActionsAreClosed(t *testing.T) {
	for name, actions := range map[string][]auth.Purpose{
		"unknown":   {"identity.organization.update"},
		"duplicate": {"identity.organization.archive", "identity.organization.archive"},
		"too many":  {"identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer", "identity.organization.archive"},
	} {
		if _, ok := organizationStepUpActions(actions); ok {
			t.Fatal("invalid organization action set accepted", name)
		}
	}
	got, ok := organizationStepUpActions([]auth.Purpose{"identity.organization.restore", "identity.organization.archive"})
	if !ok || len(got) != 2 || got[0] != "identity.organization.archive" {
		t.Fatal("valid organization action set not sorted", got)
	}
	if got, ok := organizationStepUpActions(nil); !ok || len(got) != 0 {
		t.Fatal("empty organization action set refused")
	}
}
