package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

func passwordRecoveryRotationRecord(t *testing.T) (session.Session, session.RotationCommandSpec, IdentifierAdmissionConfig) {
	t.Helper()
	request, profile := passwordTOTPRotationFixture(t)
	command, _ := request.Command()
	rotation, _ := command.Rotation()
	spec, err := rotation.Source.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factor, err := rotation.Source.MFAAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factor.Method, factor.RecoverySetID, factor.RecoverySetVersion = "recovery-code", "BwcHBwcHBwcHBwcHBwcHBw", 2
	historical, err := session.NewMFAAuthentication(factor)
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFAAndCSRF(spec, historical, rotation.Source.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	return record, rotation, profile
}

func TestPasswordRecoveryRotationSelectsOnlyOriginalHistoricalMethod(t *testing.T) {
	record, rotation, profile := passwordRecoveryRotationRecord(t)
	pool, config, _, _ := singleFactorRotationComposition(t)
	config.Execution.Profile = IssueAdmissionConfig(profile)
	executor, err := NewPasswordRecoveryRotationExecutor(pool, config)
	if err != nil {
		t.Fatal("select completed password/recovery rotation", err)
	}
	admission, err := executor.owned.native.rotationRecordAdmission(record, rotation.Binding)
	factor, factorErr := record.MFAAuthentication().Bindings()
	if err != nil || factorErr != nil || admission.credential == nil || admission.identifier != nil || admission.factor == nil || *admission.factor != factor || admission.factor.Method != "recovery-code" {
		t.Fatal("recovery rotation lost original password, historical recovery set or current enrolled-factor custody", err)
	}
	for _, constructor := range []func() (*RotationExecutor, error){
		func() (*RotationExecutor, error) { return NewRotationExecutor(pool, config) },
		func() (*RotationExecutor, error) { return NewPasswordTOTPRotationExecutor(pool, config) },
		func() (*RotationExecutor, error) { return NewPasswordOTPRotationExecutor(pool, config) },
	} {
		unselected, err := constructor()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unselected.owned.native.rotationRecordAdmission(record, rotation.Binding); err == nil {
			t.Fatal("recovery borrowed an unselected method's rotation authority")
		}
	}
	if _, err := executor.owned.native.rotationRecordAdmission(rotation.Source, rotation.Binding); err == nil {
		t.Fatal("recovery selection enabled TOTP refresh")
	}
	wrong := config
	wrong.Execution.Profile.AuthenticationMethod = "passkey"
	if _, err := NewPasswordRecoveryRotationExecutor(pool, wrong); !errors.Is(err, session.ErrInvalidInput) {
		t.Fatal("non-password primary entered recovery rotation", err)
	}
}
