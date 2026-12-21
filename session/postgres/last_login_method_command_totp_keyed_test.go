package postgres

import (
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestPasswordTOTPPreferenceCommandSelectsOriginalExecutorAndKeys(t *testing.T) {
	pool, rotation, _, _ := singleFactorRotationComposition(t)
	request, profile := passwordTOTPRotationFixture(t)
	rotation.Execution.Profile = IssueAdmissionConfig(profile)
	command, _ := request.Command()
	current, _ := command.Rotation()
	_, _, key := csrfAdmissionFixture(t, current.Source)
	privacy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "native-preferences", NoticeVersion: "notice-v1", Methods: []session.LoginMethodID{"password", "totp"}, Retention: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kernel.NewRequestKeyConfig("password-totp-privacy", [32]byte{0x63}, kernel.CommandQueryPolicy{
		Authorization: rotation.Execution.Authorization, Clock: rotation.Execution.Clock, PolicyVersion: rotation.Execution.PolicyVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	config := LastLoginMethodPreferenceCommandConfig{
		Execution:   LastLoginMethodPreferenceExecutorConfig{Execution: rotation.Execution, Sessions: rotation.Sessions, Policy: privacy, CSRFKeys: []session.CSRFKey{key}},
		RequestKeys: keys,
	}
	selected, err := NewPasswordTOTPLastLoginMethodPreferenceCommand(pool, config)
	if err != nil || selected == nil || selected.keys == nil || selected.executor.sessions != config.Execution.Sessions || selected.policy != privacy {
		t.Fatal("explicit password/TOTP command lost original execution, reader, privacy or key custody", err)
	}
	directory, credential, policy, err := selected.executor.sourceAdmission(current.Source, current.Binding)
	s, _ := current.Source.Bindings()
	wantDirectory, wantCredential, wantPolicy, wantErr := passwordMFASessionAdmissionMethod(profile, current.Source, current.Binding, s.SessionID, s.Version, "totp")
	if err != nil || wantErr != nil || directory != wantDirectory || credential != wantCredential || policy != wantPolicy {
		t.Fatal("selected keyed command displaced original password/TOTP admission", err, wantErr)
	}
	ordinary, err := NewLastLoginMethodPreferenceCommand(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ordinary.executor.sourceAdmission(current.Source, current.Binding); err == nil {
		t.Fatal("ordinary keyed preference admitted MFA")
	}
	wrongFactor := s
	vector, _ := wrongFactor.Authority.Bindings()
	vector.Factor.Binding.ScopeKey = "other-factor-owner"
	wrongFactor.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := session.NewSessionWithPasswordMFAAndCSRF(wrongFactor, current.Source.MFAAuthentication(), current.Source.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := selected.executor.sourceAdmission(foreign, current.Binding); err == nil {
		t.Fatal("foreign factor authority borrowed selected keyed preference")
	}
	fallback, fallbackCommand, _ := identifierSessionFixture(t)
	if _, _, _, err := selected.executor.sourceAdmission(fallback, fallbackCommand.Binding); err != nil {
		t.Fatal("selected keyed preference displaced ordinary fallback", err)
	}
	config.Execution.Execution.Profile.PolicyNamespace = "mutated-after-construction"
	if _, _, _, err := selected.executor.sourceAdmission(current.Source, current.Binding); err != nil {
		t.Fatal("caller mutation retargeted selected command", err)
	}
	if got, err := NewPasswordTOTPLastLoginMethodPreferenceCommand(nil, LastLoginMethodPreferenceCommandConfig{}); err == nil || got != nil {
		t.Fatal("missing original command custody activated selected factory")
	}
	config.Execution.Execution.Profile = IssueAdmissionConfig(profile)
	config.RequestKeys = kernel.RequestKeyConfig{}
	if got, err := NewPasswordTOTPLastLoginMethodPreferenceCommand(pool, config); err == nil || got != nil {
		t.Fatal("missing durable request-key custody activated selected factory")
	}
}
