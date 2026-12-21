package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func TestPasswordTOTPLastLoginPreferenceSelectsOriginalAuthority(t *testing.T) {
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
	config := LastLoginMethodPreferenceExecutorConfig{Execution: rotation.Execution, Sessions: rotation.Sessions, Policy: privacy, CSRFKeys: []session.CSRFKey{key}}
	selected, err := NewPasswordTOTPLastLoginMethodPreferenceExecutor(pool, config)
	if err != nil || selected == nil || selected.sessions != config.Sessions {
		t.Fatal("explicit password/TOTP preference constructor rejected original custody", err)
	}
	ordinary, err := NewLastLoginMethodPreferenceExecutor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := current.Source.Bindings()
	wantDirectory, wantCredential, wantPolicy, err := passwordMFASessionAdmissionMethod(profile, current.Source, current.Binding, s.SessionID, s.Version, "totp")
	if err != nil {
		t.Fatal(err)
	}
	directory, credential, policy, err := selected.sourceAdmission(current.Source, current.Binding)
	if err != nil || directory != wantDirectory || credential != wantCredential || policy != wantPolicy {
		t.Fatal("selected preference lost original password/factor authority", err)
	}
	if _, _, _, err := ordinary.sourceAdmission(current.Source, current.Binding); err == nil {
		t.Fatal("ordinary preference constructor admitted MFA")
	}
	fallback, fallbackCommand, _ := identifierSessionFixture(t)
	if _, _, _, err := selected.sourceAdmission(fallback, fallbackCommand.Binding); err != nil {
		t.Fatal("selected preference displaced ordinary password fallback", err)
	}
	for _, mutation := range []string{"recovery-code", "foreign-factor", "foreign-actor", "foreign-tenant", "foreign-credential-owner"} {
		t.Run(mutation, func(t *testing.T) {
			source, binding := current.Source, current.Binding
			candidate := *selected
			spec, _ := source.Bindings()
			factor, _ := source.MFAAuthentication().Bindings()
			switch mutation {
			case "recovery-code":
				factor.Method, factor.RecoverySetID, factor.RecoverySetVersion = "recovery-code", "BwcHBwcHBwcHBwcHBwcHBw", 1
			case "foreign-factor":
				authority, _ := spec.Authority.Bindings()
				authority.Factor.Binding.ScopeKey = "foreign-factor"
				spec.Authority, err = session.NewAuthoritySnapshot(authority)
			case "foreign-actor":
				binding.ActorID = "other-user"
			case "foreign-tenant":
				binding.TenantID = "other-tenant"
			case "foreign-credential-owner":
				candidate.execution.Profile.CredentialOwner = "identity/other"
			}
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := session.NewMFAAuthentication(factor)
			if err != nil {
				t.Fatal(err)
			}
			source, err = session.NewSessionWithPasswordMFAAndCSRF(spec, metadata, source.CSRFState())
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := candidate.sourceAdmission(source, binding); err == nil {
				t.Fatal("foreign or unselected authority borrowed selected preference", mutation)
			}
		})
	}
	config.Execution.Profile.PolicyNamespace = "mutated-after-construction"
	if _, _, _, err := selected.sourceAdmission(current.Source, current.Binding); err != nil {
		t.Fatal("caller mutation retargeted frozen selected owner", err)
	}
	if got, err := NewPasswordTOTPLastLoginMethodPreferenceExecutor(nil, LastLoginMethodPreferenceExecutorConfig{}); err == nil || got != nil {
		t.Fatal("missing original native owner activated preference")
	}
}
