package reference

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
)

func TestMFAOTPRegenerationSelectionAndRetainedLifetime(t *testing.T) {
	var absent FeatureSet
	if service, err := absent.MFAOTPRecoveryRegeneration(); err == nil || service != nil {
		t.Fatal("absent graph exposed OTP regeneration")
	}
	_, _, graph := serverFixture(t)
	graph.state.features.mfaOTPEnrollment = &mfaOTPEnrollmentState{}
	if service, err := graph.MFAOTPRecoveryRegeneration(); err == nil || service != nil {
		t.Fatal("unselected graph exposed OTP regeneration")
	}
	graph.state.features.mfaOTPEnrollment.regenerate = &mfapg.RecoveryRegenerationService{}
	service, err := graph.MFAOTPRecoveryRegeneration()
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{nil, t.Context()} {
		if out, err := service.RecoveryRegenerate(ctx, mfa.RecoveryRegenerateRequest{TenantID: "foreign"}); err == nil || len(out.RecoveryCodes.Codes) != 0 {
			t.Fatal("unadmitted graph returned recovery material")
		}
	}
	graph.state.closed = true
	if out, err := service.RecoveryRegenerate(t.Context(), mfa.RecoveryRegenerateRequest{TenantID: "tenant-a"}); err == nil || len(out.RecoveryCodes.Codes) != 0 {
		t.Fatal("retained graph owner bypassed Close")
	}
	if out, err := service.RecoverRecoveryRegenerate(t.Context(), identity.RecoveryQuery{TenantID: "tenant-a"}, nativeTOTPRequest(t).Caller); err == nil || len(out.RecoveryCodes.Codes) != 0 {
		t.Fatal("closed graph recovered OTP material")
	}
}

func TestMFAOTPRegenerationHistoryDoesNotSelectManagementOrDisable(t *testing.T) {
	c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", signinSchema: "session_store", passwordSigninSchema: "session_store", global: "deployment"}
	state := &mfaOTPEnrollmentState{active: &mfapg.OTPActiveStepUpService{}, regenerate: &mfapg.RecoveryRegenerationService{}}
	s := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c, mfaOTPEnrollment: state}}}
	catalog, err := s.migrationCatalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range catalog {
		if h.namespace == "identity_mfa_otp_regeneration" {
			found = true
			if len(h.history) != 2 || h.history[0].Version() != 26 || h.history[1].Version() != 27 {
				t.Fatal("new suffix did not retain permanent allocation")
			}
		}
	}
	if !found || state.manage != nil || state.disable != nil {
		t.Fatal("regeneration selected management/disable or omitted own history")
	}
}
