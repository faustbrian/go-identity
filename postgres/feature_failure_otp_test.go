package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestOTPSendLimitedCodeScope(t *testing.T) {
	code := FeatureFailureOTPSendLimited
	send := otpIssuanceOperations[0]
	preauth := otpIssuanceOperations[1]
	if !code.valid() || !featureFailureCodeAllowed(send, code) || !featureFailureCodeAllowed(preauth, code) || !featureFailureCodeAllowed(identity.OTPPasswordResetRequestOperation(), code) {
		t.Fatal("OTP send-limited code refused for the OTP send operations")
	}
	// The OTP code on any other operation is refused.
	for _, op := range []identity.FeatureOperation{adminUserRoleSetOperation(), platformOperation(platformRoleUpdateAction)} {
		if featureFailureCodeAllowed(op, code) {
			t.Fatal("OTP send-limited code allowed for", op.OperationID, op.SchemaID)
		}
	}
	// Other codes are not allowed on the OTP send operations.
	if featureFailureCodeAllowed(send, FeatureFailurePlatformCatalogMoved) || featureFailureCodeAllowed(send, FeatureFailureAdminRoleSessionRefused) {
		t.Fatal("OTP send operation accepted another code")
	}
	if userFailureCode(code) {
		t.Fatal("OTP send-limited code treated as a user-actor code")
	}
}

func TestOTPSendLimitedActorAdmitsAnonymousFlowsOnlyForItsCode(t *testing.T) {
	user, preauth := otpIssuanceOperations[0], otpIssuanceOperations[1]
	anonymous := identity.CommandBinding{ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: "flow-a"}
	signedIn := identity.CommandBinding{ActorKind: authorization.SubjectUser, UserID: "user-a"}
	for name, c := range map[string]struct {
		op identity.FeatureOperation
		b  identity.CommandBinding
	}{"anonymous flow": {preauth, anonymous}, "user": {user, signedIn}, "api key": {user, identity.CommandBinding{ActorKind: authorization.SubjectAPIKey, UserID: "user-a"}}} {
		if !otpSendLimitedActor(c.op, c.b) {
			t.Fatal("OTP actor refused", name)
		}
	}
	for name, c := range map[string]struct {
		op identity.FeatureOperation
		b  identity.CommandBinding
	}{
		// The subject must be the one the operation requires.
		"user on the anonymous-flow operation": {preauth, signedIn},
		"anonymous flow on the user operation": {user, anonymous},
		"both subjects":                        {user, identity.CommandBinding{ActorKind: authorization.SubjectUser, UserID: "user-a", AnonymousFlowID: "flow-a"}},
		"no subject":                           {user, identity.CommandBinding{ActorKind: authorization.SubjectUser}},
		"group actor":                          {user, identity.CommandBinding{ActorKind: authorization.SubjectGroup, UserID: "user-a"}},
	} {
		if otpSendLimitedActor(c.op, c.b) {
			t.Fatal("OTP actor admitted", name)
		}
	}
	// Every other user-actor code still demands a user actor.
	if !userFailureCode(FeatureFailurePlatformSessionRefused) {
		t.Fatal("fixture")
	}
}

func TestOTPSendLimitedSubjectMatchesThePlan(t *testing.T) {
	issue, suppressed := otpIssuanceOperations[0], otpIssuanceOperations[2]
	user := identity.CommandBinding{ActorKind: authorization.SubjectUser, UserID: "user-a"}
	flow := identity.CommandBinding{ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: "flow-a"}
	for name, c := range map[string]struct {
		op      identity.FeatureOperation
		subject string
		b       identity.CommandBinding
		want    bool
	}{
		"issuance challenge":         {issue, "otp_challenge", user, true},
		"issuance public attempt":    {issue, "authentication_attempt", user, true},
		"issuance as request":        {issue, "otp_request", user, false},
		"suppressed request":         {suppressed, "otp_request", user, true},
		"suppressed user":            {suppressed, "user", user, true},
		"suppressed user for a flow": {suppressed, "user", flow, false},
		"suppressed as challenge":    {suppressed, "otp_challenge", user, false},
		"other subject":              {issue, "identifier", user, false},
		"email reset user":           {identity.OTPPasswordResetRequestOperation(), "user", flow, true},
		"email reset challenge":      {identity.OTPPasswordResetRequestOperation(), "otp_challenge", flow, false},
		"mfa enrollment factor":      {otpMFAEnrollmentSendOperation, "factor", user, true},
		"mfa step-up factor":         {otpMFAStepUpSendOperation, "factor", user, true},
		"mfa login factor":           {otpMFALoginSendOperation, "factor", flow, true},
		"mfa login challenge":        {otpMFALoginSendOperation, "otp_challenge", flow, false},
	} {
		if got := otpSendLimitedSubject(c.op, c.subject, c.b); got != c.want {
			t.Fatal(name, got)
		}
	}
}
