package postgres

import (
	"crypto/hmac"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

const phoneSignupSendRequestPrefix = "identity-otp-phone-signup-request-v1\x00"
const phoneSignupIssuanceRecordPrefix = "identity-otp-phone-signup-issuance-v1\x00"

func phoneSignupSendOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/phone", OperationID: "identity.phone.send-verification",
		SchemaID: "identity.phone.send-verification.signup.native-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

func phoneSignupSendBinding(b identity.CommandBinding) bool {
	return b.ValidateFor(phoneSignupSendOperation()) == nil && b.UserID == "" &&
		b.AnonymousFlowID != "" && b.RecordID == string(b.CommandID)
}

// Reconstruct through the published explicit constructor, not a combination of
// purpose/remember heuristics. Ordinary phone continuations retain their old
// bytes and cannot acquire the v11 profile from a matching pre-auth ID alone.
func phoneSignupContinuation(c otp.Continuation) (session.PreAuthTransaction, bool) {
	b, err := c.Bindings()
	if err != nil {
		return session.PreAuthTransaction{}, false
	}
	original, ok := b.Authorization.PreAuthTransaction()
	if !ok {
		return session.PreAuthTransaction{}, false
	}
	scope := b.Scope
	scope.AuthorizationBinding = [32]byte{}
	rebuilt, err := otp.NewPhoneSignupContinuation(scope, original, b.RememberPolicy)
	if err != nil {
		return session.PreAuthTransaction{}, false
	}
	expected, _ := rebuilt.Bindings()
	return original, hmac.Equal(expected.Scope.AuthorizationBinding[:], b.Scope.AuthorizationBinding[:])
}

func phoneSignupSendFlow(binding identity.CommandBinding, c otp.Continuation, issuedAt, expiresAt time.Time) bool {
	original, selected := phoneSignupContinuation(c)
	if !selected || !phoneSignupSendBinding(binding) || !nativeTime(issuedAt) || !nativeTime(expiresAt) {
		return false
	}
	b, _ := c.Bindings()
	flow, err := original.Bindings()
	return err == nil && binding.AnonymousFlowID == string(flow.Binding.ID) &&
		b.Scope.ChallengeID == string(binding.CommandID) && b.Scope.Generation == 1 &&
		b.Scope.TenantID == string(binding.TenantID) && b.Scope.PolicyVersion == binding.PolicyVersion &&
		stampedWithinFlow(issuedAt, flow.Binding.IssuedAt) && expiresAt.After(issuedAt) &&
		!expiresAt.After(flow.Binding.ExpiresAt)
}

func (s sendRequestRecord) validatePhoneSignupSend(binding identity.CommandBinding) error {
	_, checks, err := s.policy.Bindings()
	if err != nil || checks.Enabled || s.recipient != nil ||
		!phoneSignupSendFlow(binding, s.continuation, s.issuedAt, s.expiresAt) {
		return ErrInvalidCommand
	}
	return nil
}

// The distinct outer record prefix selects v11 reconstruction. The payload
// reuses the established bounded scalar/pre-auth encoding; no older frame is
// reinterpreted and no caller-selected authorization digest is restored.
func readPhoneSignupSendContinuation(r *recordReader) (otp.Continuation, error) {
	bad := func() (otp.Continuation, error) { return otp.Continuation{}, ErrInvalidCommand }
	scope := otp.DigestScopeSpec{TenantID: r.text(256), Purpose: otp.Purpose(r.text(32)), SubjectID: r.text(256), Channel: otp.Channel(r.text(5))}
	destination, err := otp.NewDestinationInput(r.text(320))
	if err != nil {
		return bad()
	}
	scope.Destination, scope.ChallengeID, scope.TargetID = destination, r.text(256), r.text(256)
	scope.PolicyVersion, scope.Generation = r.u64(), r.u64()
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.RememberChoice(r.u8()), AbsoluteTTL: time.Duration(r.u64()), IdleTTL: time.Duration(r.u64()), RefreshAfter: time.Duration(r.u64()), FreshFor: time.Duration(r.u64())})
	if err != nil || otp.FlowAuthorizationKind(r.u8()) != otp.FlowAuthorizationPreAuthTransaction {
		return bad()
	}
	original, err := readPreAuthRecord(r)
	if err != nil || !r.ok {
		return bad()
	}
	continuation, err := otp.NewPhoneSignupContinuation(scope, original, remember)
	if err != nil {
		return bad()
	}
	return continuation, nil
}
