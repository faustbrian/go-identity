package reference

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
)

// Only this closed selected owner enters the shared original-primary reader.
// It returns before TOTP lookup/decryption and never constructs a TOTP request.
type trustedDeviceUseOriginal struct {
	owner   *passwordTrustedDeviceUseService
	request MFATrustedDeviceUseRequest
}

func trustedDeviceUseOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-use", SchemaID: "mfa-trusted-device-use", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

func (s *passwordTrustedDeviceUseService) readInput(ctx context.Context, r MFATrustedDeviceUseRequest) (*magicTOTPInput, error) {
	if ctx == nil || s == nil || s.state == nil || r.Validate() != nil {
		return nil, invalidTrustedDeviceUse()
	}
	state := s.state()
	if state == nil || state.base == nil || state.base.password == nil {
		return nil, invalidTrustedDeviceUse()
	}
	reader := &magicLinkTOTPService{state: func() *magicLinkTOTPState { return state.base }}
	return reader.readNativeMFAInput(ctx, nativeMFAOriginalInput{TenantID: r.TenantID, CommandID: r.CommandID, ChallengeID: r.ContinuationID, PreAuthID: r.PreAuthID, Proof: r.Proof, Cookie: r.Cookie, Caller: r.Caller, Origin: r.Origin, Callback: r.Callback, Network: r.Network, trustedDevice: &trustedDeviceUseOriginal{owner: s, request: r}}, false)
}

// The original identity binds only submitted intent and the issuer-authenticated
// child subject. Generated session/device fields never change that fingerprint.
func (s *passwordTrustedDeviceUseService) originalCommand(r MFATrustedDeviceUseRequest, proof [32]byte, user identity.UserID) (identity.Command, error) {
	if s == nil || s.state == nil || r.Validate() != nil || proof == ([32]byte{}) || user == "" {
		return identity.Command{}, invalidTrustedDeviceUse()
	}
	state := s.state()
	if state == nil || state.base == nil || state.base.config.Coordinator.AdmissionPolicy == nil {
		return identity.Command{}, invalidTrustedDeviceUse()
	}
	// This separate pinned purpose key keeps original input identity stable
	// when device lookup custody rotates. The verified child and the native
	// binding below retain the exact tenant, subject and browser scope.
	lookup, err := r.DeviceToken.Digest(state.config.IntentKey, "identity.mfa.trusted-device-use")
	if err != nil {
		return identity.Command{}, err
	}
	frame, err := json.Marshal(struct {
		Profile, Origin, Callback, Network, Continuation, Subject string
		Proof                                                     [32]byte
		IntentKeyVersion                                          uint32
		Device                                                    [32]byte
	}{state.config.ConfigurationID, r.Origin, r.Callback, r.Network, string(r.ContinuationID), string(user), proof, lookup.KeyVersion, lookup.Sum})
	defer clear(frame)
	if err != nil {
		return identity.Command{}, invalidTrustedDeviceUse()
	}
	digest := sha256.Sum256(frame)
	op := trustedDeviceUseOperation()
	b := identity.CommandBinding{CommandID: r.CommandID, TenantID: r.TenantID, AnonymousFlowID: string(r.PreAuthID), ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: r.Caller.Request.Subject.Kind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: state.config.PolicyID, PolicyVersion: state.base.config.Coordinator.AdmissionPolicy.PolicyVersion, CorrelationID: string(r.CommandID)}
	return identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{{Name: "input.device-intent", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(digest[:])}}}}, r.Cookie)
}
