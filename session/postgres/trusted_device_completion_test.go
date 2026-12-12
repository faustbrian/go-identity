package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type devicePrimaryProbe struct{}

func (*devicePrimaryProbe) RequireTrustedDevicePasswordPrimary(context.Context, kernel.Work, kernel.MFACompletionContributor, identity.Command, mfa.ContinuationSpec, session.Session, kernel.RecipientRecord) error {
	return identity.ForbiddenError{}
}

func (*devicePrimaryProbe) RequireTrustedDeviceIssuingPasswordPrimary(context.Context, kernel.Work, kernel.MFACompletionContributor, identity.Command, mfapg.LockedTrustedDeviceCompletion, session.Session) error {
	return identity.ForbiddenError{}
}

func TestTrustedDeviceEffectRequiresNativePasswordDeviceAndBrowserOwners(t *testing.T) {
	key, _ := session.NewTrustedDeviceLookupKey(1, []byte("fixture-independent-device-digest-key"))
	cookie, _ := session.NewDigestKey(1, []byte("fixture-independent-cookie-digest-key"))
	policy, _ := mfa.NewTrustedDevicePolicy(30*24*time.Hour, 24*time.Hour)
	devices, err := mfapg.NewTrustedDeviceCompletion(mfapg.TrustedDeviceCompletionConfig{Deployment: "fixture", SessionSchema: "session_store", Policy: policy, LookupKeys: map[uint32]session.TrustedDeviceLookupKey{1: key}, CurrentKeyVersion: 1, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	config := Config{Schema: "session_store", MaximumDuration: time.Second}
	profile := IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "identity", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	for _, primary := range []TrustedDevicePasswordPrimary{nil, (*devicePrimaryProbe)(nil)} {
		if got, err := NewTrustedDeviceCompletionEffect(config, profile, primary, devices, map[uint32]session.DigestKey{1: cookie}); err == nil || got != nil {
			t.Fatal("missing real password owner accepted")
		}
	}
	effect, err := NewTrustedDeviceCompletionEffect(config, profile, &devicePrimaryProbe{}, devices, map[uint32]session.DigestKey{1: cookie})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := effect.Apply(t.Context(), kernel.Work{}, nil, identity.Command{}, kernel.RecipientRecord{}, mfa.PartialAuthContinuation{}, mfapg.TrustedDeviceCompletionInput{}); err == nil {
		t.Fatal("unconsumed child or scalar session metadata authorized issuance")
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, _, err := effect.Apply(ctx, kernel.Work{}, nil, identity.Command{}, kernel.RecipientRecord{}, mfa.PartialAuthContinuation{}, mfapg.TrustedDeviceCompletionInput{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	if _, err := json.Marshal(effect); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("native authority serialized", err)
	}
	if err := (TrustedDeviceCompletionReceipt{}).Check(t.Context(), kernel.Work{}, nil, identity.Command{}); err == nil {
		t.Fatal("zero receipt passed final commit checks")
	}
	if _, _, err := (TrustedDeviceCompletionReceipt{}).Release(identity.CommandResult{Outcome: identity.CommitOutcomeUnknown}); err == nil {
		t.Fatal("unknown outcome disclosed credential")
	}
	if trustedDeviceIssuanceDigest([32]byte{1}, "user", "session", "family", []byte{1}) == mfaTOTPIssuanceDigest([32]byte{1}, "user", "session", "family", []byte{1}) {
		t.Fatal("device reused fresh TOTP issuance identity")
	}
}
