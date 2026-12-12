package postgres

import (
	"fmt"
	"strings"

	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// SelectedSingleFactorRotationProfiles explicitly selects additional native
// rotation methods alongside Execution.Profile's verified-credential behavior.
// Nil omits a method; at least one method must be selected. A nonnil profile
// must be complete and match the base deployment, namespace and audience.
// Passkey retains its exact trusted RP and borrowed owned authority. Profiles
// are copied at construction; callers must not mutate them during construction.
// No selection authenticates a caller or permits another method's fallback.
type SelectedSingleFactorRotationProfiles struct {
	MagicLink *MagicLinkAdmissionConfig
	OTP       *OTPAdmissionConfig
	Passkey   *PasskeySessionAdmission
}

// Format hides deployment, RP and borrowed-authority correlation.
func (SelectedSingleFactorRotationProfiles) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.SelectedSingleFactorRotationProfiles(redacted)"))
}

// MarshalJSON rejects implicit export of borrowed native composition.
func (SelectedSingleFactorRotationProfiles) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewSelectedSingleFactorRotationExecutor composes the selected verified-email
// magic-link/OTP and identified single-factor UV passkey profiles on one native
// repository. It preserves the existing default credential profile and rejects
// omitted-all, incomplete or conflicting selections with ErrInvalidInput.
// Source-method admission, native current-owner fences, final checks, CAS and
// recovery remain owned by their existing implementations. The additional
// profiles enable no phone, MFA or organization variant; passkey credential
// continuations remain unsupported.
//
// Construction performs no IO, policy callbacks or authority reads. Exact reader
// custody, migrations and concurrent-call behavior match NewRotationExecutor;
// selected passkey authority retains NewPasskeyRotationExecutor's borrowed
// lifetime and trusted RP requirements. The caller owns all dependencies.
func NewSelectedSingleFactorRotationExecutor(pool *database.Pool, c RotationExecutorConfig, profiles SelectedSingleFactorRotationProfiles) (*RotationExecutor, error) {
	return newSelectedSingleFactorRotationExecutor(pool, c, profiles, nil)
}

func newSelectedSingleFactorRotationExecutor(pool *database.Pool, c RotationExecutorConfig, profiles SelectedSingleFactorRotationProfiles, phone *OTPAdmissionConfig) (*RotationExecutor, error) {
	if profiles.MagicLink == nil && profiles.OTP == nil && phone == nil && profiles.Passkey == nil {
		return nil, session.ErrInvalidInput
	}
	var magicLink *MagicLinkAdmissionConfig
	if profiles.MagicLink != nil {
		frozen, err := selectedRotationPossessionProfile(c.Execution.Profile, OTPAdmissionConfig(*profiles.MagicLink))
		if err != nil {
			return nil, err
		}
		copied := MagicLinkAdmissionConfig(frozen)
		magicLink = &copied
	}
	var otp *OTPAdmissionConfig
	if profiles.OTP != nil {
		frozen, err := selectedRotationPossessionProfile(c.Execution.Profile, *profiles.OTP)
		if err != nil {
			return nil, err
		}
		otp = &frozen
	}
	var phoneOTP *OTPAdmissionConfig
	if phone != nil {
		frozen, err := selectedRotationPossessionProfile(c.Execution.Profile, *phone)
		if err != nil {
			return nil, err
		}
		phoneOTP = &frozen
	}
	var executor *RotationExecutor
	var err error
	if profiles.Passkey != nil {
		selected := *profiles.Passkey
		executor, err = NewPasskeyRotationExecutor(pool, c, selected)
	} else {
		executor, err = NewRotationExecutor(pool, c)
	}
	if err != nil {
		return nil, err
	}
	executor.owned.native.rotationMagicLink = magicLink
	executor.owned.native.rotationOTP = otp
	executor.owned.native.rotationPhoneOTP = phoneOTP
	return executor, nil
}

func selectedRotationPossessionProfile(base IssueAdmissionConfig, profile OTPAdmissionConfig) (OTPAdmissionConfig, error) {
	if !profile.valid() || profile.GlobalAuthorityID != base.GlobalAuthorityID || profile.PolicyNamespace != base.PolicyNamespace || profile.Audience != base.Audience {
		return OTPAdmissionConfig{}, session.ErrInvalidInput
	}
	profile.GlobalAuthorityID = strings.Clone(profile.GlobalAuthorityID)
	profile.PolicyNamespace = strings.Clone(profile.PolicyNamespace)
	profile.Audience = strings.Clone(profile.Audience)
	return profile, nil
}
