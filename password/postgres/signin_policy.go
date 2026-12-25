package passwordpostgres

import (
	"context"
	"reflect"
	"sync/atomic"
	"time"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// PasswordSigninPolicyStage identifies the closed native password admission
// alternative, not whether a factor has already been verified in this callback.
type PasswordSigninPolicyStage uint8

const (
	// PasswordSigninPolicySingleFactor admits an ordinary password-only session.
	PasswordSigninPolicySingleFactor PasswordSigninPolicyStage = iota + 1
	// PasswordSigninPolicyChallenge admits only a pending MFA continuation.
	PasswordSigninPolicyChallenge
	// PasswordSigninPolicyTOTP names the original prospective TOTP completion.
	PasswordSigninPolicyTOTP
	// PasswordSigninPolicyOtherMFA names OTP or recovery-code completion.
	PasswordSigninPolicyOtherMFA
	// PasswordSigninPolicyTrustedDevice names reuse without a fresh factor.
	PasswordSigninPolicyTrustedDevice
)

// PasswordSigninPolicyIntent is a detached observation of the exact native
// operation. Only TOTP contains factor metadata. In Apply this is a candidate;
// the completion owner must still verify and fence the actual factor before
// final commit. This value alone is never authentication or permission.
type PasswordSigninPolicyIntent struct {
	Stage                                     PasswordSigninPolicyStage
	TOTPFactorID                              string
	EnrollmentVersion, FactorAuthorityVersion uint64
}

// PasswordSigninPolicyWork borrows only the primary read and time operations
// of the current protected transaction. It grants no write, transaction-close
// or effect authority. Query is for bounded SELECTs by a trusted adapter: SQL
// itself is not sandboxed. Close every returned row set before returning.
// Query and DatabaseTime stop being usable when the policy returns. Neither
// this handle nor its rows may be used asynchronously.
type PasswordSigninPolicyWork interface {
	Query(context.Context, string, ...any) (*kernel.WorkRows, error)
	DatabaseTime(context.Context) (time.Time, error)
	Intent() PasswordSigninPolicyIntent
}

// PasswordSigninPolicy is optional trusted startup admission for the user
// selected by actual password authentication. The native owner calls it before
// effects and again after audit/outbox persistence, before final commit. Return
// nil to admit or an error to abort the whole transaction. Implementations must
// be concurrency-safe, synchronous and bounded; use only owned primary SELECTs
// and time observations, with no network, writes or retained Work. Mutable
// policy authority must be fenced through commit by its owning adapter.
type PasswordSigninPolicy interface {
	CheckPasswordSignin(context.Context, PasswordSigninPolicyWork, identity.TenantID, identity.UserID) error
}

type passwordSigninPolicyWork struct {
	work   kernel.Work
	intent PasswordSigninPolicyIntent
	live   *atomic.Bool
}

func (w passwordSigninPolicyWork) Intent() PasswordSigninPolicyIntent { return w.intent }

func (w passwordSigninPolicyWork) Query(ctx context.Context, query string, args ...any) (*kernel.WorkRows, error) {
	if w.live == nil || !w.live.Load() {
		return nil, password.ErrPasswordWork
	}
	return w.work.Query(ctx, query, args...)
}

func (w passwordSigninPolicyWork) DatabaseTime(ctx context.Context) (time.Time, error) {
	if w.live == nil || !w.live.Load() {
		return time.Time{}, password.ErrPasswordWork
	}
	return w.work.DatabaseTime(ctx)
}

func typedNilPasswordSigninPolicy(policy PasswordSigninPolicy) bool {
	if policy == nil {
		return false
	}
	value := reflect.ValueOf(policy)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

// RequireSigninPolicy applies this service's configured policy to the exact
// native password, password-primary MFA or trusted-device invocation. Supply the
// internally authenticated recipient, never the request actor or a caller
// selector. No selected policy preserves the original behavior; a nil service
// or supplied typed-nil policy is invalid. Errors must abort the owning Work.
func (s *SigninService) RequireSigninPolicy(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, user identity.UserID) error {
	if s == nil {
		return password.ErrPasswordWork
	}
	return RequirePasswordSigninPolicy(ctx, w, owner, command, s.c.SigninPolicy, user)
}

// RequirePasswordSigninPolicy admits a configured policy only inside the exact
// registered participant's synchronous ApplyFeature or CheckFeatureCommit
// callback with its original opaque command. Tenant comes from that live Work;
// user must match the native password recipient or complete password-primary
// session projection. Foreign features and other primary methods deny. Nil
// policy is absent, not a new gate on legacy callers. A selected policy's error
// must abort Work; this helper creates no transaction, proof or retry workflow.
func RequirePasswordSigninPolicy(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, policy PasswordSigninPolicy, user identity.UserID) error {
	if policy == nil {
		return nil
	}
	if ctx == nil || typedNilPasswordSigninPolicy(policy) {
		return password.ErrPasswordWork
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, feature, life, err := w.FeatureScope(owner)
	if err != nil || binding.ValidateFor(feature.Operation) != nil || life.BeforeVersion != 0 || life.AfterVersion != 0 {
		return password.ErrPasswordWork
	}
	if _, err := identity.ParseIdentifierID(string(user)); err != nil {
		return password.ErrPasswordWork
	}
	intent, valid := passwordSigninPolicyRecipient(owner, command, binding, feature, life, user)
	if !valid {
		return password.ErrPasswordWork
	}
	live := new(atomic.Bool)
	live.Store(true)
	defer live.Store(false)
	if err := policy.CheckPasswordSignin(ctx, passwordSigninPolicyWork{work: w, intent: intent, live: live}, binding.TenantID, user); err != nil {
		return err
	}
	return identity.CallerCause(ctx)
}

func passwordSigninPolicyRecipient(owner kernel.FeatureExecutionContributor, command identity.Command, binding identity.CommandBinding, feature kernel.FeatureRegistration, life kernel.LifecyclePlan, user identity.UserID) (PasswordSigninPolicyIntent, bool) {
	deny := func() (PasswordSigninPolicyIntent, bool) { return PasswordSigninPolicyIntent{}, false }
	if original, ok := command.PasswordSigninFeature(); ok {
		if original.Binding != binding || original.Operation != feature.Operation || feature.Contributor != (kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) {
			return deny()
		}
		if life.EventType == "mfa.challenge.created.v1" {
			// Pending challenges have no prospective session. Only this private
			// real comparison owner holds the selected recipient and primary.
			phase, ok := owner.(*signinMFAChallengePhase)
			if !ok || !phase.matches(command) || phase.recipient.User.TenantID != binding.TenantID || phase.recipient.User.ID != user || phase.material.Authority().User.ID != user {
				return deny()
			}
			return PasswordSigninPolicyIntent{Stage: PasswordSigninPolicyChallenge}, true
		}
		if life.EventType != "session.created.v1" {
			return deny()
		}
		record, err := sessionpg.PasswordSigninSession(command)
		if err != nil {
			return deny()
		}
		spec, err := record.Bindings()
		if err != nil || spec.TenantID != binding.TenantID || spec.UserID != user {
			return deny()
		}
		return PasswordSigninPolicyIntent{Stage: PasswordSigninPolicySingleFactor}, true
	}
	if feature.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) || life.EventType != "session.created.v1" {
		return deny()
	}
	if _, ok := owner.(kernel.MFACompletionContributor); !ok {
		return deny()
	}
	original, ok := command.Feature()
	if !ok || original.Binding != binding || original.Operation != feature.Operation {
		return deny()
	}
	var record session.Session
	var err error
	switch feature.Operation.OperationID {
	case "identity.mfa.totp-verify":
		record, err = sessionpg.MFATOTPCompletionSession(command)
	case "identity.mfa.otp-verify":
		record, err = sessionpg.MFAOTPCompletionSession(command)
	case "identity.mfa.recovery-use":
		record, err = sessionpg.MFARecoveryCompletionSession(command)
	case "identity.mfa.trusted-device-use":
		record, err = sessionpg.TrustedDeviceCompletionSession(command)
	default:
		return deny()
	}
	if err != nil {
		return deny()
	}
	spec, err := record.Bindings()
	if err != nil || spec.TenantID != binding.TenantID || spec.UserID != user || spec.Authentication.Proof.Method != "password" || spec.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose {
		return deny()
	}
	if feature.Operation.OperationID == "identity.mfa.trusted-device-use" {
		if spec.Authentication.Kind != session.AuthenticationTrustedDevice {
			return deny()
		}
		return PasswordSigninPolicyIntent{Stage: PasswordSigninPolicyTrustedDevice}, true
	}
	if spec.Authentication.Kind != session.AuthenticationVerified {
		return deny()
	}
	metadata, err := record.MFAAuthentication().Bindings()
	if err != nil {
		return deny()
	}
	if metadata.Method == "totp" {
		return PasswordSigninPolicyIntent{Stage: PasswordSigninPolicyTOTP, TOTPFactorID: metadata.FactorID, EnrollmentVersion: metadata.EnrollmentVersion, FactorAuthorityVersion: metadata.FactorAuthorityVersion}, true
	}
	return PasswordSigninPolicyIntent{Stage: PasswordSigninPolicyOtherMFA}, true
}
