package passwordpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"slices"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	email "github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// EmailOTPResetConfig selects the exact sessionless email-code reset on an
// existing native reset owner. CallbackURL is trusted hidden-capability intent,
// never a public redirect or second credential. FlowKeys must retain the actual
// pre-auth keys; IdentifierKey is a separate mailbox-binding key. ConfigurationID
// versions parser/policy semantics. No request chooses these values or owners.
// Issuance.Delivery must be nil: the base owner's exact delivery participant is
// supplied internally. Its pre-auth schema and retained cookie keys must match.
type EmailOTPResetConfig struct {
	ConfigurationID   string
	CallbackURL       string
	Issuance          otppg.EmailPasswordResetIssuerConfig
	FlowKeys          []session.DigestKey
	IdentifierKey     [32]byte
	AttemptKeyVersion uint32
	// FactorProfiles names the optional MFA factor storage the deployment
	// installed. It must equal the profiles given to every MFA owner: with
	// SecurityKeys set, a pending security key denies this reset like a
	// pending TOTP or OTP factor. The zero value keeps the TOTP/OTP fence.
	FactorProfiles mfapg.FactorProfiles
}

// EmailOTPResetService borrows the existing canonical password, capability,
// delivery, risk and coordinator owners. It owns no transaction, journal,
// credential store or background lifetime. The selected compound command is
// never converted into ordinary link reset or OTP signin.
type EmailOTPResetService struct {
	base          *ResetService
	config        EmailOTPResetConfig
	profile       password.EmailOTPResetProfile
	runtime       *resetRequestRuntime
	configuration [32]byte
	codes         *otppg.EmailPasswordResetIssuer
}

// NewEmailOTPResetService freezes selected composition without IO, entropy,
// signing, password work or migrations. Base must enable native requests and
// must not select a different CAPTCHA request profile. Install all original
// histories plus the selected session-effect suffix before enabling traffic.
func NewEmailOTPResetService(base *ResetService, c EmailOTPResetConfig) (*EmailOTPResetService, error) {
	if base == nil || base.config == nil || base.request == nil || base.requestCaptcha != nil || c.Issuance.Delivery != nil || !reauthenticationText(c.ConfigurationID, 128) || c.IdentifierKey == ([32]byte{}) || c.AttemptKeyVersion == 0 || len(c.FlowKeys) == 0 || len(c.FlowKeys) > 16 || !slices.Contains(base.config().Profile.Callbacks, c.CallbackURL) || base.request.config.Lifetime > 10*time.Minute {
		return nil, password.ErrPasswordWork
	}
	storage := c.Issuance.Store
	if storage.PreAuth.Schema != base.config().Session.Schema || storage.GlobalAuthorityID != base.config().GlobalAuthorityID || storage.UserPolicyNamespace != base.config().AuthorizationNamespace || len(c.FlowKeys) != len(storage.PreAuthCookieKeys) {
		return nil, password.ErrPasswordWork
	}
	issuance := c.Issuance
	issuance.Delivery = base.request.delivery.owner
	codes, err := otppg.NewEmailPasswordResetIssuer(issuance)
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	codeConfiguration, err := codes.Configuration()
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	profileConfig := base.config().Profile
	profileConfig.MaximumLifetime = min(profileConfig.MaximumLifetime, 10*time.Minute)
	profile, err := password.NewEmailOTPResetProfile(profileConfig)
	if err != nil {
		return nil, err
	}
	probe, _ := session.ParseToken("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	versions := make(map[uint32]bool, len(c.FlowKeys))
	for _, key := range c.FlowKeys {
		digest, err := probe.Digest(key, "email-otp-reset-configuration")
		if err != nil || versions[digest.KeyVersion] {
			return nil, password.ErrPasswordWork
		}
		matching, err := session.NewDigestKey(digest.KeyVersion, storage.PreAuthCookieKeys[digest.KeyVersion])
		if err != nil {
			return nil, password.ErrPasswordWork
		}
		other, err := probe.Digest(matching, "email-otp-reset-configuration")
		if err != nil || !hmac.Equal(digest.Sum[:], other.Sum[:]) {
			return nil, password.ErrPasswordWork
		}
		versions[digest.KeyVersion] = true
	}
	c.FlowKeys = slices.Clone(c.FlowKeys)
	frame, err := json.Marshal(struct {
		Domain, Configuration, Callback string
		Base, Codes, Identifier         [32]byte
		AttemptKey                      uint32
	}{"identity-email-otp-reset-native-v1", c.ConfigurationID, c.CallbackURL, base.request.profile, codeConfiguration, sha256.Sum256(c.IdentifierKey[:]), c.AttemptKeyVersion})
	defer clear(frame)
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	digest := sha256.Sum256(frame)
	runtime := *base.request
	runtime.profile = digest
	return &EmailOTPResetService{base: base, config: c, profile: profile, runtime: &runtime, configuration: digest, codes: codes}, nil
}

// Initialize binds the existing retained OTP digest/lockout namespace with
// bounded startup IO, after selected migrations, and requires the OTP store's
// decoy storage (otppg.DecoyChallengeMigrationSource). It issues no code or
// proof.
func (s *EmailOTPResetService) Initialize(ctx context.Context) error {
	if s == nil || s.codes == nil || s.base == nil {
		return password.ErrPasswordWork
	}
	return s.codes.Initialize(ctx, s.base.pool)
}

// PasswordResetIdentifierBinding derives only the original canonical mailbox
// commitment for the genuine pre-auth issuer. It performs no account discovery,
// authentication, SQL or issuance. The selected request compares it against its
// original current browser before recipient or credential work.
func (s *EmailOTPResetService) PasswordResetIdentifierBinding(ctx context.Context, tenant identity.TenantID, input string) ([32]byte, error) {
	if ctx == nil || s == nil || s.base == nil || tenant == "" {
		return [32]byte{}, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return [32]byte{}, err
	}
	address, err := s.runtime.config.Address.Parse(email.AddressInput(input))
	if err != nil {
		return [32]byte{}, password.ErrPasswordWork
	}
	mac := hmac.New(sha256.New, s.config.IdentifierKey[:])
	for _, value := range []string{"identity-email-otp-reset-mailbox-v1", string(tenant), s.config.ConfigurationID, address.Canonical().Record().Value} {
		_, _ = mac.Write([]byte(value))
		_, _ = mac.Write([]byte{0})
	}
	var result [32]byte
	copy(result[:], mac.Sum(nil))
	return result, nil
}

func (s *EmailOTPResetService) readOriginalBrowser(ctx context.Context, tenant identity.TenantID, submitted otp.SendFlow, identifier string) (session.PreAuthTransaction, error) {
	kind, id, cookie, err := submitted.Bindings()
	if err != nil || kind != otp.FlowAuthorizationPreAuthTransaction {
		return session.PreAuthTransaction{}, identity.ForbiddenError{}
	}
	original, err := sessionpg.ReadPreAuth(ctx, phoneResetPrimaryRows{s.base.pool}, s.base.config().Session, tenant, identity.PreAuthTransactionID(id))
	if err != nil {
		return session.PreAuthTransaction{}, err
	}
	f, err := original.Bindings()
	base := s.base.config()
	if err != nil || f.Binding.Intent.TenantID != tenant || f.Binding.Intent.Purpose != session.PreAuthEmailOTPPasswordRecovery || f.Binding.Intent.Action != session.EmailOTPPasswordRecoveryAction || f.Binding.Intent.PolicyID != base.PolicyID || f.Binding.Intent.PolicyVersion != base.Coordinator.AdmissionPolicy.PolicyVersion || !slices.Contains(base.Origins, f.Binding.Intent.Origin) || f.Binding.Intent.CallbackURL != "" || f.Binding.Intent.Remember != (session.RememberPolicy{}) {
		return session.PreAuthTransaction{}, identity.ForbiddenError{}
	}
	if identifier != "" {
		binding, err := s.PasswordResetIdentifierBinding(ctx, tenant, identifier)
		if err != nil || !hmac.Equal(binding[:], f.Binding.Intent.IdentifierBinding[:]) {
			return session.PreAuthTransaction{}, identity.ForbiddenError{}
		}
	}
	token, err := session.ParseToken(cookie.Token())
	if err != nil {
		return session.PreAuthTransaction{}, identity.ForbiddenError{}
	}
	matched := false
	for _, key := range s.config.FlowKeys {
		digest, err := token.PreAuthDigest(key, f.Binding)
		if err == nil && digest.KeyVersion == f.Cookie.KeyVersion && hmac.Equal(digest.Sum[:], f.Cookie.Sum[:]) {
			matched = true
		}
	}
	if !matched {
		return session.PreAuthTransaction{}, identity.ForbiddenError{}
	}
	return original, nil
}

// resetSendKey is the request key Send resolves for r: the authenticated
// original browser, the reset intent and the request-admission scope and
// caller. Send and KeyedSendReplay share it so they can never disagree.
type resetSendKey struct {
	original  session.PreAuthTransaction
	flow      session.PreAuthTransactionSpec
	cookie    auth.BearerCredential
	canonical string
	request   password.ResetRequestRequest
	fields    []identity.FeatureField
	intent    identity.RequestIntent
	op        identity.FeatureOperation
	scope     kernel.RequestKeyScope
	caller    authorization.DecisionContext
}

// resetSendKey authenticates r's original browser cookie against its stored
// pre-auth digest before building the key, so another browser never reaches
// this send's key.
func (s *EmailOTPResetService) resetSendKey(ctx context.Context, r otp.SendRequest) (resetSendKey, error) {
	var k resetSendKey
	if r.Validate() != nil || r.UserID != "" || r.Channel != otp.ChannelEmail || r.Purpose != otp.PurposePasswordReset || r.TargetID != session.EmailOTPPasswordRecoveryAction || r.Caller.Request.Action != "identity.otp.send" {
		return k, password.ErrPasswordWork
	}
	original, err := s.readOriginalBrowser(ctx, r.TenantID, r.Flow, r.Destination.Value())
	if err != nil {
		return k, err
	}
	f, _ := original.Bindings()
	_, _, cookie, _ := r.Flow.Bindings()
	address, err := s.runtime.config.Address.Parse(email.AddressInput(r.Destination.Value()))
	if err != nil {
		return k, password.ErrPasswordWork
	}
	request := password.ResetRequestRequest{TenantID: r.TenantID, CommandID: identity.CommandID(f.Binding.ID), Caller: r.Caller.Clone(), Identifier: identifier.Input(r.Destination.Value()), Origin: f.Binding.Intent.Origin, CallbackURL: s.config.CallbackURL, Network: r.Network, Device: r.Device, IdempotencyKey: r.IdempotencyKey}
	fields, err := s.runtime.intentFields(request, s.base.config().IdentifierKey)
	if err != nil {
		return k, err
	}
	intent, err := identity.NewRequestIntent(fields)
	if err != nil {
		return k, err
	}
	op := identity.OTPPasswordResetRequestOperation()
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: r.Caller.Request.Subject.Kind, Method: "POST", RouteID: op.OperationID}
	caller := r.Caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.runtime.config.RequestKeys.Policy.PolicyVersion)
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	return resetSendKey{original: original, flow: f, cookie: cookie, canonical: address.Canonical().Record().Value, request: request, fields: fields, intent: intent, op: op, scope: scope, caller: caller}, nil
}

// KeyedSendReplay reports whether r's idempotency key already maps, under the
// exact intent Send would resolve and only for r's own authenticated original
// browser, to a committed reset send. Suppressed and genuine sends journal the
// same operation, so the answer does not depend on whether the address has an
// account. A transport may then skip its destination budget (never its IP
// budget): Send of the same request only replays that immutable receipt.
//
// It reads only. An absent key, another browser, a changed intent, a record
// that is not committed (refused, in progress or unknown) and every error
// return false; callers must then admit the request normally.
func (s *EmailOTPResetService) KeyedSendReplay(ctx context.Context, r otp.SendRequest) (bool, error) {
	if ctx == nil || s == nil || s.base == nil {
		return false, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, s.base.config().Repository.MaximumDuration)
	defer stop()
	k, err := s.resetSendKey(ctx, r)
	if err != nil {
		return false, err
	}
	coordinator, _, err := s.base.requestCoordinator(&resetRequestPhase{service: s.base, runtime: s.runtime, request: k.request, canonical: k.canonical})
	if err != nil {
		return false, err
	}
	return coordinator.ReadCommittedRequestKey(ctx, k.scope, r.IdempotencyKey, k.intent, k.caller, k.op)
}

// Send selects only the exact password-reset/email/browser source. Acceptance
// is enumeration-safe; only the original coordinator generation may create the
// code, hidden genuine capability and encrypted delivery in the same Work.
func (s *EmailOTPResetService) Send(ctx context.Context, r otp.SendRequest) (out otp.SendResult, err error) {
	if ctx == nil || s == nil || s.base == nil {
		return out, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, s.base.config().Repository.MaximumDuration)
	defer stop()
	k, err := s.resetSendKey(ctx, r)
	if err != nil {
		return out, err
	}
	f, cookie, request, fields, op, scope, caller := k.flow, k.cookie, k.request, k.fields, k.op, k.scope, k.caller
	p := &resetRequestPhase{service: s.base, runtime: s.runtime, request: request, canonical: k.canonical, selection: &emailOTPResetSource{service: s, flow: k.original}}
	coordinator, _, err := s.base.requestCoordinator(p)
	if err != nil {
		return out, err
	}
	key, err := coordinator.ResolveRequestKey(ctx, scope, r.IdempotencyKey, k.intent, caller)
	if err != nil {
		return out, err
	}
	p.request.Caller = caller
	binding := identity.CommandBinding{CommandID: key.CommandID, TenantID: r.TenantID, AnonymousFlowID: string(f.Binding.ID), ActorID: scope.ActorID, ActorKind: scope.ActorKind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.base.config().PolicyID, PolicyVersion: s.runtime.config.RequestKeys.Policy.PolicyVersion, CorrelationID: string(key.CommandID)}
	p.original, err = identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields}, cookie)
	if err != nil {
		return out, err
	}
	identifierKey := s.base.config().IdentifierKey
	mac := hmac.New(sha256.New, identifierKey[:])
	_, _ = mac.Write([]byte("identity-email-otp-reset-send-counter-v1\x00" + string(r.TenantID) + "\x00" + p.canonical))
	p.subject = risk.Subject{Network: r.Network, Device: r.Device, IdentifierDigest: hex.EncodeToString(mac.Sum(nil))}
	plan, err := p.plan(time.Now().UTC(), false)
	if err != nil {
		return out, err
	}
	result, err := coordinator.ExecutePreparedFeature(ctx, p.original, plan)
	out = otp.SendResult{CommandID: key.CommandID, Outcome: result.Outcome}
	var typed kernel.TypedFeatureFailureError
	if errors.As(err, &typed) && typed.Code == kernel.FeatureFailureOTPSendLimited {
		// The address's send family refused it, definitely, whether or not
		// the address has an account. The wait is read again on the call and
		// on every same-key replay of the journaled refusal.
		retry, retryErr := s.codes.SendRetryAfter(ctx, s.base.pool.Raw(), r.TenantID, p.canonical)
		if retryErr != nil {
			return out, retryErr
		}
		out.Outcome = identity.CommitOutcomeNotCommitted
		return out, otp.NewSendLimitedError(retry)
	}
	return out, err
}

func (EmailOTPResetConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.EmailOTPResetConfig(redacted)"))
}
func (EmailOTPResetConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (EmailOTPResetConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (*EmailOTPResetService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.EmailOTPResetService(redacted)"))
}
func (*EmailOTPResetService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (*EmailOTPResetService) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
