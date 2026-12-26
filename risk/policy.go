// Package risk owns action-bound identity abuse policy. Assessments are data,
// never authentication, authorization or one-use evidence. Durable authorities
// and provider orchestration remain separately composed implementation work.
package risk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

var (
	// ErrInvalidPolicy rejects incomplete or contradictory deployment policy.
	ErrInvalidPolicy = errors.New("risk: invalid policy")
	// ErrInvalidAction rejects unlisted operations and aliases before signal access.
	ErrInvalidAction = errors.New("risk: invalid action")
	// ErrInvalidContext rejects incomplete or inconsistent trusted scope/time.
	ErrInvalidContext = errors.New("risk: invalid context")
	// ErrInvalidSignal rejects foreign, stale, duplicate or malformed signals.
	ErrInvalidSignal = errors.New("risk: invalid signal")
)

// Action is one exact canonical public operation ID, not a category or decision.
type Action string

// DecisionAction is closed; zero and "challenge"/"revoke" are invalid.
type DecisionAction string

const (
	// Allow is the weakest decision and grants no identity/credential authority.
	Allow DecisionAction = "allow"
	// Throttle postpones work using attributable bounded retry metadata.
	Throttle DecisionAction = "throttle"
	// StepUp requires an independently configured factor, not a risk bypass.
	StepUp DecisionAction = "step_up"
	// Deny is irreversible within this assessment; revocation is another owner.
	Deny DecisionAction = "deny"
)

// ProfileClass selects a closed canonical operation classification.
type ProfileClass uint8

const (
	// Authentication covers credential/provider admission.
	Authentication ProfileClass = iota + 1
	// CredentialMutation covers protected account/credential changes.
	CredentialMutation
	// Privileged covers administrative and other high-authority changes.
	Privileged
	// StateNeutralRead covers explicitly selected low-risk reads.
	StateNeutralRead
	// DefaultDeny denies unprofiled sensitive/unknown operations before signals.
	DefaultDeny
	// DefaultNeutralRead is the closed audited public-read fallback.
	DefaultNeutralRead
)

// Phase is the owning operation's sole counter-mutation phase. Assessment itself
// does not mutate counters; it cannot replace reserve/finalize ownership.
type Phase string

const (
	BeforeCredential   Phase = "before_credential_or_provider_work"
	ReserveWithCommand Phase = "reserve_with_owning_command"
	BeforeReturn       Phase = "before_return"
)

// Dimension is a closed key-scope component, never a raw storage key.
type Dimension string

const (
	TenantDimension           Dimension = "tenant"
	NetworkDimension          Dimension = "canonical_network"
	DeviceDimension           Dimension = "device"
	IdentifierDimension       Dimension = "canonical_identifier_digest"
	SubjectDimension          Dimension = "subject"
	SessionDimension          Dimension = "session"
	ActorDimension            Dimension = "actor"
	ResourceDimension         Dimension = "target_or_resource"
	SubjectOrNetworkDimension Dimension = "subject_or_network"
)

// UnknownPolicy cannot be selected by an evaluation caller.
type UnknownPolicy uint8

const (
	DenyUnknown UnknownPolicy = iota + 1
	StepUpWithIndependentFactor
)

// VelocityLimits contains explicit deployment bounds. No numeric defaults are
// provided. Maximum supported ceilings are 4 dimensions, 16 counters, one hour,
// 120 attempts and one hour retry-after. KeyBytes must be exactly 64.
type VelocityLimits struct {
	MaxDimensions, MaxCounters int
	MaxWindow                  time.Duration
	MaxLimit                   uint64
	KeyBytes                   int
	RetryAfterMax              time.Duration
}

// Profile is immutable after construction. Dimensions/phase match the closed
// class exactly. RequiredSignals names the complete bounded mandatory set;
// omitted, unavailable and spoofable entries never count as clean. Numeric
// values must be supplied from the selected configuration authority. No profile
// instance, failure policy or dimension list belongs in a caller request.
type Profile struct {
	Class           ProfileClass
	Phase           Phase
	Dimensions      []Dimension
	Window          time.Duration
	Limit           uint64
	ThresholdAction DecisionAction
	EvidenceTTL     time.Duration
	Unknown         UnknownPolicy
	MaxCounters     int
	RequiredSignals []string
}

// PolicyConfig fixes all four profiles and positive policy version. Construction
// copies all slices; concurrent caller mutation during construction is forbidden.
type PolicyConfig struct {
	Version  uint64
	Limits   VelocityLimits
	Profiles []Profile
	HIBP     HIBPPolicy
	// PasskeyDiscovery explicitly permits identifier-free resident signin for
	// the two canonical passkey signin operations only. Missing identifiers
	// remove just that counter; all Authentication limits/signals remain.
	// This is trusted startup policy, never a browser-selected override.
	PasskeyDiscovery bool
	// OAuthProviderDiscovery explicitly selects identifier-free admission for
	// existing-account OAuth signin-start and callback only. Actual tenant,
	// network and trusted browser-device counters remain mandatory. No user or
	// identifier exists before the configured provider authenticates its subject.
	OAuthProviderDiscovery bool
}

// Policy is immutable, resource-free and safe for concurrent reads. Zero is
// invalid. It owns no store, clock or provider and never issues evidence.
type Policy struct{ state *policyState }
type policyState struct {
	version                       uint64
	limits                        VelocityLimits
	profiles                      map[ProfileClass]Profile
	hibpTTL                       time.Duration
	hibpOperations                map[Action]bool
	passkeyDiscovery              bool
	oauthDiscovery                bool
	ssoDiscovery                  bool
	ssoDomainChallenge            bool
	oauthProxyForward             bool
	oauthReauthentication         bool
	passwordSignupCaptcha         bool
	usernameSignupCaptcha         bool
	passwordResetRequestCaptcha   bool
	magicLinkRequestCaptcha       bool
	anonymousSigninCaptcha        bool
	passwordSigninCaptcha         bool
	phonePasswordSigninCaptcha    bool
	usernamePasswordSigninCaptcha bool
	passkeySigninCaptcha          bool
	otpSigninCaptcha              bool
	phoneOTPSigninCaptcha         bool
	otpSendCaptcha                bool
}

type profileBounds struct {
	window   time.Duration
	limit    uint64
	evidence time.Duration
	counters int
}

// NewPolicy admits explicit bounded profiles against the pinned complete
// canonical operation catalog. Missing/duplicate classes and contradictory
// phases/dimensions/failure behavior return zero with ErrInvalidPolicy. It does
// not imply durable counter ownership or production configuration readiness.
func NewPolicy(c PolicyConfig) (Policy, error) {
	return newPolicy(c, false)
}

// NewSSODiscoveryPolicy opts in to the anonymous Authentication profile for
// the exact SSO discovery action. All other operations use the same decision
// rules as NewPolicy. Use this same policy value for the counter and evaluator.
func NewSSODiscoveryPolicy(c PolicyConfig) (Policy, error) {
	return newPolicy(c, true)
}

// WithSSODomainChallenge selects protected challenge issuance admission only.
// Use the returned immutable policy for counters and evaluation. Selection
// preserves the configured Privileged signals, tenant/actor/claim/network
// dimensions and reserve-with-command phase. The native caller must supply the
// current trusted actor, immutable claim ID and trusted network; request
// assertions cannot establish them. The original policy and every other action
// are unchanged. Selection grants no organization permission, domain proof or
// challenge authority, and does not select domain verification.
func (p Policy) WithSSODomainChallenge() (Policy, error) {
	if p.state == nil {
		return Policy{}, ErrInvalidPolicy
	}
	if p.state.ssoDomainChallenge {
		return p, nil
	}
	selected := *p.state
	selected.ssoDomainChallenge = true
	return Policy{state: &selected}, nil
}

const (
	oauthProxyForwardAction             Action = "identity.oauth.proxy-forward"
	oauthReauthenticationStartAction    Action = "identity.oauth.reauthentication-start"
	oauthReauthenticationAction         Action = "identity.oauth.reauthenticate"
	passwordSignupCaptchaAction         Action = "identity.password.signup"
	usernameSignupCaptchaAction         Action = "identity.username.signup"
	passwordResetRequestCaptchaAction   Action = "identity.password.reset-request"
	magicLinkRequestCaptchaAction       Action = "identity.magic-link.request"
	anonymousSigninCaptchaAction        Action = "identity.anonymous.signin"
	passwordSigninCaptchaAction         Action = "identity.password.signin"
	phonePasswordSigninCaptchaAction    Action = "identity.phone.password-signin"
	usernamePasswordSigninCaptchaAction Action = "identity.username.signin"
	passkeySigninCaptchaAction          Action = "identity.passkey.signin-verify"
	otpSigninCaptchaAction              Action = "identity.otp.signin"
	phoneOTPSigninCaptchaAction         Action = "identity.phone.signin"
	otpSendCaptchaAction                Action = "identity.otp.send"
)

// WithOAuthProxyForward selects the exact production proxy callback profile.
// It requires tenant, trusted client network and the authenticated original
// preview transaction, not a user or browser device absent on this hop. Use
// the returned immutable policy for both counter and evaluator construction.
// The original value and every other action's dimensions remain unchanged.
func (p Policy) WithOAuthProxyForward() (Policy, error) {
	if p.state == nil {
		return Policy{}, ErrInvalidPolicy
	}
	if p.state.oauthProxyForward {
		return p, nil
	}
	selected := *p.state
	selected.oauthProxyForward = true
	return Policy{state: &selected}, nil
}

// WithOAuthReauthentication selects protected mutation counters for the
// authenticated RP start and completion. Use the same immutable returned policy
// for admission and counters. The original policy, normal OAuth, and the
// callback capability purpose remain unchanged.
func (p Policy) WithOAuthReauthentication() (Policy, error) {
	if p.state == nil {
		return Policy{}, ErrInvalidPolicy
	}
	if p.state.oauthReauthentication {
		return p, nil
	}
	selected := *p.state
	selected.oauthReauthentication = true
	return Policy{state: &selected}, nil
}

// WithPasswordSignupCaptcha requires authenticated one-use CAPTCHA evidence
// for password signup only. Use the returned policy for the existing velocity
// and evaluation graph; it preserves the policy version and counter profile.
// Signup must call EvaluateSignupWithCaptcha. Regular evaluation cannot
// substitute a configured source for authenticated use on this action.
func (p Policy) WithPasswordSignupCaptcha() (Policy, error) {
	return p.withAnonymousCaptcha(passwordSignupCaptchaAction)
}

// WithUsernameSignupCaptcha selects authenticated one-use CAPTCHA for
// username registration only. Use this same immutable policy for counters
// and evaluation. The original email signup and username signin selections
// are unchanged; ordinary evaluation cannot supply the selected evidence.
func (p Policy) WithUsernameSignupCaptcha() (Policy, error) {
	return p.withAnonymousCaptcha(usernameSignupCaptchaAction)
}

// WithPasswordResetRequestCaptcha requires authenticated one-use CAPTCHA for
// email reset initiation only. It preserves policy version and counter scope.
// Use the returned immutable policy for counters and evaluation, and call
// EvaluateResetRequestWithCaptcha for this selected operation.
func (p Policy) WithPasswordResetRequestCaptcha() (Policy, error) {
	return p.withAnonymousCaptcha(passwordResetRequestCaptchaAction)
}

// WithMagicLinkRequestCaptcha requires authenticated one-use CAPTCHA for
// MagicLink request initiation only. Use the same immutable returned policy
// for counters and evaluation, and call EvaluateMagicLinkRequestWithCaptcha.
// Policy version, counter scope, consumption and unselected defaults are
// unchanged; ordinary Evaluate cannot supply this selected evidence slot.
func (p Policy) WithMagicLinkRequestCaptcha() (Policy, error) {
	return p.withAnonymousCaptcha(magicLinkRequestCaptchaAction)
}

// WithAnonymousSigninCaptcha requires authenticated one-use CAPTCHA for
// anonymous signin only. Use this same immutable policy for counters and
// evaluation, and call EvaluateAnonymousSigninWithCaptcha with the original
// server-bound pre-auth flow. Counter identity, policy version and other
// selections remain unchanged; ordinary Evaluate cannot supply this slot.
func (p Policy) WithAnonymousSigninCaptcha() (Policy, error) {
	return p.withAnonymousCaptcha(anonymousSigninCaptchaAction)
}

// WithPasswordSigninCaptcha requires authenticated one-use CAPTCHA for the
// exact password signin operation. Use this same immutable policy for counters
// and evaluation, and call EvaluateSigninWithCaptcha with the server-bound
// pre-auth flow. It preserves policy version, velocity scopes and all other
// operations; ordinary Evaluate cannot supply the selected evidence slot.
func (p Policy) WithPasswordSigninCaptcha() (Policy, error) {
	return p.withAnonymousCaptcha(passwordSigninCaptchaAction)
}

// WithPhonePasswordSigninCaptcha requires authenticated one-use CAPTCHA for
// exactly phone/password signin. Use the returned immutable policy for counters
// and evaluation, and call EvaluatePhoneSigninWithCaptcha with the complete
// server-bound anonymous pre-auth flow. It preserves policy version, velocity
// scope, verified-email signin selection and every other operation. Ordinary
// Evaluate cannot supply this selected evidence slot.
func (p Policy) WithPhonePasswordSigninCaptcha() (Policy, error) {
	return p.withAnonymousCaptcha(phonePasswordSigninCaptchaAction)
}

// WithUsernamePasswordSigninCaptcha requires authenticated one-use CAPTCHA for
// exactly username/password signin. Use the returned immutable policy for
// counters and evaluation, and call EvaluateUsernameSigninWithCaptcha with the
// complete server-bound anonymous pre-auth flow. Username canonicalization
// remains with the username policy; the existing counter scope and policy
// version are unchanged. Email and phone selections remain independent, and
// ordinary Evaluate cannot supply this selected evidence slot.
func (p Policy) WithUsernamePasswordSigninCaptcha() (Policy, error) {
	return p.withAnonymousCaptcha(usernamePasswordSigninCaptchaAction)
}

// WithPasskeySigninCaptcha requires authenticated one-use CAPTCHA for exactly
// passkey signin verification. Use the returned immutable policy for counters
// and evaluation, and call EvaluatePasskeySigninWithCaptcha with the complete
// server-bound anonymous pre-auth flow. Policy version, counter scope and
// discoverable admission remain unchanged. Options, registration, security-key
// and other signin selections are independent; ordinary Evaluate cannot supply
// this selected evidence slot.
func (p Policy) WithPasskeySigninCaptcha() (Policy, error) {
	return p.withAnonymousCaptcha(passkeySigninCaptchaAction)
}

// WithOTPSigninCaptcha requires authenticated one-use CAPTCHA for exactly
// identity.otp.signin. Use the same returned immutable policy for counters and
// evaluation, and call EvaluateOTPSigninWithCaptcha with the original pre-auth
// flow. OTP send, check, email verification and phone signin remain unchanged.
// This selects abuse admission only, not OTP proof or session authority.
func (p Policy) WithOTPSigninCaptcha() (Policy, error) {
	return p.withAnonymousCaptcha(otpSigninCaptchaAction)
}

// WithPhoneOTPSigninCaptcha requires authenticated one-use CAPTCHA for exactly
// identity.phone.signin, the SMS-code signin. Use the same returned immutable
// policy for counters and evaluation, and call
// EvaluatePhoneOTPSigninWithCaptcha with the original pre-auth flow. Email OTP
// signin, OTP send, phone send-verification and phone password signin remain
// unchanged. This selects abuse admission only, not OTP proof or session
// authority.
func (p Policy) WithPhoneOTPSigninCaptcha() (Policy, error) {
	return p.withAnonymousCaptcha(phoneOTPSigninCaptchaAction)
}

// WithOTPSendCaptcha explicitly selects one-use CAPTCHA evidence for
// anonymous pre-auth identity.otp.send. Ordinary evaluation of that action
// then fails closed; use EvaluateOTPSendWithCaptcha. Other actions, their
// signals, counters and policy identity are unchanged.
func (p Policy) WithOTPSendCaptcha() (Policy, error) {
	return p.withAnonymousCaptcha(otpSendCaptchaAction)
}

func (p Policy) withAnonymousCaptcha(action Action) (Policy, error) {
	if p.state == nil {
		return Policy{}, ErrInvalidPolicy
	}
	if p.state.ownsAnonymousCaptcha(action) {
		return p, nil
	}
	selectedAction, err := p.Admit(action)
	if err != nil || selectedAction.Preflight != "" || selectedAction.Profile.Class != Authentication ||
		(len(selectedAction.Profile.RequiredSignals) >= 32 && !slices.Contains(selectedAction.Profile.RequiredSignals, "captcha")) {
		return Policy{}, ErrInvalidPolicy
	}
	selected := *p.state
	switch action {
	case passwordSignupCaptchaAction:
		selected.passwordSignupCaptcha = true
	case usernameSignupCaptchaAction:
		selected.usernameSignupCaptcha = true
	case passwordResetRequestCaptchaAction:
		selected.passwordResetRequestCaptcha = true
	case magicLinkRequestCaptchaAction:
		selected.magicLinkRequestCaptcha = true
	case anonymousSigninCaptchaAction:
		selected.anonymousSigninCaptcha = true
	case passwordSigninCaptchaAction:
		selected.passwordSigninCaptcha = true
	case phonePasswordSigninCaptchaAction:
		selected.phonePasswordSigninCaptcha = true
	case usernamePasswordSigninCaptchaAction:
		selected.usernamePasswordSigninCaptcha = true
	case passkeySigninCaptchaAction:
		selected.passkeySigninCaptcha = true
	case otpSigninCaptchaAction:
		selected.otpSigninCaptcha = true
	case phoneOTPSigninCaptchaAction:
		selected.phoneOTPSigninCaptcha = true
	case otpSendCaptchaAction:
		selected.otpSendCaptcha = true
	default:
		return Policy{}, ErrInvalidPolicy
	}
	return Policy{state: &selected}, nil
}

func (p *policyState) ownsAnonymousCaptcha(action Action) bool {
	return action == passwordSignupCaptchaAction && p.passwordSignupCaptcha ||
		action == usernameSignupCaptchaAction && p.usernameSignupCaptcha ||
		action == passwordResetRequestCaptchaAction && p.passwordResetRequestCaptcha ||
		action == magicLinkRequestCaptchaAction && p.magicLinkRequestCaptcha ||
		action == anonymousSigninCaptchaAction && p.anonymousSigninCaptcha ||
		action == passwordSigninCaptchaAction && p.passwordSigninCaptcha ||
		action == phonePasswordSigninCaptchaAction && p.phonePasswordSigninCaptcha ||
		action == usernamePasswordSigninCaptchaAction && p.usernamePasswordSigninCaptcha ||
		action == passkeySigninCaptchaAction && p.passkeySigninCaptcha ||
		action == otpSigninCaptchaAction && p.otpSigninCaptcha ||
		action == phoneOTPSigninCaptchaAction && p.phoneOTPSigninCaptcha ||
		action == otpSendCaptchaAction && p.otpSendCaptcha
}

func newPolicy(c PolicyConfig, ssoDiscovery bool) (Policy, error) {
	l := c.Limits
	if c.Version == 0 || len(c.Profiles) != 4 || l.MaxDimensions < 1 || l.MaxDimensions > 4 || l.MaxCounters < 1 || l.MaxCounters > 16 || l.MaxWindow <= 0 || l.MaxWindow > time.Hour || l.MaxLimit == 0 || l.MaxLimit > 120 || l.KeyBytes != 64 || l.RetryAfterMax <= 0 || l.RetryAfterMax > time.Hour {
		return Policy{}, ErrInvalidPolicy
	}
	s := &policyState{version: c.Version, limits: l, profiles: make(map[ProfileClass]Profile, 4), passkeyDiscovery: c.PasskeyDiscovery, oauthDiscovery: c.OAuthProviderDiscovery, ssoDiscovery: ssoDiscovery}
	for _, p := range c.Profiles {
		if _, duplicate := s.profiles[p.Class]; duplicate || !validProfile(p, l) {
			return Policy{}, ErrInvalidPolicy
		}
		p.Dimensions = slices.Clone(p.Dimensions)
		p.RequiredSignals = slices.Clone(p.RequiredSignals)
		s.profiles[p.Class] = p
	}
	if len(c.HIBP.Operations) == 0 {
		if c.HIBP.CacheTTL != 0 {
			return Policy{}, ErrInvalidPolicy
		}
	} else {
		if len(c.HIBP.Operations) > 8 || c.HIBP.CacheTTL < time.Hour || c.HIBP.CacheTTL > 7*24*time.Hour {
			return Policy{}, ErrInvalidPolicy
		}
		s.hibpTTL = c.HIBP.CacheTTL
		s.hibpOperations = make(map[Action]bool, len(c.HIBP.Operations))
		for _, operation := range c.HIBP.Operations {
			class, known := canonicalOperations[operation]
			profile := s.profiles[class]
			if !known || !passwordCreating(operation) || s.hibpOperations[operation] || len(profile.RequiredSignals) >= 32 || slices.Contains(profile.RequiredSignals, "hibp") {
				return Policy{}, ErrInvalidPolicy
			}
			s.hibpOperations[operation] = true
		}
	}
	return Policy{state: s}, nil
}

func validProfile(p Profile, l VelocityLimits) bool {
	bound, known := referenceProfileBounds[p.Class]
	if !known || p.Window > bound.window || p.Limit > bound.limit || p.EvidenceTTL > bound.evidence || p.MaxCounters > bound.counters {
		return false
	}
	var dimensions []Dimension
	phase, threshold, unknown := ReserveWithCommand, Deny, DenyUnknown
	switch p.Class {
	case Authentication:
		dimensions = []Dimension{TenantDimension, NetworkDimension, DeviceDimension, IdentifierDimension}
		phase, threshold = BeforeCredential, Throttle
	case CredentialMutation:
		dimensions = []Dimension{TenantDimension, SubjectDimension, SessionDimension, NetworkDimension}
	case Privileged:
		dimensions = []Dimension{TenantDimension, ActorDimension, ResourceDimension, NetworkDimension}
	case StateNeutralRead:
		dimensions = []Dimension{TenantDimension, SubjectOrNetworkDimension}
		phase, threshold, unknown = BeforeReturn, Throttle, StepUpWithIndependentFactor
	default:
		return false
	}
	if p.Phase != phase || p.ThresholdAction != threshold || p.Unknown != unknown || !slices.Equal(p.Dimensions, dimensions) || len(dimensions) > l.MaxDimensions || p.Window <= 0 || p.Window > l.MaxWindow || p.Limit == 0 || p.Limit > l.MaxLimit || p.EvidenceTTL <= 0 || p.EvidenceTTL > p.Window || p.MaxCounters != len(dimensions) || p.MaxCounters > l.MaxCounters || len(p.RequiredSignals) == 0 || len(p.RequiredSignals) > 32 {
		return false
	}
	seen := make(map[string]bool, len(p.RequiredSignals))
	for _, name := range p.RequiredSignals {
		if !signalName(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

// Admission freezes operation, version and owned profile projection. A closed
// fallback has no profile, and Preflight is deny/allow; Profile selections have
// empty Preflight and require assessment. This is not audited permission to run.
type Admission struct {
	Operation     Action
	PolicyVersion uint64
	Profile       Profile
	Preflight     DecisionAction
}

// Admit rejects aliases/unlisted operations before provider or state access.
// Returned slices are independently owned and cannot change Policy.
func (p Policy) Admit(action Action) (Admission, error) {
	if p.state == nil {
		return Admission{}, ErrInvalidPolicy
	}
	if len(action) == 0 || len(action) > 128 {
		return Admission{}, ErrInvalidAction
	}
	class, ok := canonicalOperations[action]
	if !ok {
		return Admission{}, ErrInvalidAction
	}
	a := Admission{Operation: action, PolicyVersion: p.state.version}
	if action == "identity.sso.domain-challenge" && p.state.ssoDomainChallenge {
		class = Privileged
	}
	if class == DefaultDeny || action == ssoDiscoveryAction && !p.state.ssoDiscovery ||
		(action == oauthReauthenticationStartAction || action == oauthReauthenticationAction) && !p.state.oauthReauthentication {
		a.Preflight = Deny
		return a, nil
	}
	if class == DefaultNeutralRead {
		a.Preflight = Allow
		return a, nil
	}
	a.Profile = p.state.profiles[class]
	if action == oauthProxyForwardAction && p.state.oauthProxyForward {
		a.Profile.Dimensions = []Dimension{TenantDimension, NetworkDimension, ResourceDimension}
		a.Profile.MaxCounters = len(a.Profile.Dimensions)
	} else {
		a.Profile.Dimensions = slices.Clone(a.Profile.Dimensions)
	}
	a.Profile.RequiredSignals = slices.Clone(a.Profile.RequiredSignals)
	if p.state.ownsAnonymousCaptcha(action) && !slices.Contains(a.Profile.RequiredSignals, "captcha") {
		a.Profile.RequiredSignals = append(a.Profile.RequiredSignals, "captcha")
	}
	if p.state.hibpOperations[action] {
		a.Profile.RequiredSignals = append(a.Profile.RequiredSignals, "hibp")
	}
	return a, nil
}

// Context is a trusted server evaluation binding, not HTTP input. Independent-
// factor availability must come from configuration/current server state, never
// a request assertion. Now is one trusted decision-clock sample; it cannot
// refresh signal timestamps or issue an authoritative validity lease.
type Context struct {
	Tenant            string
	Operation         Action
	Attempt           string
	Now               time.Time
	IndependentFactor bool
}

// Format redacts correlated scope and time metadata.
func (Context) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "risk.Context(redacted)") }

// SignalState preserves unavailable, unknown and deliberately skipped facts.
type SignalState uint8

const (
	SignalClean SignalState = iota + 1
	SignalDeny
	SignalThrottle
	SignalStepUp
	SignalUnavailable
	SignalUnknown
	SignalSkipped
	// SignalPositive is a normalized positive risk fact, not a deny decision.
	// Existing state numeric identities are unchanged. This initial fact profile
	// admits only scoped HIBP breach observations; policy owns their consequences.
	SignalPositive
)

// SignalTrust distinguishes configured server sources from spoofable hints.
// A flag alone proves no provenance; only owned orchestration may supply facts.
type SignalTrust uint8

const (
	ServerVerified SignalTrust = iota + 1
	RequestHint
)

// Signal is normalized bounded trusted-source output. Raw provider payloads,
// hashes, network identifiers and credentials never belong here. Selected HIBP
// observations retain bounded BreachCount/Failure, original ObservedAt and
// ProviderValidUntil, plus a separate local CheckedAt and derived ExpiresAt.
// Other sources retain the original short-lived interval contract. Skipped
// entries can only accompany an independently established irreversible deny.
type Signal struct {
	Tenant                        string
	Operation                     Action
	Attempt, Name                 string
	State                         SignalState
	Trust                         SignalTrust
	ObservedAt, ExpiresAt         time.Time
	RetryAfter                    time.Duration
	BreachCount                   uint64
	Failure                       ProviderFailure
	ProviderValidUntil, CheckedAt time.Time
}

// Format redacts all correlation metadata.
func (Signal) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "risk.Signal(redacted)") }

// SignalSummary records normalized outcome only, not a provider payload or key.
type SignalSummary struct {
	Name        string
	State       SignalState
	BreachCount uint64
	Failure     ProviderFailure
}

// Decision is a closed pure assessment output. RetryAfter is present only for
// attributable throttle; unknown state never fabricates retry metadata.
type Decision struct {
	Action     DecisionAction
	RetryAfter time.Duration
}

// Assessment contains bounded internal summaries in mandatory policy order.
// It is neither a public RiskEvidence response nor audit persistence. Copies
// own their summary slices and may be inspected only within trusted workflows.
type Assessment struct {
	Decision      Decision
	PolicyVersion uint64
	Signals       []SignalSummary
}

// Assess deterministically combines all mandatory normalized signals using
// deny > step-up > throttle > allow. Inputs must come from trusted orchestration;
// structural checks establish no source provenance. Missing/spoofable signals
// use the fixed action policy. It performs no provider IO, audit, counter
// mutation, evidence issuance, authorization, override or session revocation.
// Callers must not execute a protected effect from this pure result alone.
// Context cancellation is preserved; nil/invalid input returns no assessment.
func (p Policy) Assess(ctx context.Context, c Context, input []Signal) (Assessment, error) {
	return p.assess(ctx, c, input, false)
}

func (p Policy) assess(ctx context.Context, c Context, input []Signal, protectedProviders bool) (Assessment, error) {
	if ctx == nil {
		return Assessment{}, ErrInvalidContext
	}
	if err := ctx.Err(); err != nil {
		return Assessment{}, err
	}
	a, err := p.Admit(c.Operation)
	if err != nil {
		return Assessment{}, err
	}
	if protectedProviders {
		commandReserved := a.Profile.Class == CredentialMutation && a.Profile.Phase == ReserveWithCommand
		// Phone reset's native evidence owner owns the originally charged
		// Authentication velocity and rechecks its allowance during atomic evidence
		// use. Hash preparation must not charge again or fabricate a clean fact.
		// This exact HIBP-enabled completion is the only authentication exception;
		// the provider-only result still grants no counter or mutation authority.
		phoneResetEvidence := c.Operation == "identity.phone.password-reset-complete" && a.Profile.Class == Authentication && a.Profile.Phase == BeforeCredential && p.state.hibpOperations[c.Operation]
		if a.Preflight != "" || (!commandReserved && !phoneResetEvidence) || !slices.Contains(a.Profile.RequiredSignals, "velocity") {
			return Assessment{}, ErrInvalidAction
		}
		// Admit returns owned slices. Remove only the signal whose actual
		// allowance belongs to mandatory native reservation/current-use checks.
		a.Profile.RequiredSignals = slices.DeleteFunc(a.Profile.RequiredSignals, func(name string) bool { return name == "velocity" })
	}
	if !scopeID(c.Tenant) || !scopeID(c.Attempt) || !validTime(c.Now) {
		return Assessment{}, ErrInvalidContext
	}
	result := Assessment{Decision: Decision{Action: Allow}, PolicyVersion: a.PolicyVersion}
	// Closed defaults never inspect even malformed caller signals.
	if a.Preflight != "" {
		result.Decision.Action = a.Preflight
		return result, nil
	}
	if len(input) > len(a.Profile.RequiredSignals) {
		return Assessment{}, ErrInvalidSignal
	}
	provided := make(map[string]Signal, len(input))
	explicitDeny := false
	for _, s := range input {
		if !signalName(s.Name) {
			return Assessment{}, ErrInvalidSignal
		}
		ttl := time.Duration(0)
		if p.state.hibpOperations[c.Operation] {
			ttl = p.state.hibpTTL
		}
		if _, duplicate := provided[s.Name]; duplicate || !slices.Contains(a.Profile.RequiredSignals, s.Name) || !validSignal(s, c, a.Profile, p.state.limits, ttl) {
			return Assessment{}, ErrInvalidSignal
		}
		provided[s.Name] = s
		if irreversibleDeny(s) {
			explicitDeny = true
		}
	}
	for _, name := range a.Profile.RequiredSignals {
		if err := ctx.Err(); err != nil {
			return Assessment{}, err
		}
		s, exists := provided[name]
		state := s.State
		if !exists || s.Trust != ServerVerified {
			state = SignalUnavailable
		}
		if state == SignalSkipped && !explicitDeny {
			return Assessment{}, ErrInvalidSignal
		}
		summary := SignalSummary{Name: name, State: state}
		if exists && s.Trust == ServerVerified {
			summary.BreachCount = s.BreachCount
			summary.Failure = s.Failure
		}
		result.Signals = append(result.Signals, summary)
		decision := Allow
		switch state {
		case SignalDeny, SignalPositive:
			decision = Deny
		case SignalThrottle:
			decision = Throttle
		case SignalStepUp:
			decision = StepUp
		case SignalUnavailable, SignalUnknown:
			decision = Deny
			if a.Profile.Unknown == StepUpWithIndependentFactor && c.IndependentFactor {
				decision = StepUp
			}
		}
		if rank(decision) > rank(result.Decision.Action) {
			result.Decision = Decision{Action: decision}
		}
		if decision == Throttle && result.Decision.Action == Throttle && s.RetryAfter > result.Decision.RetryAfter {
			result.Decision.RetryAfter = s.RetryAfter
		}
	}
	return result, nil
}

func validSignal(s Signal, c Context, p Profile, l VelocityLimits, hibpTTL time.Duration) bool {
	if s.Tenant != c.Tenant || s.Operation != c.Operation || s.Attempt != c.Attempt || s.State < SignalClean || s.State > SignalPositive || s.Trust < ServerVerified || s.Trust > RequestHint || s.RetryAfter < 0 || s.RetryAfter > l.RetryAfterMax || s.RetryAfter > p.Window || (s.State != SignalThrottle && s.RetryAfter != 0) || (s.State == SignalThrottle && s.RetryAfter == 0) {
		return false
	}
	if s.Name == "hibp" && hibpTTL != 0 {
		return validPasswordSignal(s, c, p, hibpTTL)
	}
	if s.State == SignalPositive || s.BreachCount != 0 || s.Failure != 0 || !s.ProviderValidUntil.IsZero() || !s.CheckedAt.IsZero() {
		return false
	}
	if (s.State == SignalUnknown || s.State == SignalUnavailable || s.State == SignalSkipped) && s.ObservedAt.IsZero() && s.ExpiresAt.IsZero() {
		return true
	}
	return validTime(s.ObservedAt) && validTime(s.ExpiresAt) && !s.ObservedAt.After(c.Now) && s.ExpiresAt.After(c.Now) && s.ExpiresAt.After(s.ObservedAt) && s.ExpiresAt.Sub(s.ObservedAt) <= p.EvidenceTTL
}

func rank(action DecisionAction) int {
	switch action {
	case Deny:
		return 4
	case StepUp:
		return 3
	case Throttle:
		return 2
	case Allow:
		return 1
	}
	return 0
}
func validTime(t time.Time) bool { return !t.IsZero() && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999 }
func signalName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, b := range []byte(s) {
		if b < 'a' || b > 'z' {
			if b < '0' || b > '9' {
				if b != '-' && b != '_' {
					return false
				}
			}
		}
	}
	return true
}
func scopeID(s string) bool {
	if len(s) == 0 || len(s) > 128 || strings.TrimSpace(s) != s {
		return false
	}
	for _, b := range []byte(s) {
		if b < 33 || b > 126 {
			return false
		}
	}
	return true
}

// MaximumVelocityWindow returns the policy's bound on every counter window,
// at most one hour. It bounds counter windows only: the Valkey replay keys
// live for risk/valkey.ReplayHorizon regardless, so a wait for velocity state
// to expire must cover both. A zero Policy returns zero.
func (p Policy) MaximumVelocityWindow() time.Duration {
	if p.state == nil {
		return 0
	}
	return p.state.limits.MaxWindow
}
