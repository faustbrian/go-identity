package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// SigninMFAConfig selects the MFA continuation for existing-account signins
// whose verified user has enrolled factors. AllowedMethods is the explicit,
// owned selection from totp, otp, recovery-code and security-key, with at
// least one primary factor (a recovery code alone is not enrollment) and at
// least one method an OAuth continuation can complete (TOTP today). Only
// completable methods the user has confirmed are offered.
// Lifetime is whole seconds, at most five minutes, and capped by the original
// browser flow. Issuer and Custody keep their native key and clock
// ownership; use independent signing, replay and envelope keys. Install the
// MFA continuation, OAuth origin and capability histories first, and check
// readiness with CheckMFAReadiness before serving.
type SigninMFAConfig struct {
	AllowedMethods []string
	Lifetime       time.Duration
	MaxAttempts    uint32
	IssuerURL      string
	Issuer         capabilitypg.IssuerConfig
	Custody        capabilitypg.IssuancePreparationConfig
	// CallbackHandoff also continues enrolled users signing in through the
	// redirect and form-post callbacks, whose HTTP owner must hand the
	// challenge bearer to the app (the oauth MFA handoff). Leave it false
	// unless that handoff is composed: those callbacks then refuse enrolled
	// users without sealing a challenge. Signin-token and popup complete
	// always continue.
	CallbackHandoff bool
}

// Format redacts all deployment and key configuration.
func (SigninMFAConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthpostgres.SigninMFAConfig(redacted)")
}

// MarshalJSON denies implicit secret-bearing configuration export.
func (SigninMFAConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

// MarshalText denies implicit textual configuration export.
func (SigninMFAConfig) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

type signinMFAComposition struct {
	methods     []string
	lifetime    time.Duration
	maxAttempts uint32
	issuerURL   string
	issuer      *capabilitypg.Issuer
	codec       *capabilitypg.IssuancePreparationCodec
	// handoff continues the redirect and form-post callbacks too.
	handoff bool
}

// WithMFA returns a copy of the completion service that continues enrolled
// users into the OAuth MFA challenge instead of refusing them. It performs no
// IO. Signup-mode services are refused: an existing account found during
// signup is not continued.
func (s *SigninCompletionService) WithMFA(c SigninMFAConfig) (*SigninCompletionService, error) {
	invalid := identity.InvalidInputError{Field: "oauth_signin_mfa"}
	if s == nil || s.start == nil || s.signup != nil || s.mfa != nil {
		return nil, invalid
	}
	methods, err := freezeSigninMFAMethods(c.AllowedMethods)
	if err != nil {
		return nil, err
	}
	// A selection with no method an OAuth continuation can complete would
	// silently refuse every enrolled user.
	if !completableSelection(methods) {
		return nil, invalid
	}
	u, err := url.Parse(c.IssuerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawFragment != "" || u.Opaque != "" || len(c.IssuerURL) > 2048 ||
		c.Lifetime < time.Second || c.Lifetime > 5*time.Minute || c.Lifetime%time.Second != 0 || c.MaxAttempts < 1 || c.MaxAttempts > 100 ||
		slices.Contains(methods, "security-key") && c.MaxAttempts < 2 || c.Issuer.Audience != s.config.Audience {
		return nil, invalid
	}
	issuer, err := capabilitypg.NewIssuer(c.Issuer)
	if err != nil {
		return nil, err
	}
	codec, err := capabilitypg.NewIssuancePreparationCodec(issuer, c.Custody)
	if err != nil {
		return nil, err
	}
	copied := *s
	copied.mfa = &signinMFAComposition{methods: methods, lifetime: c.Lifetime, maxAttempts: c.MaxAttempts, issuerURL: c.IssuerURL, issuer: issuer, codec: codec, handoff: c.CallbackHandoff}
	return &copied, nil
}

// CheckMFAReadiness refuses to serve when the installed continuation schema
// does not admit the OAuth signin origin. Call it at startup.
func (s *SigninCompletionService) CheckMFAReadiness(ctx context.Context) error {
	if ctx == nil || s == nil || s.start == nil || s.mfa == nil {
		return identity.InvalidInputError{Field: "oauth_signin_mfa"}
	}
	return mfapg.RequireOAuthContinuationSchema(ctx, s.start.pool)
}

func freezeSigninMFAMethods(input []string) ([]string, error) {
	invalid := identity.InvalidInputError{Field: "oauth_signin_mfa_methods"}
	if len(input) == 0 || len(input) > 4 {
		return nil, invalid
	}
	methods := slices.Clone(input)
	slices.Sort(methods)
	for i, method := range methods {
		if method != "totp" && method != "otp" && method != "recovery-code" && method != "security-key" || i > 0 && method == methods[i-1] {
			return nil, invalid
		}
	}
	if !slices.Contains(methods, "totp") && !slices.Contains(methods, "otp") && !slices.Contains(methods, "security-key") {
		return nil, invalid
	}
	return methods, nil
}

// mfaRequired seals the mfa-required output when the known-empty factor read
// refused because the verified user has enrolled factors. It reports false
// for every other refusal, which keeps its ordinary account refusal.
func (p *signinCallbackPhase) mfaRequired(ctx context.Context, generation uint64, account kernel.ProviderAccountAdmission, cause error) ([]byte, bool, error) {
	user := account.Account.UserID
	var forbidden identity.ForbiddenError
	if !p.refusalSelected(preparationRefusalMFA) || identity.CallerCause(ctx) != nil || !errors.As(cause, &forbidden) {
		return nil, false, nil
	}
	f, _ := p.original.Feature()
	tenant := f.Binding.TenantID
	s := p.service.start
	factors, err := mfapg.ReadOAuthSigninEnrolledFactors(ctx, s.pool, tenant, user, min(s.config.MaximumDuration, 5*time.Second))
	if err != nil {
		if identity.CallerCause(ctx) == nil && errors.As(err, &forbidden) {
			return nil, false, nil
		}
		return nil, true, err
	}
	// A user with no confirmed factor this deployment can complete is refused
	// like any other account, before a continuation could be handed out.
	methods, err := p.service.completableMethods(ctx, tenant, user)
	if err != nil {
		return nil, true, err
	}
	if len(methods) == 0 {
		return nil, false, nil
	}
	policy, err := p.service.policy.Get(ctx, authoritypg.AuthorityScope{TenantID: authorization.TenantID(tenant), SubjectID: authorization.SubjectID(user), PolicyNamespace: p.service.config.PolicyNamespace})
	if err != nil {
		return nil, true, err
	}
	wire, err := p.sealMFARequired(ctx, generation, account, factors.Version(), policy.Version)
	return wire, true, err
}

// oauthMFAChallengeCommandID derives the challenge command from its signin, so
// a callback replay re-derives the same command and converges on one
// challenge per signin.
func oauthMFAChallengeCommandID(signin identity.CommandBinding) identity.CommandID {
	sum := sha256.Sum256([]byte("identity.oauth.mfa-challenge.v1\x00" + string(signin.TenantID) + "\x00" + string(signin.CommandID)))
	return identity.CommandID(base64.RawURLEncoding.EncodeToString(sum[:16]))
}

// oauthMFAChallengeBinding is the challenge's binding: the signin's tenant,
// browser flow, actor, policy and correlation, the derived command ID, and the
// signin command as its record.
func oauthMFAChallengeBinding(signin identity.CommandBinding) identity.CommandBinding {
	op := kernel.OAuthMFAChallengeOperation()
	b := signin
	b.CommandID, b.RecordID = oauthMFAChallengeCommandID(signin), string(signin.CommandID)
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	return b
}

// validOAuthMFAChallengeBinding refuses a challenge that names another
// browser, tenant, policy or record, or a command ID not derived from its
// signin. Someone else's committed callback cannot take this signin's slot.
func validOAuthMFAChallengeBinding(signin, challenge identity.CommandBinding) bool {
	return signin.OperationID == signinCallbackOperation().OperationID && signin.AnonymousFlowID != "" && challenge == oauthMFAChallengeBinding(signin) &&
		challenge.ValidateFor(kernel.OAuthMFAChallengeOperation()) == nil
}

// signinRetainedOutput reads the signin journal's retained sealed output when
// it ended through the refusal terminal.
func (s *SigninCompletionService) signinRetainedOutput(ctx context.Context, b identity.CommandBinding) (uint64, []byte, bool, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(raw) != 16 {
		return 0, nil, false, identity.ForbiddenError{}
	}
	var generation string
	var wire []byte
	err = s.start.pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext_generation::text,preparation_ciphertext FROM identity.commands
WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3 AND state='aborted' AND terminal_class='denied'
AND preparation_ciphertext IS NOT NULL AND preparation_ciphertext_generation=generation`, string(b.TenantID), b.OperationID, raw).Scan(&generation, &wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, false, nil
	}
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return 0, nil, false, cause
		}
		return 0, nil, false, identity.UnavailableError{}
	}
	n, err := strconv.ParseUint(generation, 10, 64)
	if err != nil || n == 0 {
		return 0, nil, false, identity.UnavailableError{}
	}
	return n, wire, true, nil
}

// continueMFA turns a signin that ended with the sealed mfa-required output
// into its OAuth MFA challenge. It reports false for every other refusal.
func (s *SigninCompletionService) continueMFA(ctx context.Context, p *signinCallbackPhase) (oauth.SigninCallbackResult, bool, error) {
	f, _ := p.original.Feature()
	generation, wire, found, err := s.signinRetainedOutput(ctx, f.Binding)
	if err != nil || !found {
		return oauth.SigninCallbackResult{}, err != nil, err
	}
	defer clear(wire)
	output, err := p.openRefusalOutput(ctx, generation, wire)
	var refused identity.ForbiddenError
	if err != nil && !errors.As(err, &refused) {
		// The retained output exists but cannot be read now: the outcome is
		// unknown, not a refusal.
		return oauth.SigninCallbackResult{}, true, err
	}
	if err != nil || output.Reason != preparationRefusalMFA {
		return oauth.SigninCallbackResult{}, false, nil
	}
	out, err := s.challenge(ctx, p, output, generation, wire)
	return out, true, err
}

func (s *SigninCompletionService) challenge(ctx context.Context, p *signinCallbackPhase, output signupRefusalOutput, generation uint64, wire []byte) (oauth.SigninCallbackResult, error) {
	f, _ := p.original.Feature()
	signin := f.Binding
	b := oauthMFAChallengeBinding(signin)
	callback, err := oauth.NewValidatedCallbackURL(p.flow.binding.Input.Callback, s.start.config.CallbackAllowlist)
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	if out, found, err := s.existingChallenge(ctx, signin, b, callback); found || err != nil {
		return out, err
	}
	var now time.Time
	if s.start.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return oauth.SigninCallbackResult{}, identity.UnavailableError{}
	}
	at := now.UTC().Truncate(time.Second)
	flow, err := p.flow.original.Bindings()
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	until := at.Add(s.mfa.lifetime)
	if expires := flow.Binding.ExpiresAt.UTC().Truncate(time.Second); expires.Before(until) {
		until = expires
	}
	if !until.After(at) {
		return oauth.SigninCallbackResult{}, identity.ForbiddenError{}
	}
	methods, err := s.completableMethods(ctx, signin.TenantID, output.User)
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	if len(methods) == 0 {
		return oauth.SigninCallbackResult{}, identity.ForbiddenError{}
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	digest := sha256.Sum256(wire)
	continuation, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: mfa.ContinuationID(id), PrimaryProofID: auth.ProofID(signin.CommandID), PrimaryProofDigest: digest, PrimaryProofExpiresAt: until, OAuthCommandID: signin.CommandID,
		TenantID: signin.TenantID, SubjectID: identity.SubjectID(output.User), SourcePreAuthID: identity.PreAuthTransactionID(signin.AnonymousFlowID), Origin: p.request.Origin, AllowedMethods: methods,
		PolicyVersion: b.PolicyVersion, FactorVersion: output.FactorVersion, RememberPolicy: flow.Binding.Intent.Remember, Purpose: "identity.mfa.complete", Audience: s.config.Audience,
		IssuedAt: at, ExpiresAt: until, MaxAttempts: s.mfa.maxAttempts, AttemptsRemaining: s.mfa.maxAttempts, State: mfa.Pending, Version: 1,
		OAuthCredential: mfa.OAuthCredentialBinding{CredentialID: output.Credential.ID, CredentialVersion: output.Credential.Version, UserAuthorityVersion: output.Credential.UserAuthorityVersion, IdentifierAuthorityVersion: output.Credential.IdentifierAuthorityVersion, CredentialAuthorityVersion: output.Credential.CredentialAuthorityVersion, GlobalAuthorityVersion: p.flow.binding.Input.GlobalVersion, TenantAuthorityVersion: p.flow.binding.Input.TenantVersion}})
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	payload, err := continuation.CapabilityPayload(s.mfa.issuerURL)
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	prepared, err := s.mfa.issuer.PrepareOAuthMFAContinuation(ctx, b, payload)
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	var proof capability.Proof
	checkpoint, err := s.mfa.codec.CheckpointPreparation(ctx, prepared, 1, func(_ context.Context, index uint16, raw []byte) error {
		if index != 0 {
			return identity.ForbiddenError{}
		}
		var e error
		proof, e = capability.ParseProof(string(raw), capability.DefaultLimits())
		return e
	})
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	defer clear(checkpoint)
	scope, err := continuation.ScopeDigest()
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	fields := []identity.FeatureField{
		{Name: "oauth.mfa.scope", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: scope[:]}},
		{Name: "oauth.mfa.checkpoint", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: checkpoint}},
	}
	command, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: kernel.OAuthMFAChallengeOperation(), Fields: fields}, p.request.FlowCookie)
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	phase := &oauthMFAChallengePhase{service: s, signin: p, output: output, generation: generation, wire: wire, command: command, continuation: continuation, prepared: prepared}
	coordinator, registry, err := phase.coordinator()
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	plan, err := phase.plan(coordinator, registry, at)
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	reservation, receipt, err := coordinator.ReserveCommand(ctx, b, command, plan)
	if err == nil && reservation != (kernel.Reservation{}) {
		work, e := coordinator.Begin(ctx, reservation)
		if e != nil {
			receipt.Outcome, err = identity.CommitOutcomeUnknown, e
		} else {
			//glippy:ignore discarded-error -- safety net for early returns; after Commit it only reports closed Work.
			defer coordinator.Abort(work, identity.UnavailableError{})
			receipt, err = coordinator.ApplyFeature(ctx, work, command)
			if err != nil {
				receipt, err = coordinator.Abort(work, err)
			} else {
				receipt, err = coordinator.Commit(work, receipt)
			}
		}
	}
	var conflict identity.ConflictError
	if err == nil && reservation == (kernel.Reservation{}) || errors.As(err, &conflict) {
		// The journal already holds this challenge: an exact replay or a
		// concurrent duplicate of the same signin. Report the original.
		if out, found, e := s.existingChallenge(ctx, signin, b, callback); found || e != nil {
			return out, e
		}
		return oauth.SigninCallbackResult{}, identity.UnknownCommitError{CommandID: b.CommandID}
	}
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return oauth.SigninCallbackResult{}, identity.UnknownCommitError{CommandID: b.CommandID}
	}
	result := oauth.SigninMFAChallenge{SigninCommandID: signin.CommandID, ContinuationID: id, Methods: methods, ExpiresAt: until, Proof: proof, Callback: callback}
	challenge, err := oauth.NewSigninMFAChallenge(result, true)
	if err != nil {
		return oauth.SigninCallbackResult{}, err
	}
	return oauth.SigninCallbackResult{MFA: &challenge}, nil
}

// existingChallenge reports the journaled outcome of this signin's derived
// challenge: a committed one replays without its bearer, a pending one is an
// unknown outcome, and an ended one refuses.
func (s *SigninCompletionService) existingChallenge(ctx context.Context, signin, b identity.CommandBinding, callback oauth.ValidatedCallbackURL) (oauth.SigninCallbackResult, bool, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	_, e := base64.RawURLEncoding.Strict().DecodeString(string(signin.CommandID))
	if err != nil || e != nil {
		return oauth.SigninCallbackResult{}, true, identity.ForbiddenError{}
	}
	var state string
	err = s.start.pool.Raw().QueryRow(ctx, `SELECT state FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(b.TenantID), b.OperationID, raw).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return oauth.SigninCallbackResult{}, false, nil
	}
	if err != nil {
		return oauth.SigninCallbackResult{}, true, identity.UnavailableError{}
	}
	switch state {
	case "committed":
	case "pending":
		return oauth.SigninCallbackResult{}, true, identity.UnknownCommitError{CommandID: b.CommandID}
	default:
		return oauth.SigninCallbackResult{}, true, identity.ForbiddenError{}
	}
	// The replay names the methods sealed into the continuation when the
	// challenge committed, not the service's current selection.
	replay, err := mfapg.ReadOAuthContinuationReplay(ctx, s.start.pool, signin.TenantID, signin.CommandID, min(s.start.config.MaximumDuration, 5*time.Second))
	if err != nil {
		return oauth.SigninCallbackResult{}, true, err
	}
	challenge, err := oauth.NewSigninMFAChallenge(oauth.SigninMFAChallenge{SigninCommandID: signin.CommandID, ContinuationID: replay.ContinuationID, Methods: replay.Methods, ExpiresAt: replay.ExpiresAt, Replayed: true, Callback: callback}, false)
	if err != nil {
		return oauth.SigninCallbackResult{}, true, err
	}
	return oauth.SigninCallbackResult{MFA: &challenge}, true, nil
}

// oauthMFACompletableMethods are the factors an OAuth MFA continuation can be
// completed with today. Offering any other would hand out a continuation no
// route completes. A recovery code completes only beside a primary factor.
var oauthMFACompletableMethods = []string{"totp", "recovery-code"}

// completableMethods returns the selected methods that have an OAuth
// completion and for which the user has a confirmed factor, in order.
func (s *SigninCompletionService) completableMethods(ctx context.Context, tenant identity.TenantID, user identity.UserID) ([]string, error) {
	offered := s.offeredMethods()
	if len(offered) == 0 {
		return nil, nil
	}
	return mfapg.ReadOAuthSigninCompletableMethods(ctx, s.start.pool, tenant, user, offered, min(s.start.config.MaximumDuration, 5*time.Second))
}

// offeredMethods are the selected methods that have an OAuth completion.
func (s *SigninCompletionService) offeredMethods() []string {
	var offered []string
	for _, method := range s.mfa.methods {
		if slices.Contains(oauthMFACompletableMethods, method) {
			offered = append(offered, method)
		}
	}
	return offered
}

// completableSelection reports whether a method selection includes at least
// one primary factor an OAuth continuation can complete; a recovery code alone
// never satisfies the challenge.
func completableSelection(methods []string) bool {
	return slices.ContainsFunc(methods, func(m string) bool { return m != "recovery-code" && slices.Contains(oauthMFACompletableMethods, m) })
}
