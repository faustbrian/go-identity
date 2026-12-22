package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const oneTapExplicitLinkField = "oauth.onetap.explicit-link.identity-intent"

// OneTapLinkStartOperation selects authenticated initiation of a One Tap flow
// for the signed-in user. The native owner must verify the original session
// and CSRF. The descriptor selects only user-bound state issuance, never the
// link itself. Linking supports only the JS callback mode: its callback is
// consumed with the session bearer, which a redirect (login_uri) POST cannot
// carry, so the native owner must refuse a redirect-mode link start.
func OneTapLinkStartOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/oauth/onetap", OperationID: oneTapStartPurpose,
		SchemaID: "oauth-onetap-start-link-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// OneTapLinkCallbackOperation selects the authenticated-user schema of the One
// Tap callback. Anonymous sign-in cannot select it. Declaration and command
// shape do not authenticate an actor; the owning participant must bind the
// original session and One Tap flow to the same user.
func OneTapLinkCallbackOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/oauth/onetap", OperationID: oneTapCallbackPurpose,
		SchemaID: "oauth-onetap-callback-link-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		SubjectRequirement: identity.FeatureSubjectUser}
}

func oneTapStartOperation(op identity.FeatureOperation) bool {
	return op == OneTapStartOperation() || op == OneTapLinkStartOperation()
}

func oneTapCallbackOperation(op identity.FeatureOperation) bool {
	return op == OneTapCallbackOperation() || op == OneTapLinkCallbackOperation()
}

// The flow is the record; the user is the actor. Neither is an anonymous flow.
func validOneTapLinkStartBinding(b identity.CommandBinding) bool {
	flow, err := identity.ParsePreAuthTransactionID(b.RecordID)
	return err == nil && b.ValidateFor(OneTapLinkStartOperation()) == nil && b.ActorKind == authorization.SubjectUser &&
		b.UserID != "" && string(b.ActorID) == string(b.UserID) && b.AnonymousFlowID == "" && b.CorrelationID == string(b.CommandID) &&
		string(flow) != string(b.CommandID)
}

func validOneTapLinkCallbackBinding(b identity.CommandBinding) bool {
	flow, flowErr := identity.ParsePreAuthTransactionID(b.RecordID)
	start, startErr := identity.ParseCommandID(b.CorrelationID)
	return flowErr == nil && startErr == nil && b.ValidateFor(OneTapLinkCallbackOperation()) == nil && b.ActorKind == authorization.SubjectUser &&
		b.UserID != "" && string(b.ActorID) == string(b.UserID) && b.AnonymousFlowID == "" &&
		start != b.CommandID && string(flow) != string(b.CommandID) && string(flow) != string(start)
}

func validOneTapLinkStartCommand(command identity.Command, p CommandPlan) bool {
	f, ok := command.Feature()
	_, bearer := command.SessionToken()
	_, cookie := command.PreAuthCookie()
	_, otp := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	return ok && f.Operation == OneTapLinkStartOperation() && p.Feature != nil && p.Feature.Operation == f.Operation &&
		bearer && !cookie && !otp && !recovery && validOneTapStartPlan(f.Binding, p)
}

// OneTapExplicitLinkIntent describes a new provider credential for the exact
// signed-in user who started the original One Tap link flow. The actor
// credential and deadline are the owner's original evidence, not a grant.
// This profile neither matches an email nor reactivates a retired subject.
// Callers must not mutate Change.Method during or between uses of the intent.
type OneTapExplicitLinkIntent struct {
	Change          identity.AccountLinkChange
	ActorCredential CredentialAdmission
	ValidUntil      time.Time
}

// Format redacts provider subjects and correlated authority.
func (OneTapExplicitLinkIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OneTapExplicitLinkIntent(redacted)"))
}

// MarshalJSON rejects export of private intent.
func (OneTapExplicitLinkIntent) MarshalJSON() ([]byte, error) {
	return nil, invalidOneTapExplicitLink()
}

func invalidOneTapExplicitLink() error {
	return identity.InvalidInputError{Field: "oauth_onetap_explicit_link"}
}

// OneTapExplicitLinkField freezes a detached, digest-only commitment over the
// exact new provider account and credential, the original actor credential and
// security epochs, and the original evidence deadline. It performs no I/O and
// grants no authority.
func OneTapExplicitLinkField(i OneTapExplicitLinkIntent) (identity.FeatureField, error) {
	c, a := i.Change, i.ActorCredential
	if c.Mode != identity.AccountLinkExplicit || c.ExpectedAccountVersion != 0 || c.ExpectedSocialLinkVersion != 1 ||
		c.Account.Provider == "" || c.Account.Issuer == "" || c.Account.Subject == "" || c.Method == nil {
		return identity.FeatureField{}, invalidOneTapExplicitLink()
	}
	m := *c.Method
	c.Method = &m
	if m.Credential.Kind != identity.CredentialProvider || m.Credential.Owner != "identity/oauth" || m.Credential.Version != 1 || !m.Usable || !m.ExpiresAt.IsZero() {
		return identity.FeatureField{}, invalidOneTapExplicitLink()
	}
	if a.Credential.Validate(c.Account.TenantID, c.Account.UserID) != nil || a.Credential.ID == m.Credential.ID ||
		a.UserAuthorityVersion == 0 || a.IdentifierAuthorityVersion == 0 || a.CredentialAuthorityVersion != c.ExpectedCredentialVersion || !postgresExactTime(i.ValidUntil) {
		return identity.FeatureField{}, invalidOneTapExplicitLink()
	}
	change, err := identity.AccountLinkIntentDigest(c)
	if err != nil {
		return identity.FeatureField{}, invalidOneTapExplicitLink()
	}
	wire := cborMap(map[string][]byte{
		"domain":                cborText("golib.oauth.onetap.explicit-link.identity-intent.v1"),
		"change":                cborBytes(change[:]),
		"actor_credential":      cborText(string(a.Credential.ID)),
		"actor_kind":            cborUint(uint64(a.Credential.Kind)),
		"actor_owner":           cborText(a.Credential.Owner),
		"actor_record_version":  cborUint(a.Credential.Version),
		"user_authority":        cborUint(a.UserAuthorityVersion),
		"identifier_authority":  cborUint(a.IdentifierAuthorityVersion),
		"original_evidence_end": cborText(i.ValidUntil.UTC().Format(time.RFC3339Nano)),
	})
	defer clear(wire)
	digest := sha256.Sum256(wire)
	return identity.FeatureField{Name: oneTapExplicitLinkField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}

type oneTapExplicitLinkProgress struct {
	account     ProviderAccountAdmission
	actor       CredentialAdmission
	userVersion uint64
	validUntil  time.Time
}

// ApplyOneTapExplicitLink provisionally links a previously unseen provider
// subject to the exact signed-in user in the original One Tap link callback.
// The caller must prove the original session, provider assertion and current
// provider authority inside the same Work. The kernel requires the actual
// callback capability consumption and rechecks credential and subject
// authority. Any denial poisons Work.
//
// This reuses the generic account writer and its collision policy. It does not
// create a user or session. It advances the user's credential epoch once;
// callers must not treat the pre-link session as newly authenticated.
func (r *Repository) ApplyOneTapExplicitLink(ctx context.Context, w Work, owner FeatureExecutionContributor, command identity.Command, intent OneTapExplicitLinkIntent) (ProviderAccountAdmission, error) {
	zero := ProviderAccountAdmission{}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	fail := func(err error) (ProviderAccountAdmission, error) { return zero, w.fail(ctx, err) }
	operation := OneTapLinkCallbackOperation()
	binding, feature, lifecycle, err := w.FeatureScope(owner)
	profile, _ := providerSigninProfile(operation)
	if err != nil || feature.Operation != operation || feature.Contributor != profile.Contrib || lifecycle != profile.Lifecycle ||
		r == nil || r.read == nil || w.state.oneTapExplicitLink != nil || !validOneTapLinkCallbackBinding(binding) {
		return fail(invalidOneTapExplicitLink())
	}
	consumed, err := w.providerSigninConsumption(owner, operation)
	if err != nil || intent.ValidUntil.After(consumed.Plan.ExpiresAt) || !enlistedSSOOIDCLinkRepository(r, w.state.execution.reservation.plan) {
		return fail(invalidOneTapExplicitLink())
	}
	change := intent.Change
	if change.Account.TenantID != binding.TenantID || change.Account.UserID != binding.UserID || !matchesOneTapExplicitLinkCommand(command, binding, intent) {
		return fail(invalidOneTapExplicitLink())
	}
	method := *change.Method
	change.Method = &method
	now, err := w.requireActiveCredentialLock(ctx, binding, intent.ActorCredential, true, change.ExpectedUserVersion)
	if err != nil {
		return zero, err
	}
	if !now.Before(intent.ValidUntil) || intent.ValidUntil.Sub(now) > 20*time.Second {
		return fail(identity.ForbiddenError{})
	}
	// The generic collision policy: a subject already linked anywhere in the
	// tenant, or retired, is never moved to this user.
	if err := requireUnoccupiedSSOOIDCSubject(ctx, w, change.Account); err != nil {
		return zero, err
	}
	state, now, err := lockAccountLinkState(ctx, w, change)
	if err != nil {
		return zero, err
	}
	if !now.Before(intent.ValidUntil) {
		return fail(identity.ForbiddenError{})
	}
	mutation, err := identity.ApplyAccountLink(state, change, now)
	if err != nil {
		return fail(err)
	}
	if err := persistAccountLinkMutation(ctx, w, change, mutation); err != nil {
		return zero, err
	}
	actor := intent.ActorCredential
	actor.CredentialAuthorityVersion = mutation.CredentialVersion
	linked := actor
	linked.Credential = method.Credential
	account := ProviderAccountAdmission{Account: mutation.Account, SocialLinkVersion: mutation.SocialLinkVersion, Credential: linked}
	w.state.oneTapExplicitLink = &oneTapExplicitLinkProgress{account: account, actor: actor, userVersion: mutation.Access.User.Version, validUntil: intent.ValidUntil}
	return account, nil
}

func matchesOneTapExplicitLinkCommand(command identity.Command, binding identity.CommandBinding, intent OneTapExplicitLinkIntent) bool {
	spec, ok := command.Feature()
	_, bearer := command.SessionToken()
	_, cookie := command.PreAuthCookie()
	if !ok || !bearer || cookie || spec.Binding != binding || spec.Operation != OneTapLinkCallbackOperation() {
		return false
	}
	wanted, err := OneTapExplicitLinkField(intent)
	if err != nil {
		return false
	}
	for _, field := range spec.Fields {
		if field.Name == wanted.Name {
			return field.Value.Kind == wanted.Value.Kind && bytes.Equal(field.Value.Bytes, wanted.Value.Bytes)
		}
	}
	return false
}

func (w Work) checkOneTapExplicitLinkFinal() error {
	progress := w.state.oneTapExplicitLink
	ctx, binding := w.state.ctx, w.state.binding
	if progress == nil || w.state.oauthSigninStage != oauthSigninStateFinalized {
		return w.fail(ctx, invalidOneTapExplicitLink())
	}
	// Check the exact successor created by this Work, not a new observation
	// that would renew the actor's original proof after the epoch changed.
	if _, err := w.requireActiveCredentialLock(ctx, binding, progress.actor, false, progress.userVersion); err != nil {
		return err
	}
	now, err := w.requireActiveProviderAccount(ctx, binding, progress.account)
	if err != nil {
		return err
	}
	if !now.Before(progress.validUntil) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return nil
}
