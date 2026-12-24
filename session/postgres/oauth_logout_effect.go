package postgres

import (
	"context"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// oauthLogoutFieldPrefix names the logout-start command's own field; command
// data cannot choose another protocol, contributor or session proof.
const oauthLogoutFieldPrefix = "oauth.logout.session."

// oauthLogoutOriginalSpec admits a session issued by an identity/oauth
// sign-in with CSRF state and no continuation, organization or passkey
// authority: single-factor (session-issue, no factor) or completed OAuth MFA
// (OAuthMFAPrimaryPurpose with its factor). Whether an OAuth MFA session may
// log out is the effect's explicit selection, enforced by its revocation
// admission and the recorded factor fence.
func oauthLogoutOriginalSpec(source session.Session) (session.SessionSpec, error) {
	deny := session.ErrInvalidSessionCommand
	s, err := source.Bindings()
	if err != nil || s.Version == ^uint64(0) || s.Authentication.Kind != session.AuthenticationVerified {
		return session.SessionSpec{}, deny
	}
	proof := s.Authentication.Proof
	mfa := source.MFAAuthentication() != (session.MFAAuthentication{})
	purpose := auth.Purpose("session-issue")
	if mfa {
		purpose = session.OAuthMFAPrimaryPurpose
	}
	if proof.Method != "oauth" || proof.Purpose != purpose || proof.Assurance != auth.AssuranceSingleFactor {
		return session.SessionSpec{}, deny
	}
	if _, continued := source.CredentialContinuation(); continued {
		return session.SessionSpec{}, deny
	}
	if _, err := source.CSRFState().Bindings(); err != nil {
		return session.SessionSpec{}, deny
	}
	v, err := s.Authority.Bindings()
	if err != nil || v.Organization.Present || v.Passkey.Present || !v.Factor.Present {
		return session.SessionSpec{}, deny
	}
	return s, nil
}

// OAuthLogoutFields freezes the exact original identity/oauth session and its
// exclusive validity cutoff for an RP-Initiated Logout start. The native owner
// must obtain the cutoff from its original session admission; floor to
// microseconds, never round up. The fields grant no authentication, provider
// authority or lease renewal.
func OAuthLogoutFields(source session.Session, until time.Time) ([]identity.FeatureField, error) {
	s, err := oauthLogoutOriginalSpec(source)
	if err != nil || !sessionReadTime(until) || until.Nanosecond()%1000 != 0 || !until.After(s.LastActivityAt) {
		return nil, session.ErrInvalidSessionCommand
	}
	life, err := source.Lifetime(s.LastActivityAt)
	if err != nil || until.After(life.ExpiresAt) {
		return nil, session.ErrInvalidSessionCommand
	}
	fields, err := OriginalSessionFields(source)
	if err != nil {
		return nil, err
	}
	return append(fields, identity.FeatureField{Name: oauthLogoutFieldPrefix + "valid-until", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: until.UTC()}}), nil
}

// OAuthLogoutEffect owns only the local single-session revocation within the
// identity/oauth logout-start coordinator Work. It performs no provider IO
// and exposes no cookie, redirect or authority to write other sessions. The
// revocation commits whether or not the provider offers logout.
//
// NewOAuthLogoutEffect admits single-factor OAuth sessions only;
// NewOAuthLogoutEffectWithMFA also admits completed OAuth MFA sessions,
// guarded by the provider credential and the recorded factor.
type OAuthLogoutEffect struct {
	native Repository
}

// NewOAuthLogoutEffect selects the original identity/oauth session profile
// without IO. Apply OAuthLogoutMigrationSource before enabling the caller. The
// caller must authenticate the source, match its exact provider link and
// atomically retain the logout state and the session lifecycle work.
func NewOAuthLogoutEffect(c Config, profile IdentifierAdmissionConfig) (*OAuthLogoutEffect, error) {
	if !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute || !profile.valid() ||
		profile.AuthenticationMethod != "oauth" || profile.CredentialKind != identity.CredentialProvider || profile.CredentialOwner != "identity/oauth" {
		return nil, session.ErrInvalidSessionCommand
	}
	admission := SingleFactorSessionAdmissionConfig{OAuth: &profile}
	return &OAuthLogoutEffect{native: Repository{schema: pgx.Identifier{c.Schema}.Sanitize(), maximumDuration: c.MaximumDuration, revokeAdmission: &admission}}, nil
}

// NewOAuthLogoutEffectWithMFA also admits completed OAuth MFA sessions. Their
// revocation keeps the linked provider credential fence and replaces the
// known-empty factor check with the session's recorded factor (TOTP or OTP)
// at its original enrollment and authority generation. Install the OAuth MFA
// session record expansion first. Construction performs no IO.
func NewOAuthLogoutEffectWithMFA(c Config, profile IdentifierAdmissionConfig) (*OAuthLogoutEffect, error) {
	e, err := NewOAuthLogoutEffect(c, profile)
	if err != nil {
		return nil, err
	}
	e.native.revokeAdmission.OAuthMFA = true
	return e, nil
}

func oauthLogoutFieldsFromCommand(c identity.Command, b identity.CommandBinding) (session.Session, time.Time, error) {
	f, ok := c.Feature()
	deny := func() (session.Session, time.Time, error) {
		return session.Session{}, time.Time{}, session.ErrInvalidSessionCommand
	}
	if !ok || f.Operation != kernel.OAuthLogoutStartOperation() || f.Binding != b {
		return deny()
	}
	var original []identity.FeatureField
	var until time.Time
	for _, field := range f.Fields {
		switch {
		case strings.HasPrefix(field.Name, originalSessionPrefix):
			original = append(original, field)
		case field.Name == oauthLogoutFieldPrefix+"valid-until":
			if !until.IsZero() || field.Value.Kind != identity.FeatureTime {
				return deny()
			}
			until = field.Value.Time
		case strings.HasPrefix(field.Name, oauthLogoutFieldPrefix):
			return deny()
		}
	}
	source, err := OriginalSessionFromFields(b.TenantID, b.UserID, original)
	if err != nil {
		return deny()
	}
	if _, err := OAuthLogoutFields(source, until); err != nil {
		return deny()
	}
	return source, until, nil
}

func oauthLogoutScopeMatches(b identity.CommandBinding, f kernel.FeatureRegistration, l kernel.LifecyclePlan, source session.Session) bool {
	s, err := oauthLogoutOriginalSpec(source)
	op := kernel.OAuthLogoutStartOperation()
	return err == nil && f.Operation == op && f.Contributor == kernel.OAuthLogoutStartDescriptor() && b.ValidateFor(op) == nil &&
		b.ActorKind == authorization.SubjectUser && b.ActorID == identity.ActorID(s.UserID) &&
		b.TenantID == s.TenantID && b.UserID == s.UserID && b.RecordID == s.SessionID &&
		l.EventType == "session.revoked.v1" && l.EventIndex == 0 && l.BeforeVersion == s.Version && l.AfterVersion == s.Version+1
}

func oauthLogoutIntent(w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) (identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan, session.Session, time.Time, error) {
	b, f, l, err := w.FeatureScope(owner)
	source, until, recordErr := oauthLogoutFieldsFromCommand(c, b)
	if err != nil || recordErr != nil || !oauthLogoutScopeMatches(b, f, l, source) {
		return identity.CommandBinding{}, kernel.FeatureRegistration{}, kernel.LifecyclePlan{}, session.Session{}, time.Time{}, session.ErrInvalidSessionCommand
	}
	return b, f, l, source, until, nil
}

// Apply requires original Work command custody, the kernel's exact logout
// start scope, current authority and the original session's CSRF. Errors
// abort the sole coordinator transaction; a returned receipt is provisional
// until the command commits.
func (e *OAuthLogoutEffect) Apply(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command, token session.CSRFToken, key session.CSRFKey) (identity.FeatureReceipt, error) {
	if ctx == nil || e == nil || e.native.revokeAdmission == nil {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	if err := w.RequireFeatureCommand(ctx, owner, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	b, f, l, source, until, err := oauthLogoutIntent(w, owner, c)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := w.RequireOAuthLogoutStartScope(ctx, owner, b.TenantID, b.UserID, b.RecordID, l.BeforeVersion); err != nil {
		return identity.FeatureReceipt{}, err
	}
	bounded, stop := context.WithTimeout(ctx, e.native.maximumDuration)
	defer stop()
	if err := requireOriginalSessionWindow(bounded, w, source, until); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return e.native.applySingleSessionRevocationWithCSRF(bounded, w, owner, b, f, l, source, &revokeCSRFInput{token: token, key: key})
}

// Check fences the exact terminal record, unchanged family and original
// linked provider credential before commit. It never re-authenticates the
// revoked credential or resets the original validity deadline.
func (e *OAuthLogoutEffect) Check(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	if ctx == nil || e == nil || e.native.revokeAdmission == nil {
		return session.ErrInvalidSessionCommand
	}
	b, _, l, source, until, err := oauthLogoutIntent(w, owner, c)
	if err != nil {
		return err
	}
	bounded, stop := context.WithTimeout(ctx, e.native.maximumDuration)
	defer stop()
	if err := e.native.requireRevokeRecordAuthorityFor(bounded, w, owner, source, b); err != nil {
		return err
	}
	if err := e.native.requireCommittedSingleSessionRevocation(bounded, w, b, l, source); err != nil {
		return err
	}
	return requireOriginalSessionWindow(bounded, w, source, until)
}

// Recover votes from the retained original session journal. It never replays
// local revocation or decides the provider outcome. A missing or mismatched
// store fails closed.
func (e *OAuthLogoutEffect) Recover(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor, source session.Session) (kernel.RecoveryStatus, error) {
	if ctx == nil || e == nil || e.native.revokeAdmission == nil {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	b, f, l, err := w.FeatureScope(owner)
	if err != nil || !oauthLogoutScopeMatches(b, f, l, source) {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	bounded, stop := context.WithTimeout(ctx, e.native.maximumDuration)
	defer stop()
	id, _ := revocationEvidence(b, l)
	rows, err := w.Query(bounded, oidcEndSessionEvidenceSQL(e.native.schema), string(b.TenantID), id)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	return readOIDCEndSessionEvidence(rows, b, l, source)
}
