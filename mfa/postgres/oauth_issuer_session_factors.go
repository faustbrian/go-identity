package mfapostgres

import (
	"context"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// RequireOAuthIssuerSessionFactors fences the original confirmed TOTP, OTP or
// security-key enrollment and the account-wide factor generation of a
// completed password/MFA session inside the native OAuth issuer's authorize,
// consent-continuation, code-exchange, refresh-rotation and managed-client
// create, update, delete and secret-rotation Work. The session
// keeps its password primary; the factor it completed with must still be the
// same confirmed enrollment at the same generation, so disabling, replacing or
// resetting it ends every grant derived from that session.
//
// Recovery-code, passkey, organization and continued sessions deny, as do
// every other issuer operation and lifecycle, including revocation, which an
// old grant must reach without a live factor. The issuer must still fence the
// original directory, password credential, authorization policy and, where a
// browser is present, the original session and CSRF. Call in Apply and final
// checks and return every error to abort Work. Locks follow account, factor
// authority, then the factor and stay with the coordinator. No factor attempt,
// secret, generation, proof or freshness is created, consumed or renewed.
func RequireOAuthIssuerSessionFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session) error {
	if ctx == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	spec, factor, err := oauthIssuerSessionFactor(record)
	if err != nil {
		return err
	}
	b, f, life, err := w.FeatureScope(owner)
	if err != nil || !oauthIssuerFactorConsumer(b, f, life) || b.TenantID != spec.TenantID || b.UserID != spec.UserID ||
		b.AnonymousFlowID != "" || b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(spec.UserID) {
		return invalidAuthority()
	}
	return requireOAuthSessionFactor(ctx, w, b, spec, factor)
}

// RequireOAuthDeviceSessionFactors fences, inside the native OAuth issuer's
// device Work, the original confirmed TOTP, OTP or security-key enrollment and
// factor generation of the password/MFA session behind a device grant: when
// the session issues a device code, when it approves one, and when a poll
// issues the approved grant's tokens. Issuance and polling run as the client
// on the device's anonymous flow; the human comes from the frozen source
// session, never from the binding. Disabling, replacing or resetting the
// factor therefore ends issuance, approval and token issuance alike.
//
// Denial, cancellation, expiry and polls that issue nothing deny here, as do
// recovery-code, passkey, organization and continued sessions and every other
// operation; those transitions only reduce access and need no live factor.
// The issuer must still fence the source's directory, credential and
// authorization through the session owner's device derivations. Locks and
// errors follow RequireOAuthIssuerSessionFactors.
func RequireOAuthDeviceSessionFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session) error {
	if ctx == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	spec, factor, err := oauthIssuerSessionFactor(record)
	if err != nil {
		return err
	}
	b, f, life, err := w.FeatureScope(owner)
	if err != nil || !oauthDeviceFactorConsumer(b, f, life) || !oauthDeviceSessionBinding(b, f, spec) {
		return invalidAuthority()
	}
	return requireOAuthSessionFactor(ctx, w, b, spec, factor)
}

// oauthDeviceSessionBinding ties the device command to its source session:
// approval runs as that same human; issuance and polling run as a client on
// the device's own anonymous flow and name no user.
func oauthDeviceSessionBinding(b identity.CommandBinding, f kernel.FeatureRegistration, spec session.SessionSpec) bool {
	if b.TenantID != spec.TenantID {
		return false
	}
	if f.Operation.OperationID == "identity.oauth-server.device-approve" {
		return b.UserID == spec.UserID && b.AnonymousFlowID == "" && b.ActorKind == authorization.SubjectUser && b.ActorID == identity.ActorID(spec.UserID)
	}
	return b.UserID == "" && b.ActorKind == authorization.SubjectServiceAccount && b.ActorID != "" && b.AnonymousFlowID != "" && b.AnonymousFlowID == b.RecordID
}

func requireOAuthSessionFactor(ctx context.Context, w kernel.Work, b identity.CommandBinding, spec session.SessionSpec, factor session.MFAAuthenticationSpec) error {
	if _, err := identity.ParseCommandID(factor.FactorID); err != nil {
		return invalidAuthority()
	}
	switch factor.Method {
	case "totp":
		return requireTOTPSessionFactor(ctx, w, b, spec.UserID, factor.FactorID, TOTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion})
	case "otp":
		return requireOTPSessionFactor(ctx, w, b, spec.UserID, factor.FactorID, OTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion})
	case "security-key":
		return requireSecurityKeySessionFactor(ctx, w, b, spec.UserID, factor.FactorID, SecurityKeySessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion})
	default:
		return invalidAuthority()
	}
}

// oauthDeviceFactorConsumer admits only the device lifecycles that grant
// access: a new device code, its approval, and a poll that issues the
// approved grant's tokens. Each advances its record by exactly one version.
func oauthDeviceFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	if f.Contributor != (kernel.ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}) {
		return false
	}
	events := map[string]string{
		"identity.oauth-server.device-authorize": "oauth_device.created.v1",
		"identity.oauth-server.device-approve":   "grant.authorized.v1",
		"identity.oauth-server.device-token":     "grant.code_exchanged.v1",
	}
	event, ok := events[f.Operation.OperationID]
	operation := identity.FeatureOperation{Owner: "oauth-server/device", OperationID: f.Operation.OperationID, SchemaID: f.Operation.OperationID + ".native-device-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if f.Operation.OperationID != "identity.oauth-server.device-approve" {
		operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
	}
	if !ok || f.Operation != operation || b.ValidateFor(operation) != nil || b.RecordID == "" {
		return false
	}
	return life.EventType == event && life.EventIndex == 0 && life.BeforeVersion != ^uint64(0) && life.AfterVersion == life.BeforeVersion+1
}

// ReadOAuthIssuerSessionFactors reports, outside Work, whether the factor a
// completed password/MFA session finished with is still the same confirmed
// TOTP, OTP or security-key enrollment at the same account-wide generation.
// The issuer calls it when it introspects a token whose grant came from such
// a session, so a disabled, replaced or reset factor makes the token inactive.
// It reads one bounded primary statement per call and holds no lock; a token
// that must stay valid across a write uses RequireOAuthIssuerSessionFactors in
// Work instead. A changed or missing factor returns Forbidden; an outage or
// corrupt state returns a redacted Unavailable. Nothing is created or renewed.
func ReadOAuthIssuerSessionFactors(ctx context.Context, pool *database.Pool, record session.Session, maximum time.Duration) error {
	if ctx == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	spec, factor, err := oauthIssuerSessionFactor(record)
	if err != nil {
		return err
	}
	var enrollment, authority uint64
	switch factor.Method {
	case "totp":
		reader, err := NewTOTPSessionFactorReader(pool, maximum)
		if err != nil {
			return err
		}
		state, err := reader.Read(ctx, spec.TenantID, spec.UserID, factor.FactorID)
		if err != nil {
			return err
		}
		enrollment, authority = state.EnrollmentVersion, state.AuthorityVersion
	case "otp":
		reader, err := NewOTPSessionFactorReader(pool, maximum)
		if err != nil {
			return err
		}
		state, err := reader.Read(ctx, spec.TenantID, spec.UserID, factor.FactorID)
		if err != nil {
			return err
		}
		enrollment, authority = state.EnrollmentVersion, state.AuthorityVersion
	case "security-key":
		reader, err := NewSecurityKeySessionFactorReader(pool, maximum)
		if err != nil {
			return err
		}
		state, err := reader.Read(ctx, spec.TenantID, spec.UserID, factor.FactorID)
		if err != nil {
			return err
		}
		enrollment, authority = state.EnrollmentVersion, state.AuthorityVersion
	default:
		return invalidAuthority()
	}
	if enrollment != factor.EnrollmentVersion || authority != factor.FactorAuthorityVersion {
		return identity.ForbiddenError{}
	}
	return nil
}

func oauthIssuerSessionFactor(record session.Session) (session.SessionSpec, session.MFAAuthenticationSpec, error) {
	deny := func() (session.SessionSpec, session.MFAAuthenticationSpec, error) {
		return session.SessionSpec{}, session.MFAAuthenticationSpec{}, invalidAuthority()
	}
	spec, err := record.Bindings()
	factor, factorErr := record.MFAAuthentication().Bindings()
	if err != nil || factorErr != nil || spec.Authentication.Kind != session.AuthenticationVerified ||
		spec.Authentication.Proof.Method != "password" || spec.Authentication.Proof.Assurance != auth.AssuranceSingleFactor ||
		spec.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose ||
		string(factor.PrimaryCommandID) != string(spec.Authentication.Proof.ID) ||
		factor.EnrollmentVersion == 0 || factor.FactorAuthorityVersion == 0 {
		return deny()
	}
	if _, continued := record.CredentialContinuation(); continued {
		return deny()
	}
	vector, err := spec.Authority.Bindings()
	key, keyErr := FactorAuthorityKey(spec.TenantID, spec.UserID)
	if err != nil || keyErr != nil || vector.Organization.Present || vector.Passkey.Present || !vector.Factor.Present ||
		vector.Factor.Binding.ScopeKey != key || vector.Factor.Binding.Version != factor.FactorAuthorityVersion {
		return deny()
	}
	return spec, factor, nil
}

// oauthIssuerFactorConsumer admits only the issuer's grant-issuing lifecycles
// (a new interaction or its approval at authorize, an approval at consent
// continuation, and code exchange or refresh rotation at the token endpoint)
// and its managed-client registration, update, deletion and secret
// rotation. Each advances its grant or client by exactly one version.
func oauthIssuerFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	if f.Contributor != (kernel.ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}) {
		return false
	}
	events := map[string][]string{
		"identity.oauth-server.authorize": {"grant.created.v1", "grant.authorized.v1", "grant.scope_changed.v1"},
		"identity.oauth-server.continue":  {"grant.authorized.v1", "grant.scope_changed.v1"},
		// Code exchange, refresh rotation and delegated human-code exchange,
		// which issues a child access token from the session's grant.
		"identity.oauth-server.token": {"grant.code_exchanged.v1", "grant.refresh_rotated.v1", "oauth_access.exchanged.v1"},
		// Managed client registration and its changes from the owner's
		// browser session; each advances the client by one version.
		"identity.oauth-server.client-create":        {"oauth_client.created.v1"},
		"identity.oauth-server.client-update":        {"oauth_client.configuration_changed.v1"},
		"identity.oauth-server.client-delete":        {"oauth_client.revoked.v1"},
		"identity.oauth-server.client-rotate-secret": {"oauth_client.secret_rotated.v1"},
	}
	allowed, ok := events[f.Operation.OperationID]
	operation := identity.FeatureOperation{Owner: "oauth-server", OperationID: f.Operation.OperationID, SchemaID: f.Operation.OperationID + ".public-password-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if !ok || f.Operation != operation || b.ValidateFor(operation) != nil || b.RecordID == "" {
		return false
	}
	if life.EventIndex != 0 || life.BeforeVersion == ^uint64(0) || life.AfterVersion != life.BeforeVersion+1 {
		return false
	}
	for _, event := range allowed {
		if life.EventType == event {
			return true
		}
	}
	return false
}
