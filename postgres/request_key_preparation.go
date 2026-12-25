package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// RequestKeyPreparationContributor is an optional exact registered native
// feature owner. PrepareRequestKey performs bounded reads and authenticated
// encryption of original code-free input outside SQL. It must not assess risk,
// charge counters, generate OTPs, deliver messages or mutate domain state.
// Concurrent missing-key callers may prepare discarded candidates. Only the
// acknowledged immutable mapping winner may proceed to the existing journal.
// The ciphertext must bind every PreparationBinding field and the owner's
// immutable configuration. Include configuration identity in RequestIntent.
// Never retain raw bearer/code/key material. Methods must support concurrency.
type RequestKeyPreparationContributor interface {
	FeatureExecutionContributor
	PrepareRequestKey(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error)
}

// PhonePasswordResetRequestKeyPreparationContributor is the opt-in exact native
// phone request owner. Its callback performs the same authenticated code-free
// preparation as PrepareRequestKey and returns the original recipient from that
// very invocation, after native authentication. Empty or invalid recipients
// fail without retaining new preparation; legacy unknown replays remain unknown.
// Never derive this result from the initiating actor or unauthenticated wire.
// The coordinator stores the subject with the winning ciphertext and command
// mapping; it does not invoke a separate lookup or callback for provenance.
// This does not retire legacy input or prove consumer/family cleanup.
type PhonePasswordResetRequestKeyPreparationContributor interface {
	RequestKeyPreparationContributor
	PreparePhonePasswordResetRequestKey(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, identity.UserID, error)
}

// PhonePasswordResetRequestKeySuppressionContributor is the native phone
// request owner a PhonePasswordResetRequestSuppression composition requires.
// Its callback is the same single authenticated preparation and reports either
// the original recipient or, for an absent, unverified or ineligible account,
// a suppressed request. It decides suppression from the account itself, never
// from the initiating actor or unauthenticated wire; a registered recipient
// must always be reported as its subject.
type PhonePasswordResetRequestKeySuppressionContributor interface {
	PhonePasswordResetRequestKeyPreparationContributor
	PreparePhonePasswordResetRequestKeyOutcome(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, PhonePasswordResetRequestPreparationOutcome, error)
}

// PhonePasswordResetRequestPreparationOutcome is exactly one of a valid
// recipient Subject or Suppressed with an empty Subject. Anything else fails
// without retaining a mapping.
type PhonePasswordResetRequestPreparationOutcome struct {
	Subject    identity.UserID
	Suppressed bool
}

func (o PhonePasswordResetRequestPreparationOutcome) valid() bool {
	if o.Suppressed {
		return o.Subject == ""
	}
	return queryScopeText(string(o.Subject))
}

type requestKeyPreparer interface {
	PrepareRequestKey(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error)
}

// RequestKeyPreparationBinding is original input provenance, not execution or
// current authority. Authenticate the complete scalar binding as envelope AAD.
// Namespace, scope, feature and policy are trusted composition; admission and
// intent digest are coordinator-derived. No raw initiating key is included.
// Copies are immutable by convention and safe for concurrent reads.
type RequestKeyPreparationBinding struct {
	Namespace     string
	Scope         RequestKeyScope
	Admission     RequestKeyAdmission
	Feature       FeatureRegistration
	PolicyVersion uint64
	IntentDigest  [32]byte
}

// Format hides correlation and intent provenance from diagnostics.
func (RequestKeyPreparationBinding) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.RequestKeyPreparationBinding(redacted)"))
}

// MarshalJSON rejects serialization outside the native authenticated codec.
func (RequestKeyPreparationBinding) MarshalJSON() ([]byte, error) { return nil, invalidRequestKey() }

// LogValue redacts original request provenance.
func (RequestKeyPreparationBinding) LogValue() slog.Value {
	return slog.StringValue("postgres.RequestKeyPreparationBinding(redacted)")
}

type requestKeyPreparation struct {
	owner                                        requestKeyPreparer
	feature                                      FeatureRegistration
	identity                                     [32]byte
	candidate                                    RequestKeyAdmission
	ciphertext, storedIdentity, storedCiphertext []byte
	binding                                      RequestKeyPreparationBinding
	canonicalLookup                              *[32]byte
	canonicalAlias                               *[32]byte
	scimProvenance                               *SCIMStandalonePatchPreparationProvenance
	phoneProvenance                              bool
	phoneSubject                                 identity.UserID
	phoneSuppressed                              bool
	// hooked marks the ResolvePreparedRequestKey entry point, the only one
	// selected operation hooks admit.
	hooked bool
}

// ResolvePreparedRequestKey retains original native code-free ciphertext in
// the existing immutable request-key mapping, atomically with its command ID.
// Install RequestKeyPreparationMigrationSource after RequestKeyMigrationSource.
// Existing rows are never backfilled or enrolled; missing/incompatible custody
// conflicts. Matching retries recover original ciphertext before native reads,
// counters or code generation; changed initiating intent returns no custody.
// Only the exact registered native feature may prepare input for its route.
// Preparation is outside SQL and may run more than once under races, but replay
// never invokes it. Returned bytes are owned, bounded to 1 MiB and must be
// authenticated by the native codec. Neither ciphertext nor binding proves
// current authority or grants journal execution. Unknown commit returns no
// binding/bytes; retry the same key/intent. Earlier deadlines win, callbacks and
// diagnostics are redacted, and the pool remains caller-owned.
func (c *Coordinator) ResolvePreparedRequestKey(ctx context.Context, scope RequestKeyScope, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext, feature FeatureRegistration, owner RequestKeyPreparationContributor) (RequestKeyPreparationBinding, []byte, error) {
	return c.resolvePreparedRequestKey(ctx, scope, key, intent, caller, feature, owner, nil)
}

func (c *Coordinator) resolvePreparedRequestKey(ctx context.Context, scope RequestKeyScope, key identity.IdempotencyKey, intent identity.RequestIntent, caller authorization.DecisionContext, feature FeatureRegistration, owner RequestKeyPreparationContributor, scimProvenance *SCIMStandalonePatchPreparationProvenance) (RequestKeyPreparationBinding, []byte, error) {
	if err := c.validateRequestPreparation(scope, feature, owner); err != nil {
		return RequestKeyPreparationBinding{}, nil, err
	}
	p := &requestKeyPreparation{owner: owner, feature: feature, identity: requestPreparationIdentity(feature), scimProvenance: scimProvenance, hooked: scimProvenance == nil}
	p.phoneProvenance = c.requestKeys != nil && c.requestKeys.PhonePasswordResetRequestPreparationProvenance && scope.RouteID == phoneResetRequestOutputPurpose
	_, err := c.resolveRequestKey(ctx, scope, key, intent, caller, p)
	clear(p.ciphertext)
	if err != nil {
		return RequestKeyPreparationBinding{}, nil, err
	}
	return p.binding, bytes.Clone(p.storedCiphertext), nil
}

func (c *Coordinator) validateRequestPreparation(scope RequestKeyScope, feature FeatureRegistration, owner RequestKeyPreparationContributor) error {
	if c == nil || c.registry == nil || scope.RouteID != feature.Operation.OperationID {
		return invalidRequestKey()
	}
	if c.canonicalSCIMBulk || scope.RouteID == scimBulkRequestRoute {
		if !c.acceptsRequestKeyScope(scope, true) || feature.Operation != scimBulkFeatureOperation() || feature.Contributor != scimUserCreationDescriptor() {
			return invalidRequestKey()
		}
	}
	if scope.Method == "GET" {
		operation := SSOSAMLSigninStartOperation()
		descriptor, _ := ssoEnterpriseStartProfile(operation)
		if feature.Operation != operation || feature.Contributor != descriptor {
			return invalidRequestKey()
		}
	}
	entry, err := c.registry.selectFeatureOperation(feature)
	if err != nil || !sameParticipant(entry.contributor, owner) {
		return invalidRequestKey()
	}
	if c.requestKeys != nil && c.requestKeys.PhonePasswordResetRequestPreparationProvenance && scope.RouteID == phoneResetRequestOutputPurpose {
		_, native := owner.(PhonePasswordResetRequestKeyPreparationContributor)
		if !native || scope.Method != "POST" || feature != phoneResetRequestInputRegistration {
			return invalidRequestKey()
		}
		if _, suppressible := owner.(PhonePasswordResetRequestKeySuppressionContributor); c.requestKeys.PhonePasswordResetRequestSuppression && !suppressible {
			return invalidRequestKey()
		}
	}
	return nil
}

func (c *Coordinator) requestPreparationBinding(scope RequestKeyScope, admission RequestKeyAdmission, feature FeatureRegistration, digest [32]byte) RequestKeyPreparationBinding {
	return RequestKeyPreparationBinding{Namespace: c.requestKeys.Namespace, Scope: scope, Admission: admission, Feature: feature, PolicyVersion: c.requestKeys.Policy.PolicyVersion, IntentDigest: digest}
}

func requestPreparationIdentity(f FeatureRegistration) [32]byte {
	fields := map[string][]byte{
		"profile": cborText("identity-request-preparation-v1"),
		"owner":   cborText(f.Contributor.Owner), "contract": cborText(f.Contributor.ContractID), "contract_version": cborUint(uint64(f.Contributor.Version)),
		"feature_owner": cborText(f.Operation.Owner), "operation": cborText(f.Operation.OperationID), "schema": cborText(f.Operation.SchemaID), "schema_version": cborUint(uint64(f.Operation.SchemaVersion)),
		"record": cborUint(uint64(f.Operation.RecordRequirement)), "subject": cborUint(uint64(f.Operation.SubjectRequirement)),
	}
	if f.Operation.VersionPolicy != identity.FeatureVersionSequential {
		fields["version_policy"] = cborUint(uint64(f.Operation.VersionPolicy))
	}
	wire := cborMap(fields)
	return sha256.Sum256(wire)
}

func generateRequestPreparation(ctx context.Context, p requestKeyPreparer, b RequestKeyPreparationBinding, intent identity.RequestIntent) (wire []byte, err error) {
	defer func() {
		if recover() != nil {
			wire, err = nil, identity.UnavailableError{}
		}
	}()
	if ctx == nil {
		return nil, invalidRequestKey()
	}
	if ctx.Err() != nil {
		return nil, readFailure(ctx, ctx.Err())
	}
	out, e := p.PrepareRequestKey(ctx, b, intent)
	if ctx.Err() != nil {
		return nil, readFailure(ctx, ctx.Err())
	}
	// Only the registered OAuth update/delete owner may return this closed
	// denial. Wrapped dependency errors or contradictory output stay redacted.
	//glippy:ignore error-type-assertion -- only the owner's unwrapped denial may pass; wrapped errors stay redacted.
	if _, denied := e.(identity.ForbiddenError); denied && len(out) == 0 && oauthManagedClientPreparationDenial(b) {
		return nil, identity.ForbiddenError{}
	}
	// The password-change and first-password owners pass only their dedicated
	// proof denial; a ForbiddenError from any helper stays redacted like any failure.
	//glippy:ignore error-type-assertion -- only the owner's unwrapped proof denial may pass; wrapped errors stay redacted.
	if _, denied := e.(identity.ProofDeniedError); denied && len(out) == 0 && (passwordChangePreparationDenial(b) || firstPasswordPreparationDenial(b) || emailManagementPreparationDenial(b) || phonePreparationDenial(b) || usernamePreparationDenial(b) || oauthLinkStartPreparationDenial(b) || anonymousUpgradePreparationDenial(b) || mfaFactorPreparationDenial(b) || oauthReauthenticationStartPreparationDenial(b) || oauthSigninStartPreparationDenial(b) || oauthAccessTokenPreparationDenial(b) || mfaOTPStepUpSendPreparationDenial(b) || mfaEnrollmentPreparationDenial(b) || mfaSecurityKeyOptionsPreparationDenial(b) || mfaOTPEnrollmentSendPreparationDenial(b) || anonymousDeletionPreparationDenial(b) || oneTapLinkStartPreparationDenial(b) || otpSessionSendPreparationDenial(b)) {
		return nil, identity.ProofDeniedError{}
	}
	if e != nil || len(out) == 0 || len(out) > maximumPreparationCiphertext {
		return nil, identity.UnavailableError{}
	}
	return bytes.Clone(out), nil
}

func oauthManagedClientPreparationDenial(b RequestKeyPreparationBinding) bool {
	if b.Scope.Method != "POST" || b.Scope.ActorKind != authorization.SubjectUser {
		return false
	}
	operation := b.Scope.RouteID
	switch operation {
	case "identity.oauth-server.client-update", "identity.oauth-server.client-delete":
	default:
		return false
	}
	return b.Feature == (FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1},
		Operation: identity.FeatureOperation{
			Owner: "oauth-server", OperationID: operation, SchemaID: operation + ".public-password-v1",
			SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		},
	})
}

// passwordChangePreparationDenial selects only the native password-change
// owner, whose preparation returns ProofDeniedError for genuine mismatches.
func passwordChangePreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == "identity.password.change" && b.Feature == (FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.change", SchemaID: "password-change", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	})
}

// firstPasswordPreparationDenial selects only the native keyed first-password
// owners, email-OTP and OAuth-source, whose preparation returns
// ProofDeniedError for a genuine mismatch or an explicit policy Deny.
func firstPasswordPreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == "identity.password.set" && (b.Feature == FirstPasswordRegistration() || b.Feature == OAuthFirstPasswordRegistration())
}

// emailManagementPreparationDenial selects only the native keyed email add,
// change-request, verification-resend and address-removal owners, whose
// preparation returns ProofDeniedError for a genuine proof, CSRF or actor
// mismatch, a stale proof (minted against an older identifier authority) or
// an explicit policy Deny. Current-address change stays redacted.
func emailManagementPreparationDenial(b RequestKeyPreparationBinding) bool {
	if b.Scope.Method != "POST" || b.Scope.ActorKind != authorization.SubjectUser || b.Scope.RouteID != b.Feature.Operation.OperationID ||
		b.Feature.Contributor != (ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}) {
		return false
	}
	for _, op := range [...]identity.FeatureOperation{
		{Owner: "identity/email", OperationID: "identity.email.verification-send", SchemaID: "identity.email.verification-send.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		{Owner: "identity/email", OperationID: "identity.email.change-request", SchemaID: "identity.email.change-request.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		{Owner: "identity/email", OperationID: "identity.email.verification-send", SchemaID: "identity.email.verification-send.resend-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		{Owner: "identity/email", OperationID: "identity.email.address-remove", SchemaID: "identity.email.address-remove.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	} {
		if b.Feature.Operation == op {
			return true
		}
	}
	return false
}

// phonePreparationDenial selects only the native keyed phone-change send and
// update, phone enrollment and phone removal owners, whose preparation
// returns ProofDeniedError for a genuine proof, CSRF, actor or session
// mismatch, a stale proof (minted against an older identifier authority) or
// an explicit policy Deny.
func phonePreparationDenial(b RequestKeyPreparationBinding) bool {
	if b.Scope.Method != "POST" || b.Scope.ActorKind != authorization.SubjectUser || b.Scope.RouteID != b.Feature.Operation.OperationID ||
		b.Feature.Contributor != (ContributorDescriptor{Owner: "identity/phone/postgres", ContractID: "identity.phone", Version: 1}) {
		return false
	}
	for _, op := range [...]identity.FeatureOperation{
		{Owner: "identity/phone", OperationID: "identity.phone.send-verification", SchemaID: "identity.phone.send-verification.change.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		{Owner: "identity/phone", OperationID: "identity.phone.update", SchemaID: "identity.phone.update.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		{Owner: "identity/phone", OperationID: "identity.phone.send-verification", SchemaID: "identity.phone.send-verification.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		{Owner: "identity/phone", OperationID: "identity.phone.remove", SchemaID: "identity.phone.remove.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	} {
		if b.Feature.Operation == op {
			return true
		}
	}
	return false
}

// usernamePreparationDenial selects only the native keyed username rename
// owner, whose preparation returns ProofDeniedError for a genuine proof, CSRF
// or actor mismatch, a stale proof (minted against an older identifier
// authority) or an explicit policy Deny.
func usernamePreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == "identity.username.update" && b.Feature == FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/username/postgres", ContractID: "identity.username", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/username", OperationID: "identity.username.update", SchemaID: "identity.username.update.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
}

// This per-invocation adapter reuses the established callback bounds, panic and
// cancellation handling without introducing a second native preparation call.
type phonePasswordResetRequestPreparer struct {
	owner       PhonePasswordResetRequestKeyPreparationContributor
	suppression bool
	outcome     PhonePasswordResetRequestPreparationOutcome
}

func (p *phonePasswordResetRequestPreparer) PrepareRequestKey(ctx context.Context, b RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	if p.suppression {
		owner, ok := p.owner.(PhonePasswordResetRequestKeySuppressionContributor)
		if !ok {
			return nil, identity.UnavailableError{}
		}
		wire, outcome, err := owner.PreparePhonePasswordResetRequestKeyOutcome(ctx, b, intent)
		if err != nil || !outcome.valid() {
			return nil, identity.UnavailableError{}
		}
		p.outcome = outcome
		return wire, nil
	}
	wire, subject, err := p.owner.PreparePhonePasswordResetRequestKey(ctx, b, intent)
	if err != nil || !queryScopeText(string(subject)) {
		return nil, identity.UnavailableError{}
	}
	p.outcome = PhonePasswordResetRequestPreparationOutcome{Subject: subject}
	return wire, nil
}

// generatePhonePasswordResetRequestPreparation runs the single native
// preparation. With suppression selected the owner may report a suppressed
// request instead of a subject.
func generatePhonePasswordResetRequestPreparation(ctx context.Context, owner PhonePasswordResetRequestKeyPreparationContributor, b RequestKeyPreparationBinding, intent identity.RequestIntent, suppression bool) ([]byte, identity.UserID, bool, error) {
	preparer := &phonePasswordResetRequestPreparer{owner: owner, suppression: suppression}
	wire, err := generateRequestPreparation(ctx, preparer, b, intent)
	if err != nil {
		return nil, "", false, err
	}
	return wire, preparer.outcome.Subject, preparer.outcome.Suppressed, nil
}

// otpSessionSendPreparationDenial admits only the exact native OTP send for an
// authenticated session, whose preparation returns ProofDeniedError for an
// expired flow or a stale or expired session.
func otpSessionSendPreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == "identity.otp.send" && b.Feature == FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/otp/postgres", ContractID: "identity.otp.store", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser},
	}
}

// oauthLinkStartPreparationDenial admits only the exact native OAuth account
// link start owner, whose preparation returns ProofDeniedError for a genuine
// session, CSRF or actor mismatch, an unauthenticated or invalid session, a
// stale primary authentication, enrolled or unknown MFA or an explicit policy
// Deny.
func oauthLinkStartPreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == "identity.account.link-start" && b.Feature == FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.rp-initiation", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/oauth", OperationID: "identity.account.link-start", SchemaID: "identity.account.link-start.rp-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
}

// oauthAccessTokenPreparationDenial admits only the exact native provider
// access-token owner, whose preparation returns ProofDeniedError when its
// already admitted session has expired or become invalid before preparation
// or the account holds no stored provider grant.
func oauthAccessTokenPreparationDenial(b RequestKeyPreparationBinding) bool {
	f := OAuthAccountAccessTokenRegistration()
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == f.Operation.OperationID && b.Feature == f
}

// anonymousUpgradePreparationDenial admits only the exact native anonymous
// upgrade preparation owner, whose preparation returns ProofDeniedError for a
// genuine guest or target possession, CSRF, proof or actor mismatch or an
// explicit policy Deny.
func anonymousUpgradePreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == "identity.anonymous.upgrade" && b.Feature == FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/anonymous/postgres", ContractID: "identity.anonymous", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/anonymous", OperationID: "identity.anonymous.upgrade", SchemaID: "identity.anonymous.upgrade.prepare.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted},
	}
}

// mfaFactorPreparationDenial admits only the exact native MFA factor update
// and disable owner, whose preparation returns ProofDeniedError for a signed
// factor proof that is absent, invalid, expired, too old or bound to another
// session or factor, for primary authentication older than the owner's
// PrimaryMaximumAge and for a synchronizer that does not match the original
// session.
func mfaFactorPreparationDenial(b RequestKeyPreparationBinding) bool {
	if b.Scope.Method != "POST" || b.Scope.ActorKind != authorization.SubjectUser || b.Feature.Contributor != (ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return false
	}
	switch b.Feature.Operation {
	case identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.factor-update", SchemaID: "mfa-factor-update", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}:
		return b.Scope.RouteID == "identity.mfa.factor-update"
	case identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.disable", SchemaID: "mfa-disable", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}:
		return b.Scope.RouteID == "identity.mfa.disable"
	}
	return false
}

// oauthReauthenticationStartPreparationDenial admits only the exact native
// OAuth reauthentication start owner, whose preparation returns
// ProofDeniedError for a genuine session, CSRF, actor or provider-account
// mismatch or an explicit policy Deny.
func oauthReauthenticationStartPreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == oauthRPReauthenticationStartID && b.Feature == FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.rp-initiation", Version: 1},
		Operation:   OAuthRPReauthenticationStartOperation(),
	}
}

// oauthSigninStartPreparationDenial admits only the exact native OAuth sign-in
// start owner, whose preparation returns ProofDeniedError for an explicit
// policy Deny. Browser custody is checked before preparation.
func oauthSigninStartPreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectServiceAccount && b.Scope.RouteID == "identity.oauth.signin-start" && b.Feature == FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.rp-initiation", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/oauth", OperationID: "identity.oauth.signin-start", SchemaID: "identity.oauth.signin-start.rp-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow},
	}
}

// mfaOTPStepUpSendPreparationDenial admits only the exact native MFA OTP
// step-up send owner, whose preparation returns ProofDeniedError for a
// synchronizer that does not match the original session or for an original
// session that has expired at the database clock.
func mfaOTPStepUpSendPreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == "identity.mfa.otp-send" && b.Feature == FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.otp-send", SchemaID: "mfa-otp-step-up-send", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
}

// mfaEnrollmentPreparationDenial admits only the exact native MFA enrollment
// owner, whose preparation returns ProofDeniedError for a session of another
// user, a rejected, absent or mismatched signed reauthentication proof or an
// explicit policy Deny.
func mfaEnrollmentPreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == "identity.mfa.enable" && b.Feature == FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.enable", SchemaID: "mfa-enable", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
}

// mfaSecurityKeyOptionsPreparationDenial admits only the exact native MFA
// security-key registration options owner, whose preparation returns
// ProofDeniedError for a primary session of another tenant or user.
func mfaSecurityKeyOptionsPreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == "identity.mfa.security-key-register-options" && b.Feature == FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-register-options", SchemaID: "mfa-security-key-register-options", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
}

// mfaOTPEnrollmentSendPreparationDenial admits only the exact native MFA OTP
// enrollment send owner, whose preparation returns ProofDeniedError for a
// synchronizer that does not match the original enrollment session.
func mfaOTPEnrollmentSendPreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == "identity.mfa.otp-send" && b.Feature == FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.otp-send", SchemaID: "mfa-otp-send", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
}

// anonymousDeletionPreparationDenial admits only the exact native anonymous
// self-deletion owner, whose preparation returns ProofDeniedError for a guest
// possession, CSRF or actor mismatch or an explicit policy Deny.
func anonymousDeletionPreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == "identity.anonymous.delete" && b.Feature == FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/anonymous/postgres", ContractID: "identity.anonymous", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/anonymous", OperationID: "identity.anonymous.delete", SchemaID: "identity.anonymous.delete.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
}

// oneTapLinkStartPreparationDenial admits only the exact native signed-in One
// Tap link start owner, whose preparation returns ProofDeniedError when the
// signed-in user lacks known-empty MFA authority. The anonymous One Tap start
// stays redacted.
func oneTapLinkStartPreparationDenial(b RequestKeyPreparationBinding) bool {
	return b.Scope.Method == "POST" && b.Scope.ActorKind == authorization.SubjectUser && b.Scope.RouteID == oneTapStartPurpose &&
		b.Feature == FeatureRegistration{Contributor: oneTapStartDescriptor(), Operation: OneTapLinkStartOperation()}
}
