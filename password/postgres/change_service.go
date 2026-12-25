package passwordpostgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"slices"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
)

// PasswordChangeConfig selects signed-original verification, maximum proof age,
// HIBP screening and the existing native protected counter owner. Audience must
// match an explicitly allowlisted password verification target on Source.
// MaximumAge is positive and at most 15 minutes. Screening uses Source's exact
// primitive and trusted clock. History is disabled; current-password reuse is
// always denied. SessionDisposition is the trusted startup minimum for the
// request-selected disposition: a weaker request is denied, never upgraded.
// MaximumSessions is the frozen whole-set cap. Zero selects a revoke-all minimum
// and a cap of 100000, preserving strict invalidation by default. Explicit
// preservation supports the source's single-factor password profile.
type PasswordChangeConfig struct {
	// PolicyID is trusted original-command/audit attribution. Empty retains
	// the existing identity-password profile; it is never request-selectable.
	PolicyID           string
	Audience           string
	MaximumAge         time.Duration
	Screening          password.HashPreparationConfig
	Counters           *riskpg.Repository
	SessionDisposition sessionpg.PasswordChangeSessionDisposition
	MaximumSessions    uint32
	// CollectChange optionally replaces Screening.Collect with original native
	// command/proof attribution. Missing selection retains the existing API.
	CollectChange PasswordChangeScreeningCollector
}

// PasswordChangeScreeningCollector borrows the exact candidate only after
// native source-session and signed-original proof validation. Binding and proof
// retain the actual protected command and issued verification, not replacement
// event/attempt IDs. Return bound HIBP facts or deny; unknown required audit
// delivery must retain original records through the existing audit owner.
// Dependencies honor bounded contexts, are concurrency-safe and retain no
// candidate. Native replay/recovery does not invoke this callback again.
type PasswordChangeScreeningCollector = func(context.Context, identity.CommandBinding, auth.ReauthenticationProof, risk.Context, primitive.Secret) ([]risk.Signal, error)

// PasswordChangeRequest borrows the original bearer, issued password-specific
// proof and new raw-byte secret. Caller and Network have trusted transport
// provenance. SessionDisposition is the caller's explicit selection, bounded
// below by the configured minimum and frozen into the original command. No
// request-selected user, session version, clock or assurance is accepted.
// Destroy Password after Change returns; it is not retained.
type PasswordChangeRequest struct {
	TenantID           identity.TenantID
	Session            bearerauth.BearerCredential
	Proof              auth.ReauthenticationProof
	Password           primitive.Secret
	Caller             authorization.DecisionContext
	Network            string
	SessionDisposition sessionpg.PasswordChangeSessionDisposition
}

// PasswordChangeResult reports the original journal outcome, never hash/proof
// material. A nonzero credential successor and AuthorityInvalidated are exposed
// only after known commit. AuthorityInvalidated refers to the predecessor
// credential authority; eligible sessions may continue against its successor.
// AuthorityVersion is the committed successor credential-authority version and
// SessionDisposition the original command's applied session selection; both
// are read from the committed command, not current state, and are zero unless
// the commit is known and error-free.
// Unknown is not permission to resubmit a password;
// use Recover with the original command's exact non-secret scope.
type PasswordChangeResult struct {
	CommandID            identity.CommandID
	Outcome              identity.CommitOutcome
	CredentialVersion    uint64
	AuthorityInvalidated bool
	AuthorityVersion     uint64
	SessionDisposition   sessionpg.PasswordChangeSessionDisposition
}

func (r *PasswordChangeResult) clearCommitted() {
	r.CredentialVersion, r.AuthorityInvalidated, r.AuthorityVersion, r.SessionDisposition = 0, false, 0, 0
}

// PasswordChangeService composes native password change over an immutable
// reauthentication source. It borrows its primary pool and owns no goroutines,
// retry loop or private transaction. Calls are concurrent-safe under configured
// dependencies. Install password migration4, native counter migrations and the
// session CSRF/OTP/credential-continuation/password-change histories first.
type PasswordChangeService struct {
	source    *ReauthenticationService
	c         PasswordChangeConfig
	validator *auth.AuthorityAuthenticator
	sessions  *sessionpg.PasswordChangeEffect
}

// NewPasswordChangeService validates trusted composition without IO or crypto.
// Its source must already own a valid password-only native configuration. The
// upstream validator remains the sole signed-proof validation engine. Neither
// structural proof validation nor this constructor grants mutation authority.
func NewPasswordChangeService(source *ReauthenticationService, c PasswordChangeConfig) (*PasswordChangeService, error) {
	if source == nil || !source.repository.configuredWriter() || source.sessions == nil || c.Counters == nil || c.MaximumAge <= 0 || c.MaximumAge > 15*time.Minute || !reauthenticationText(c.Audience, 256) || c.Screening.Primitive != source.c.Verifier.Primitive {
		return nil, password.ErrPasswordWork
	}
	if c.PolicyID == "" {
		c.PolicyID = "identity-password"
	}
	if !reauthenticationText(c.PolicyID, 128) {
		return nil, password.ErrPasswordWork
	}
	if c.CollectChange != nil {
		// Constructor validation must not invoke an attributed callback without
		// the original checked command. Actual calls use collectChange below.
		c.Screening.Collect = func(context.Context, risk.Context, primitive.Secret) ([]risk.Signal, error) {
			return nil, password.ErrPasswordWork
		}
	}
	target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: "identity.password.change", Audience: c.Audience}
	if !slices.Contains(source.c.Targets, target) {
		return nil, password.ErrPasswordWork
	}
	c, err := passwordChangeSessionPolicy(c)
	if err != nil {
		return nil, err
	}
	sessions, err := sessionpg.NewPasswordChangeEffect(source.c.Session, source.c.Profile)
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	c.Screening.Now = source.c.Verifier.Now
	if _, err := password.NewHashPreparer(c.Screening); err != nil {
		return nil, password.ErrPasswordWork
	}
	var keys []auth.AuthorityKey
	for id, key := range source.c.VerificationKeys {
		keys = append(keys, auth.AuthorityKey{ID: id, PublicKey: key})
	}
	validator, err := auth.NewAuthorityAuthenticator(auth.AuthorityConfig{Issuer: source.c.Issuer, Environment: source.c.Environment, Audience: c.Audience, Algorithm: "EdDSA", Profile: "shared-issuer-v1", AccessKeys: keys, EvidenceKeys: keys, Source: passwordProofSource{source.repository}, Clock: passwordProofClock{source.c.Verifier.Now}, ReadTimeout: min(source.c.Repository.MaximumDuration, 5*time.Second), ClockUncertainty: time.Millisecond, MaximumDelegationDepth: 1})
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	return &PasswordChangeService{source: source, c: c, validator: validator, sessions: sessions}, nil
}

func passwordChangeSessionPolicy(c PasswordChangeConfig) (PasswordChangeConfig, error) {
	if c.SessionDisposition == 0 {
		c.SessionDisposition = sessionpg.PasswordChangeRevokeAllSessions
	}
	if c.MaximumSessions == 0 {
		c.MaximumSessions = 100000
	}
	if c.SessionDisposition < sessionpg.PasswordChangePreserveSessions || c.SessionDisposition > sessionpg.PasswordChangeRevokeAllSessions || c.MaximumSessions > 100000 {
		return PasswordChangeConfig{}, password.ErrPasswordWork
	}
	return c, nil
}

// passwordChangeRequestedDisposition admits the explicit request selection only
// when it is at least as strict as the trusted minimum. Weaker selections are a
// policy denial; nothing is silently strengthened. Unknown values are invalid.
func passwordChangeRequestedDisposition(minimum, requested sessionpg.PasswordChangeSessionDisposition) (sessionpg.PasswordChangeSessionDisposition, error) {
	if requested < sessionpg.PasswordChangePreserveSessions || requested > sessionpg.PasswordChangeRevokeAllSessions || minimum < sessionpg.PasswordChangePreserveSessions || minimum > sessionpg.PasswordChangeRevokeAllSessions {
		return 0, password.ErrPasswordWork
	}
	if requested < minimum {
		return 0, identity.ForbiddenError{}
	}
	return requested, nil
}

// passwordChangeDisposition maps the portable explicit selection exactly.
func passwordChangeDisposition(p session.RevokePolicy) (sessionpg.PasswordChangeSessionDisposition, error) {
	profile, err := p.Profile()
	if err != nil {
		return 0, password.ErrPasswordWork
	}
	switch profile {
	case "preserve":
		return sessionpg.PasswordChangePreserveSessions, nil
	case "revoke-other":
		return sessionpg.PasswordChangeRevokeOtherSessions, nil
	case "revoke-all":
		return sessionpg.PasswordChangeRevokeAllSessions, nil
	}
	return 0, password.ErrPasswordWork
}

// Only the existing password source is selectable. Unused authority methods
// fail closed: this private composition cannot validate access/permanent login.
type passwordProofSource struct{ *Repository }

func (passwordProofSource) CurrentValidity(context.Context, auth.ValidityRequest) (auth.SignedValidityEvidence, error) {
	return auth.SignedValidityEvidence{}, auth.ErrInvalidProof
}
func (passwordProofSource) PermanentAuthentication(context.Context, auth.ProofID) (auth.SignedAuthenticationRecord, error) {
	return auth.SignedAuthenticationRecord{}, auth.ErrInvalidProof
}

type passwordProofClock struct{ now func() time.Time }

func (c passwordProofClock) Now() time.Time { return c.now() }

// Change validates the signed original proof and source bearer, denies current
// password reuse, screens HIBP and hashes before opening Work. Original provider
// facts remain frozen and are reassessed under primary time; no network callback
// runs under SQL locks. Counter charging, exact proof consumption, material and
// kernel reference/authority updates, audit/outbox share the sole transaction.
// A rollback leaves proof consumption rolled back; the original charged risk
// attempt is not refunded. Earlier caller deadlines and original proof/signal
// expiry bound the entire operation, including commit. Infrastructure/panics
// redact; cancellation is preserved without rewriting durable outcomes.
func (s *PasswordChangeService) Change(ctx context.Context, r PasswordChangeRequest) (result PasswordChangeResult, err error) {
	if s == nil || s.source == nil || ctx == nil {
		return result, password.ErrPasswordWork
	}
	ctx, cancel := context.WithTimeout(ctx, s.source.c.Repository.MaximumDuration)
	defer cancel()
	var stopEvidence context.CancelFunc
	defer func() {
		// Inspect the active deadline before our own cleanup cancels it. The
		// original evidence bound can expire while the outer request is live.
		if stopEvidence != nil {
			defer stopEvidence()
		}
		if recover() != nil {
			err = password.ErrPasswordWork
		}
		if cause := identity.UncommittedCause(ctx, result.Outcome); cause != nil {
			err = cause
		}
		if err != nil {
			result.clearCommitted()
		}
	}()
	if err = identity.CallerCause(ctx); err != nil {
		return result, err
	}
	disposition, err := passwordChangeRequestedDisposition(s.c.SessionDisposition, r.SessionDisposition)
	if err != nil {
		return result, err
	}
	original, err := s.source.lookup(ctx, r.TenantID, r.Session)
	if err != nil {
		return result, err
	}
	bindings, err := original.Bindings()
	if err != nil {
		return result, password.ErrPasswordWork
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return result, password.ErrPasswordWork
	}
	op := replacementOperation()
	b := identity.CommandBinding{CommandID: id, TenantID: r.TenantID, UserID: bindings.UserID, ActorID: identity.ActorID(bindings.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.c.PolicyID, PolicyVersion: s.source.c.Coordinator.AdmissionPolicy.PolicyVersion, RecordID: bindings.Authentication.CredentialID, CorrelationID: string(id)}
	target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: op.OperationID, Audience: s.c.Audience}
	if err = s.source.authorize(ctx, r.Caller, b, target); err != nil {
		return result, err
	}
	use := auth.ReauthenticationUse{ProofUse: auth.ProofUse{Tenant: string(b.TenantID), Subject: string(b.UserID), Purpose: target.Purpose, Audience: target.Audience}, SessionID: bindings.SessionID, SessionVersion: bindings.Version, Action: op.OperationID, MaximumAge: s.c.MaximumAge}
	if err = s.validator.ValidateReauthenticationProof(ctx, r.Proof, use); err != nil {
		return result, identity.ForbiddenError{}
	}
	record, err := s.source.repository.Reauthentication(ctx, r.Proof.Proof.ID)
	if err != nil || record.Proof != r.Proof || record.Issuer != s.source.c.Issuer || record.Environment != s.source.c.Environment || record.CredentialID != b.RecordID || record.CredentialVersion != original.EffectiveCredentialVersion() {
		return result, identity.ForbiddenError{}
	}
	material, err := s.source.repository.ReadPasswordCredential(ctx, password.CredentialKey{TenantID: b.TenantID, SubjectID: b.UserID})
	if err != nil {
		return result, readerFailure(ctx)
	}
	verifierConfig := s.source.c.Verifier
	verifierConfig.Repository = s.source.repository
	verifier, err := password.NewPasswordVerifier(verifierConfig)
	if err != nil {
		return result, password.ErrPasswordWork
	}
	reused, err := verifier.VerifyPassword(ctx, password.VerifyPasswordRequest{TenantID: b.TenantID, SubjectID: b.UserID, Password: r.Password})
	if err != nil {
		return result, err
	}
	if reused.Matched {
		return result, identity.ForbiddenError{}
	}
	now := s.source.c.Verifier.Now().UTC()
	scope := risk.Context{Tenant: string(b.TenantID), Operation: risk.Action(op.OperationID), Attempt: string(id)}
	var facts []risk.Signal
	screening := s.c.Screening
	screening.Collect = func(ctx context.Context, c risk.Context, candidate primitive.Secret) ([]risk.Signal, error) {
		found, e := s.collectChange(ctx, b, r.Proof, c, candidate)
		if e == nil {
			facts = slices.Clone(found)
		}
		return found, e
	}
	preparer, err := password.NewHashPreparer(screening)
	if err != nil {
		return result, password.ErrPasswordWork
	}
	hash, err := s.prepareChangeHash(ctx, preparer, r.Password, scope)
	if err != nil {
		return result, err
	}
	// The original expiry limits Work and COMMIT as well as native lock-time
	// checks. Repeated reads/preparation cannot restart this remaining interval.
	until := r.Proof.Proof.ExpiresAt
	if maximum := r.Proof.Proof.IssuedAt.Add(s.c.MaximumAge); maximum.Before(until) {
		until = maximum
	}
	for _, f := range facts {
		if f.ExpiresAt.Before(until) {
			until = f.ExpiresAt
		}
	}
	remaining := until.Sub(s.source.c.Verifier.Now())
	if remaining <= 0 {
		return result, identity.ForbiddenError{}
	}
	bounded, stop := context.WithTimeout(ctx, remaining)
	stopEvidence = stop
	ctx = bounded
	a := material.Authority()
	phase := &passwordChangePhase{service: s, original: original, material: material, record: record, facts: facts, scope: scope, use: use, intent: kernel.CredentialReplacementIntent{Credential: a.Credential, ExpectedUserVersion: a.User.Version, ExpectedAuthorityVersion: a.AuthorityVersion}}
	fields, err := kernel.CredentialReplacementFields(phase.intent)
	if err != nil {
		return result, password.ErrPasswordWork
	}
	sessionFields, err := sessionpg.PasswordChangeSessionFields(original, disposition, s.c.MaximumSessions)
	if err != nil {
		return result, err
	}
	fields = append(fields, sessionFields...)
	command, err := identity.NewFeaturePasswordChangeCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields}, hash.String(), r.Session, r.Proof)
	if err != nil {
		return result, err
	}
	var primary time.Time
	if err = s.source.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&primary); err != nil {
		return result, readerFailure(ctx)
	}
	command, counterPlan, err := s.c.Counters.PrepareCommandCounters(command, risk.Subject{User: string(b.UserID), Session: bindings.SessionID, Network: r.Network}, primary.UTC())
	if err != nil {
		return result, password.ErrPasswordWork
	}
	phase.expected = command
	coordinator, registry, err := s.coordinator(phase)
	if err != nil {
		return result, password.ErrPasswordWork
	}
	plan, err := passwordChangePlan(coordinator, registry, phase, b, command, counterPlan, now)
	if err != nil {
		return result, err
	}
	result.CommandID = id
	reservation, receipt, err := coordinator.ReserveCommand(ctx, b, command, plan)
	result.Outcome = receipt.Outcome
	if cause := identity.UncommittedCause(ctx, receipt.Outcome); cause != nil {
		err = cause
	}
	if err != nil || reservation == (kernel.Reservation{}) {
		return result, err
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return result, err
	}
	defer coordinator.Abort(w, identity.UnavailableError{})
	receipt, err = coordinator.ApplyFeature(ctx, w, command)
	if err == nil {
		receipt, err = coordinator.Commit(w, receipt)
	} else {
		receipt, err = coordinator.Abort(w, err)
	}
	result.Outcome = receipt.Outcome
	if err == nil && receipt.Outcome == identity.CommitOutcomeCommitted && receipt.Feature != nil {
		result.CredentialVersion, result.AuthorityInvalidated = receipt.Feature.AfterVersion, true
		result.AuthorityVersion, result.SessionDisposition = phase.intent.ExpectedAuthorityVersion+1, disposition
	}
	return result, err
}

// committedChange reads the original committed successor versions and applied
// session disposition for exactly one command. It discloses no session IDs or
// counts. The caller must already hold a committed outcome for this command.
func (s *PasswordChangeService) committedChange(ctx context.Context, q identity.RecoveryQuery) (credential, authority uint64, disposition sessionpg.PasswordChangeSessionDisposition, err error) {
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(q.CommandID))
	if err != nil {
		return 0, 0, 0, password.ErrPasswordWork
	}
	var version, after string
	var mode int64
	schema := pgx.Identifier{s.source.c.Session.Schema}.Sanitize()
	if e := s.source.pool.Raw().QueryRow(ctx, `SELECT p.after_version::text,c.after_authority_version::text,s.disposition FROM identity_password.replacements p JOIN identity.credential_replacements c ON c.tenant_id=p.tenant_id AND c.user_id=p.user_id AND c.credential_id=p.credential_id AND c.operation=p.purpose AND c.command_key=p.command_id JOIN `+schema+`.password_changes s ON s.tenant_id=p.tenant_id AND s.command_id=p.command_id AND s.purpose=p.purpose AND s.user_id=p.user_id AND s.credential_id=p.credential_id WHERE p.tenant_id=$1 AND p.user_id=$2 AND p.credential_id=$3 AND p.command_id=$4 AND p.purpose=$5 AND c.command_id=$6`, string(q.TenantID), string(q.UserID), q.RecordID, id, q.OperationID, string(q.CommandID)).Scan(&version, &after, &mode); e != nil {
		return 0, 0, 0, readerFailure(ctx)
	}
	credential, e1 := canonicalVersion(version)
	authority, e2 := canonicalVersion(after)
	if e1 != nil || e2 != nil || credential == 0 || authority == 0 || mode < int64(sessionpg.PasswordChangePreserveSessions) || mode > int64(sessionpg.PasswordChangeRevokeAllSessions) {
		return 0, 0, 0, password.ErrPasswordWork
	}
	return credential, authority, sessionpg.PasswordChangeSessionDisposition(mode), nil
}

func (s *PasswordChangeService) collectChange(ctx context.Context, original identity.CommandBinding, proof auth.ReauthenticationProof, scope risk.Context, candidate primitive.Secret) ([]risk.Signal, error) {
	if s.c.CollectChange != nil {
		return s.c.CollectChange(ctx, original, proof, scope, candidate)
	}
	return s.c.Screening.Collect(ctx, scope, candidate)
}

// Only trusted policy composition selects provider-only preparation. Existing
// profiles without a velocity signal retain their complete assessment; both
// paths still require the native counters in the protected command plan.
func (s *PasswordChangeService) prepareChangeHash(ctx context.Context, preparer *password.HashPreparer, candidate primitive.Secret, scope risk.Context) (primitive.EncodedHash, error) {
	admission, err := s.c.Screening.Policy.Admit(scope.Operation)
	if err != nil {
		return primitive.EncodedHash{}, err
	}
	if slices.Contains(admission.Profile.RequiredSignals, "velocity") {
		hash, _, err := preparer.PrepareProtected(ctx, candidate, scope)
		return hash, err
	}
	hash, _, err := preparer.Prepare(ctx, candidate, scope)
	return hash, err
}

func (s *PasswordChangeService) assessChangeProviders(ctx context.Context, scope risk.Context, facts []risk.Signal) (risk.Decision, error) {
	admission, err := s.c.Screening.Policy.Admit(scope.Operation)
	if err != nil {
		return risk.Decision{}, err
	}
	if slices.Contains(admission.Profile.RequiredSignals, "velocity") {
		assessment, err := s.c.Screening.Policy.AssessProtectedProviders(ctx, scope, facts)
		return assessment.Decision, err
	}
	assessment, err := s.c.Screening.Policy.Assess(ctx, scope, facts)
	return assessment.Decision, err
}

func (s *PasswordChangeService) coordinator(phase kernel.FeatureExecutionContributor) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	domain, err := kernel.NewRepository(s.source.pool, kernel.Config{MaximumDuration: s.source.c.Repository.MaximumDuration})
	if err != nil {
		return nil, nil, err
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, lifecycle, phase, s.c.Counters})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(s.source.pool, registry, s.source.c.Coordinator)
	return coordinator, registry, err
}

// Recover resolves only the original exact journal scope under current
// disclosure policy. No password, bearer, new provider evaluation or proof
// resubmission is accepted; original successors come from the committed receipt.
func (s *PasswordChangeService) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (result PasswordChangeResult, err error) {
	if s == nil || s.source == nil || ctx == nil || q.OperationID != "identity.password.change" || q.UserID != identity.UserID(caller.Request.Subject.ID) || q.ActorID != identity.ActorID(caller.Request.Subject.ID) || q.ActorKind != authorization.SubjectUser {
		return result, password.ErrPasswordWork
	}
	ctx, cancel := context.WithTimeout(ctx, s.source.c.Repository.MaximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			err = password.ErrPasswordWork
		}
		if cause := identity.UncommittedCause(ctx, result.Outcome); cause != nil {
			err = cause
		}
		if err != nil {
			result.clearCommitted()
		}
	}()
	coordinator, _, err := s.coordinator(&passwordChangePhase{service: s})
	if err != nil {
		return result, password.ErrPasswordWork
	}
	caller = caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.source.c.Coordinator.QueryPolicy.PolicyVersion)
	caller.Request.Tenant, caller.Request.Action = authorization.TenantID(q.TenantID), authorization.Action(q.OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(q.UserID)}
	receipt, err := coordinator.RecoverCommand(ctx, q, caller)
	if receipt.Feature != nil {
		result.CommandID, result.Outcome = q.CommandID, receipt.Outcome
		if err == nil && receipt.Outcome == identity.CommitOutcomeCommitted {
			v, authority, disposition, e := s.committedChange(ctx, q)
			if e != nil {
				return result, e
			}
			result.CredentialVersion, result.AuthorityInvalidated, result.AuthorityVersion, result.SessionDisposition = v, true, authority, disposition
		}
	}
	return result, err
}

func (PasswordChangeConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.PasswordChangeConfig(redacted)")
}
func (PasswordChangeRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.PasswordChangeRequest(redacted)")
}
func (*PasswordChangeService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "passwordpostgres.PasswordChangeService(redacted)")
}
func (PasswordChangeConfig) MarshalJSON() ([]byte, error)  { return nil, password.ErrPasswordWork }
func (PasswordChangeRequest) MarshalJSON() ([]byte, error) { return nil, password.ErrPasswordWork }
