package passwordpostgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
	"unicode/utf8"

	auditpg "github.com/faustbrian/go-audit/postgres"
	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// AdminPasswordSetConfig explicitly selects existing-password administrative
// replacement with complete target-session revocation. No forced-change or
// preservation profile is implied. Install the three native admin-set migration
// suffixes and the existing counters, audit and outbox histories before use.
// All dependencies remain borrowed; construction performs no IO.
type AdminPasswordSetConfig struct {
	Repository        Config
	Coordinator       kernel.CoordinatorConfig
	Session           sessionpg.SessionServiceConfig
	CSRF              session.CSRFKey
	Screening         password.HashPreparationConfig
	Verifier          password.VerifierConfig
	Counters          *riskpg.Repository
	PolicyID, Origin  string
	RevokeAllSessions bool
	MaximumSessions   uint32
}

// AdminPasswordSetRequest is one logical explicit-command submission. CommandID
// must be retained for secret-free Recover after ambiguity, never resubmitted.
// Keyed transport composition must own ordinary exact retries. Actor is derived
// only from the genuine cookie, never from a request-selected administrator.
// Expected versions identify the exact target predecessor. Password remains caller-owned.
// Caller, Origin and Network require trusted server/transport provenance.
type AdminPasswordSetRequest struct {
	TenantID                                                                 identity.TenantID
	UserID                                                                   identity.UserID
	CommandID                                                                identity.CommandID
	Session                                                                  bearer.BearerCredential
	CSRFToken                                                                session.CSRFToken
	Password                                                                 primitive.Secret
	ExpectedUserVersion, ExpectedCredentialVersion, ExpectedAuthorityVersion uint64
	ForcedChange                                                             bool
	Caller                                                                   authorization.DecisionContext
	Origin, Network                                                          string
	// Reason is optional only for the legacy explicit-command profile. The
	// keyed catalog profile requires a nonempty immutable audit reason.
	Reason string
}

func (AdminPasswordSetRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("passwordpostgres.AdminPasswordSetRequest(redacted)"))
}
func (AdminPasswordSetRequest) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (AdminPasswordSetRequest) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// AdminPasswordSetResult contains only original committed successor metadata,
// never a password, verifier, replacement session or reusable clearance.
type AdminPasswordSetResult struct {
	CommandID         identity.CommandID
	Outcome           identity.CommitOutcome
	CredentialVersion uint64
	AuthorityVersion  uint64
	SessionsRevoked   bool
}

type AdminPasswordSetService struct {
	pool       *database.Pool
	repository *Repository
	actors     *sessionpg.AdminPasswordSetActorSource
	sessions   *sessionpg.AdminPasswordSetEffect
	verifier   *password.CredentialVerifier
	c          AdminPasswordSetConfig
}

func (AdminPasswordSetConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("passwordpostgres.AdminPasswordSet(redacted)"))
}
func (*AdminPasswordSetService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("passwordpostgres.AdminPasswordSet(redacted)"))
}
func (AdminPasswordSetConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (AdminPasswordSetConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (*AdminPasswordSetService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (*AdminPasswordSetService) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// NewAdminPasswordSetService freezes explicit native configuration without IO,
// provider calls, password work or issuance. Zero/unconfigured dependencies deny.
// The service owns no pool, transaction, retry loop or background lifetime;
// immutable dependencies must support concurrent independent calls.
func NewAdminPasswordSetService(pool *database.Pool, c AdminPasswordSetConfig) (*AdminPasswordSetService, error) {
	if c.Counters == nil || c.Coordinator.AdmissionPolicy == nil || c.Coordinator.QueryPolicy == nil || !c.RevokeAllSessions || c.MaximumSessions == 0 || c.MaximumSessions > 100000 || !reauthenticationText(c.PolicyID, 128) || !oauthFirstPasswordOrigin(c.Origin) || c.Screening.Primitive != c.Verifier.Primitive {
		return nil, password.ErrPasswordWork
	}
	repository, err := NewRepository(pool, c.Repository)
	if err != nil {
		return nil, err
	}
	if c.Screening.Primitive == nil || c.Screening.Primitive.Policy().Algorithm() != c.Repository.HashPolicy.Algorithm() {
		return nil, password.ErrPasswordWork
	}
	admission, err := c.Screening.Policy.Admit(risk.Action(identity.AdminPasswordSetOperation().OperationID))
	if err != nil || admission.Profile.Class != risk.CredentialMutation || admission.Profile.Phase != risk.ReserveWithCommand || !slices.Contains(admission.Profile.RequiredSignals, "velocity") {
		return nil, password.ErrPasswordWork
	}
	if _, err := password.NewHashPreparer(c.Screening); err != nil {
		return nil, err
	}
	hibp, err := c.Screening.Policy.HIBPConfiguration()
	if err != nil || !slices.Contains(hibp.Operations, risk.Action(identity.AdminPasswordSetOperation().OperationID)) {
		return nil, password.ErrPasswordWork
	}
	c.Verifier.Repository = repository
	verifier, err := password.NewPasswordVerifier(c.Verifier)
	if err != nil {
		return nil, err
	}
	actors, err := sessionpg.NewAdminPasswordSetActorSource(pool, c.Session, c.CSRF)
	if err != nil {
		return nil, err
	}
	sessions, err := sessionpg.NewAdminPasswordSetEffect(c.Session.Repository, c.MaximumSessions)
	if err != nil {
		return nil, err
	}
	c.Coordinator.RetainedFingerprintKeys = maps.Clone(c.Coordinator.RetainedFingerprintKeys)
	a, q := *c.Coordinator.AdmissionPolicy, *c.Coordinator.QueryPolicy
	c.Coordinator.AdmissionPolicy, c.Coordinator.QueryPolicy = &a, &q
	s := &AdminPasswordSetService{pool: pool, repository: repository, actors: actors, sessions: sessions, verifier: verifier, c: c}
	if _, _, err := s.coordinator(&adminPasswordSetPhase{service: s}); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *AdminPasswordSetService) coordinator(phase kernel.AdminPasswordSetContributor) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	directory, err := kernel.NewRepository(s.pool, kernel.Config{MaximumDuration: s.c.Repository.MaximumDuration})
	if err != nil {
		return nil, nil, err
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, audits, outbox, phase, s.c.Counters})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(s.pool, registry, s.c.Coordinator)
	return coordinator, registry, err
}

func (s *AdminPasswordSetService) authorize(ctx context.Context, caller authorization.DecisionContext, b identity.CommandBinding) error {
	if caller.Validate() != nil || caller.Request.Tenant != authorization.TenantID(b.TenantID) || caller.Request.Subject.Kind != authorization.SubjectUser || identity.ActorID(caller.Request.Subject.ID) != b.ActorID {
		return identity.ForbiddenError{}
	}
	p := s.c.Coordinator.AdmissionPolicy
	dc := caller.Clone()
	dc.PolicyRevision = authorization.Revision(p.PolicyVersion)
	dc.Request.Action = authorization.Action(b.OperationID)
	dc.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}
	dc.Request.Environment.Time = p.Clock.Now().UTC()
	decision, err := p.Authorization.Decide(ctx, dc)
	if identity.CallerCause(ctx) != nil {
		return identity.CallerCause(ctx)
	}
	// A Decide error or a decision from another revision is an outage, not a Deny.
	if err != nil || decision.Revision != dc.PolicyRevision {
		return identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow {
		return identity.ForbiddenError{}
	}
	return nil
}

// Set authenticates genuine recent administrator password/TOTP/CSRF possession,
// authorizes the exact target, compares prohibited reuse and completes HIBP before
// hashing. Target material, credential epochs, full session revocation, required
// audit and lifecycle share the sole coordinator Work. This initial native API
// is explicit-command: same-command resubmission conflicts; Recover is read-only.
func (s *AdminPasswordSetService) Set(ctx context.Context, r AdminPasswordSetRequest) (out AdminPasswordSetResult, err error) {
	if ctx == nil || s == nil || s.repository == nil {
		return out, password.ErrPasswordWork
	}
	if err := validateAdminPasswordSetInput(r, s.c); err != nil {
		return out, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, s.c.Repository.MaximumDuration)
	defer stop()
	var stopEvidence context.CancelFunc
	defer func() {
		if stopEvidence != nil {
			defer stopEvidence()
		}
		if recover() != nil {
			err = identity.UnavailableError{}
			if out.CommandID != "" {
				out.Outcome = identity.CommitOutcomeUnknown
			}
		}
		if cause := identity.UncommittedCause(ctx, out.Outcome); cause != nil {
			err = cause
		}
		if err != nil {
			out.CredentialVersion = 0
			out.AuthorityVersion = 0
			out.SessionsRevoked = false
		}
	}()
	token, err := session.ParseToken(r.Session.Token())
	if err != nil {
		return out, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return out, err
	}
	actor, err := s.actors.Prepare(ctx, session.GetRequest{TenantID: r.TenantID, Credential: credential}, r.CSRFToken, r.UserID)
	if err != nil {
		return out, err
	}
	observed, _ := actor.Original()
	original, _ := observed.Session.Bindings()
	op := identity.AdminPasswordSetOperation()
	b := identity.CommandBinding{CommandID: r.CommandID, TenantID: r.TenantID, UserID: r.UserID, ActorID: identity.ActorID(original.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.c.PolicyID, PolicyVersion: s.c.Coordinator.AdmissionPolicy.PolicyVersion, CorrelationID: string(r.CommandID)}
	if err := s.authorize(ctx, r.Caller, b); err != nil {
		return out, err
	}
	material, err := s.repository.ReadPasswordCredential(ctx, password.CredentialKey{TenantID: r.TenantID, SubjectID: r.UserID})
	if err != nil {
		return out, err
	}
	a := material.Authority()
	if a.User.Version != r.ExpectedUserVersion || a.Credential.Version != r.ExpectedCredentialVersion || a.AuthorityVersion != r.ExpectedAuthorityVersion || identity.CheckCredentialAuthority(a, a.Credential, a.AuthorityVersion, s.c.Verifier.Now()) != nil {
		return out, identity.ForbiddenError{}
	}
	b.RecordID = string(a.Credential.ID)
	phase := &adminPasswordSetPhase{service: s, actor: actor, intent: kernel.CredentialReplacementIntent{Credential: a.Credential, ExpectedUserVersion: a.User.Version, ExpectedAuthorityVersion: a.AuthorityVersion}}
	coordinator, registry, err := s.coordinator(phase)
	if err != nil {
		return out, err
	}
	query := keyedFirstPasswordQuery(b)
	caller := r.Caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.c.Coordinator.QueryPolicy.PolicyVersion)
	caller.Request.Action = authorization.Action(op.OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(r.UserID)}
	admitted, err := coordinator.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return out, err
	}
	if admitted.Validate() != nil || !admitted.Absent {
		return AdminPasswordSetResult{CommandID: r.CommandID, Outcome: identity.CommitOutcomeConflict}, identity.ConflictError{}
	}
	reused, err := s.verifier.VerifyPassword(ctx, password.VerifyPasswordRequest{TenantID: r.TenantID, SubjectID: r.UserID, Password: r.Password, ExpectedVersion: a.Credential.Version})
	if err != nil {
		return out, err
	}
	if reused.Matched {
		return out, identity.ForbiddenError{}
	}
	screening := s.c.Screening
	screening.Collect = func(ctx context.Context, scope risk.Context, candidate primitive.Secret) ([]risk.Signal, error) {
		facts, err := s.c.Screening.Collect(ctx, scope, candidate)
		if err == nil {
			phase.facts = slices.Clone(facts)
		}
		return facts, err
	}
	phase.scope = risk.Context{Tenant: string(r.TenantID), Operation: risk.Action(op.OperationID), Attempt: string(r.CommandID)}
	preparer, err := password.NewHashPreparer(screening)
	if err != nil {
		return out, err
	}
	hash, _, err := preparer.PrepareProtected(ctx, r.Password, phase.scope)
	if err != nil {
		return out, err
	}
	until := actor.ValidUntil()
	for _, fact := range phase.facts {
		if fact.ExpiresAt.Before(until) {
			until = fact.ExpiresAt
		}
	}
	bounded, cancelEvidence := context.WithDeadline(ctx, until)
	ctx, stopEvidence = bounded, cancelEvidence
	fields, err := kernel.CredentialReplacementFields(phase.intent)
	if err != nil {
		return out, err
	}
	sourceFields, err := sessionpg.OriginalSessionFields(observed.Session)
	if err != nil {
		return out, err
	}
	fields = append(fields, sourceFields...)
	if r.Reason != "" {
		fields = append(fields,
			identity.FeatureField{Name: "admin.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: r.Reason}},
			identity.FeatureField{Name: "admin.force-change", Value: identity.FeatureValue{Kind: identity.FeatureBool}},
			identity.FeatureField{Name: "admin.session-disposition", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "revoke-all"}},
		)
	}
	command, err := identity.NewFeatureAdminPasswordSetCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields}, hash.String())
	if err != nil {
		return out, err
	}
	var now time.Time
	if err := s.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return out, readerFailure(ctx)
	}
	command, counters, err := s.c.Counters.PrepareCommandCounters(command, risk.Subject{User: string(r.UserID), Session: original.SessionID, Network: r.Network}, now.UTC())
	if err != nil {
		return out, err
	}
	phase.expected = command
	plan, err := phase.plan(coordinator, registry, command, b, counters, now.UTC())
	if err != nil {
		return out, err
	}
	out.CommandID = r.CommandID
	reservation, receipt, err := coordinator.ReserveCommand(ctx, b, command, plan)
	out.Outcome = receipt.Outcome
	if err != nil || reservation == (kernel.Reservation{}) {
		if err != nil {
			err = fmt.Errorf("admin password reservation: %w", err)
		}
		return out, err
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return out, fmt.Errorf("admin password begin: %w", err)
	}
	//glippy:ignore discarded-error -- safety net for early returns; after Commit it only reports closed Work.
	defer coordinator.Abort(w, identity.UnavailableError{})
	receipt, err = coordinator.ApplyFeature(ctx, w, command)
	if err == nil {
		receipt, err = coordinator.Commit(w, receipt)
		if err != nil {
			err = fmt.Errorf("admin password commit: %w", err)
		}
	} else {
		receipt, err = coordinator.Abort(w, err)
		if err != nil {
			err = fmt.Errorf("admin password apply: %w", err)
		}
	}
	out.Outcome = receipt.Outcome
	if err == nil && receipt.Outcome == identity.CommitOutcomeCommitted && receipt.Feature != nil {
		out.CredentialVersion = receipt.Feature.AfterVersion
		out.AuthorityVersion = phase.intent.ExpectedAuthorityVersion + 1
		out.SessionsRevoked = true
	}
	return out, err
}

func validateAdminPasswordSetInput(r AdminPasswordSetRequest, c AdminPasswordSetConfig) error {
	if len(r.Reason) > 1024 || !utf8.ValidString(r.Reason) {
		return password.ErrPasswordWork
	}
	if r.ForcedChange || r.Origin != c.Origin || !reauthenticationText(string(r.TenantID), 128) || !reauthenticationText(string(r.UserID), 128) || !reauthenticationText(r.Network, 128) {
		return password.ErrPasswordWork
	}
	length := r.Password.Len()
	if length < int(c.Screening.MinimumBytes) || length > int(c.Screening.MaximumBytes) || length == 0 {
		return password.ErrPasswordWork
	}
	for _, version := range []uint64{r.ExpectedUserVersion, r.ExpectedCredentialVersion, r.ExpectedAuthorityVersion} {
		if version == 0 || version == ^uint64(0) {
			return password.ErrPasswordWork
		}
	}
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
		return password.ErrPasswordWork
	}
	address, err := netip.ParseAddr(r.Network)
	if err != nil || address.Zone() != "" || address.String() != r.Network {
		return password.ErrPasswordWork
	}
	return nil
}

// Recover observes only the original command's exact target/actor scope under
// current disclosure policy. It accepts no password or replacement proof and
// performs no new screening, hashing, counter charge or mutation.
func (s *AdminPasswordSetService) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (out AdminPasswordSetResult, err error) {
	op := identity.AdminPasswordSetOperation()
	if ctx == nil || s == nil || s.repository == nil || q.OperationID != op.OperationID || q.ActorKind != authorization.SubjectUser || q.ActorID != identity.ActorID(caller.Request.Subject.ID) || q.TenantID != identity.TenantID(caller.Request.Tenant) {
		return out, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, s.c.Repository.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if cause := identity.UncommittedCause(ctx, out.Outcome); cause != nil {
			err = cause
		}
		if err != nil {
			out.CredentialVersion, out.SessionsRevoked = 0, false
			out.AuthorityVersion = 0
		}
	}()
	coordinator, _, err := s.coordinator(&adminPasswordSetPhase{service: s})
	if err != nil {
		return out, err
	}
	caller = caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.c.Coordinator.QueryPolicy.PolicyVersion)
	caller.Request.Action = authorization.Action(q.OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(q.UserID)}
	receipt, err := coordinator.RecoverCommand(ctx, q, caller)
	out.CommandID, out.Outcome = q.CommandID, receipt.Outcome
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil {
		return out, err
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(q.CommandID))
	if err != nil {
		return out, password.ErrPasswordWork
	}
	var version, authority string
	if err := s.pool.Raw().QueryRow(ctx, `SELECT p.after_version::text,c.after_authority_version::text FROM identity_password.replacements p JOIN identity.credential_replacements c ON c.tenant_id=p.tenant_id AND c.user_id=p.user_id AND c.credential_id=p.credential_id AND c.operation=p.purpose AND c.command_key=p.command_id WHERE p.tenant_id=$1 AND p.user_id=$2 AND p.credential_id=$3 AND p.command_id=$4 AND p.purpose=$5 AND c.command_id=$6`, string(q.TenantID), string(q.UserID), q.RecordID, key, q.OperationID, string(q.CommandID)).Scan(&version, &authority); err != nil {
		return out, readerFailure(ctx)
	}
	out.CredentialVersion, err = canonicalVersion(version)
	if err != nil {
		return out, err
	}
	out.AuthorityVersion, err = canonicalVersion(authority)
	if err == nil {
		out.SessionsRevoked = true
	}
	return out, err
}
