package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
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

// OAuthFirstPasswordProofSource is the native OAuth producer/consumer boundary.
// Reauthentication returns the committed original signed record, never refreshed
// evidence. ConsumeFirstPasswordProof must authenticate its signed provenance,
// original cookie/CSRF/origin, current session/provider/credential/factor authority
// and one-use record in this exact Work. Its returned invocation-local checker
// must repeat all final security and consumed-record checks without retaining
// Work, renewing evidence, exchanging a code or issuing a session. Errors abort
// the sole coordinator transaction. Implementations must support concurrent calls.
type OAuthFirstPasswordProofSource interface {
	Reauthentication(context.Context, auth.ProofID) (auth.SignedReauthenticationRecord, error)
	ConsumeFirstPasswordProof(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, auth.SignedReauthenticationRecord, session.CSRFToken, string, time.Duration) (func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error, error)
}

// OAuthFirstPasswordConfig explicitly enables only the existing single-factor,
// passwordless OAuth user profile. Origin, MaximumAge and all policies are trusted
// startup input. Screening must require HIBP and command-reserved velocity for
// identity.password.set. Session and CSRF keys must select the same original
// browser profile as Proofs. Install kernel first-password, native password,
// OAuth consumption, factor, counter, request-key, audit and lifecycle histories
// selected by the composition. Dependencies are borrowed and caller-owned.
type OAuthFirstPasswordConfig struct {
	Repository       Config
	Coordinator      kernel.CoordinatorConfig
	Session          sessionpg.SessionServiceConfig
	CSRFKeys         []session.CSRFKey
	Proofs           OAuthFirstPasswordProofSource
	Counters         *riskpg.Repository
	Screening        password.HashPreparationConfig
	CredentialID     identity.CredentialID
	PolicyID, Origin string
	MaximumAge       time.Duration
}

// OAuthFirstPasswordRequest borrows an original browser cookie, synchronizer,
// OAuth proof and candidate password for one logical explicit-command submission.
// Origin and Network come from trusted transport; Caller is authenticated self
// authority. Allocate CommandID before Set and retain it for secret-free Recover
// after ambiguity. Never retry Set to resolve an existing command; the keyed
// service provides exact-retry correlation. Destroy Password after bounded use.
type OAuthFirstPasswordRequest struct {
	TenantID        identity.TenantID
	UserID          identity.UserID
	CommandID       identity.CommandID
	Session         bearer.BearerCredential
	CSRFToken       session.CSRFToken
	Proof           auth.ReauthenticationProof
	Password        primitive.Secret
	Caller          authorization.DecisionContext
	Origin, Network string
}

// OAuthFirstPasswordResult contains original command durability only. Version
// one requires an exact committed initial-password receipt. It grants no current
// password/session authority and never contains a credential or renewed proof.
// This alias retains the native name and original metadata-only contract.
type OAuthFirstPasswordResult = password.OAuthFirstPasswordResult

// OAuthFirstPasswordService composes the original native OAuth proof and initial
// password material in one coordinator Work. It owns no journal, transaction,
// session effect, retry loop or background lifetime. Calls retain independent
// invocation-local custody and are safe for concurrent independent submissions.
type OAuthFirstPasswordService struct {
	read func() *oauthFirstPasswordService
}

type oauthFirstPasswordService struct {
	pool       *database.Pool
	repository *Repository
	sessions   *session.SessionService
	c          OAuthFirstPasswordConfig
}

// NewOAuthFirstPasswordService validates the closed native composition without
// IO, provider calls, password work or issuance. It does not enable OTP, password
// change, fallback authentication or any HTTP route. Keep original recovery keys
// and policy profiles available while command receipts remain supported.
func NewOAuthFirstPasswordService(pool *database.Pool, c OAuthFirstPasswordConfig) (*OAuthFirstPasswordService, error) {
	if c.Proofs == nil || c.Counters == nil || c.Coordinator.AdmissionPolicy == nil || c.Coordinator.QueryPolicy == nil || !reauthenticationText(string(c.CredentialID), 128) || !reauthenticationText(c.PolicyID, 128) || c.MaximumAge <= 0 || c.MaximumAge > 24*time.Hour || !oauthFirstPasswordOrigin(c.Origin) || len(c.CSRFKeys) == 0 || len(c.CSRFKeys) > 4 {
		return nil, password.ErrPasswordWork
	}
	profile := c.Session.Profile
	if profile.AuthenticationMethod != "oauth" || profile.CredentialKind != identity.CredentialProvider || profile.CredentialOwner != "identity/oauth" || c.Coordinator.MaximumDuration > c.Repository.MaximumDuration {
		return nil, password.ErrPasswordWork
	}
	for i, key := range c.CSRFKeys {
		if key.Version() == 0 {
			return nil, password.ErrPasswordWork
		}
		for _, prior := range c.CSRFKeys[:i] {
			if prior.Version() == key.Version() {
				return nil, password.ErrPasswordWork
			}
		}
	}
	r, err := NewRepository(pool, c.Repository)
	if err != nil || c.Screening.Primitive == nil || c.Screening.Primitive.Policy().Algorithm() != c.Repository.HashPolicy.Algorithm() || !signinCurrentHash(c.Screening.DummyHash, c.Repository.HashPolicy) {
		return nil, password.ErrPasswordWork
	}
	if _, err := password.NewHashPreparer(c.Screening); err != nil {
		return nil, password.ErrPasswordWork
	}
	a, err := c.Screening.Policy.Admit("identity.password.set")
	if err != nil || a.Profile.Class != risk.CredentialMutation || a.Profile.Phase != risk.ReserveWithCommand || !slices.Contains(a.Profile.RequiredSignals, "velocity") {
		return nil, password.ErrPasswordWork
	}
	hibp, err := c.Screening.Policy.HIBPConfiguration()
	if err != nil || !slices.Contains(hibp.Operations, risk.Action("identity.password.set")) {
		return nil, password.ErrPasswordWork
	}
	sessions, err := sessionpg.NewSessionService(pool, c.Session)
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	c.CSRFKeys = slices.Clone(c.CSRFKeys)
	c.Session.Validation.LookupKeys = slices.Clone(c.Session.Validation.LookupKeys)
	c.Coordinator.RetainedFingerprintKeys = maps.Clone(c.Coordinator.RetainedFingerprintKeys)
	admission, query := *c.Coordinator.AdmissionPolicy, *c.Coordinator.QueryPolicy
	c.Coordinator.AdmissionPolicy, c.Coordinator.QueryPolicy = &admission, &query
	if c.Coordinator.FinalAuthentication != nil {
		final := *c.Coordinator.FinalAuthentication
		c.Coordinator.FinalAuthentication = &final
	}
	n := &oauthFirstPasswordService{pool: pool, repository: r, sessions: sessions, c: c}
	if _, _, err := n.coordinator(&oauthFirstPasswordPhase{service: n}); err != nil {
		return nil, password.ErrPasswordWork
	}
	return &OAuthFirstPasswordService{read: func() *oauthFirstPasswordService { return n }}, nil
}

func oauthFirstPasswordOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != raw {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	address, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "http" && err == nil && address.IsLoopback()
}

func (s *oauthFirstPasswordService) coordinator(p kernel.OAuthFirstPasswordContributor) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	if s == nil || p == nil {
		return nil, nil, password.ErrPasswordWork
	}
	domain, err := kernel.NewRepository(s.pool, kernel.Config{MaximumDuration: s.c.Repository.MaximumDuration})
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
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, p, s.c.Counters})
	if err != nil {
		return nil, nil, err
	}
	c, err := kernel.NewCoordinator(s.pool, registry, s.c.Coordinator)
	return c, registry, err
}

func (s *oauthFirstPasswordService) binding(id identity.CommandID, tenant identity.TenantID, user identity.UserID) identity.CommandBinding {
	op := kernel.OAuthFirstPasswordRegistration().Operation
	return identity.CommandBinding{CommandID: id, TenantID: tenant, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, RecordID: string(s.c.CredentialID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.c.PolicyID, PolicyVersion: s.c.Coordinator.AdmissionPolicy.PolicyVersion, CorrelationID: string(id)}
}

func (s *oauthFirstPasswordService) planCaller(q identity.RecoveryQuery, caller authorization.DecisionContext, recovery bool) authorization.DecisionContext {
	p := s.c.Coordinator.AdmissionPolicy
	if recovery {
		p = s.c.Coordinator.QueryPolicy
	}
	dc := caller.Clone()
	dc.PolicyRevision = authorization.Revision(p.PolicyVersion)
	dc.Request.Action = authorization.Action(q.OperationID)
	dc.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(q.UserID)}
	return dc
}

func (s *oauthFirstPasswordService) authorize(ctx context.Context, caller authorization.DecisionContext, b identity.CommandBinding) error {
	if !firstPasswordSelf(b.TenantID, b.UserID, caller) {
		return identity.ForbiddenError{}
	}
	p := s.c.Coordinator.AdmissionPolicy
	dc := s.planCaller(keyedFirstPasswordQuery(b), caller, false)
	dc.Request.Environment.Time = p.Clock.Now().UTC()
	if dc.Request.Environment.Time.IsZero() {
		return identity.UnavailableError{}
	}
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

func (s *oauthFirstPasswordService) prepareOriginal(ctx context.Context, r OAuthFirstPasswordRequest, b identity.CommandBinding) (session.GetResult, auth.SignedReauthenticationRecord, error) {
	return s.prepareOriginalProof(ctx, r, b, false)
}

// prepareKeyedOriginal is prepareOriginal for keyed request-key preparation:
// a genuine origin, caller, session, CSRF or proof mismatch or an explicit
// policy Deny is the definite ProofDeniedError. Helper and store errors keep
// their classes, which the kernel redacts as unavailable.
func (s *oauthFirstPasswordService) prepareKeyedOriginal(ctx context.Context, r OAuthFirstPasswordRequest, b identity.CommandBinding) (session.GetResult, auth.SignedReauthenticationRecord, error) {
	return s.prepareOriginalProof(ctx, r, b, true)
}

func (s *oauthFirstPasswordService) prepareOriginalProof(ctx context.Context, r OAuthFirstPasswordRequest, b identity.CommandBinding, definite bool) (session.GetResult, auth.SignedReauthenticationRecord, error) {
	// The unkeyed path keeps ForbiddenError for every genuine mismatch.
	denial := error(identity.ForbiddenError{})
	if definite {
		denial = identity.ProofDeniedError{}
	}
	deny := func() (session.GetResult, auth.SignedReauthenticationRecord, error) {
		return session.GetResult{}, auth.SignedReauthenticationRecord{}, denial
	}
	if r.Origin != s.c.Origin || !firstPasswordSelf(r.TenantID, r.UserID, r.Caller) {
		return deny()
	}
	if err := s.authorize(ctx, r.Caller, b); err != nil {
		if definite {
			// authorize returns a bare ForbiddenError only for a foreign caller or
			// an explicit Deny; outages are already UnavailableError.
			err = keyedFirstPasswordAuthorizationDenial(err)
		}
		return session.GetResult{}, auth.SignedReauthenticationRecord{}, err
	}
	token, err := session.ParseToken(r.Session.Token())
	if err != nil {
		return deny()
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return deny()
	}
	observed, err := s.sessions.Get(ctx, session.GetRequest{TenantID: r.TenantID, Credential: credential})
	if err != nil {
		return session.GetResult{}, auth.SignedReauthenticationRecord{}, err
	}
	now := s.c.Session.Validation.Clock.Now()
	spec, err := observed.Session.Bindings()
	if err != nil || !observed.Authenticated || observed.ValidateAt(now) != nil || spec.UserID != r.UserID {
		return deny()
	}
	if _, _, _, err := sessionpg.OriginalOAuthSessionAdmission(s.c.Session.Profile, observed.Session, b); err != nil {
		return deny()
	}
	csrf, err := observed.Session.CSRFState().Bindings()
	if err != nil {
		return deny()
	}
	matched := false
	for _, key := range s.c.CSRFKeys {
		if key.Version() == csrf.KeyVersion && observed.Session.CSRFState().Check(session.CSRFBinding{TenantID: r.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, r.CSRFToken, key) == nil {
			matched = true
		}
	}
	if !matched {
		return deny()
	}
	if err := mfapg.ReadOAuthSessionFactors(ctx, s.pool, observed.Session, min(s.c.Repository.MaximumDuration, 5*time.Second)); err != nil {
		return session.GetResult{}, auth.SignedReauthenticationRecord{}, err
	}
	record, err := s.c.Proofs.Reauthentication(ctx, r.Proof.Proof.ID)
	if definite && errors.Is(err, auth.ErrInvalidProof) {
		return deny()
	}
	if err != nil {
		return session.GetResult{}, auth.SignedReauthenticationRecord{}, err
	}
	if record.Proof != r.Proof || record.CredentialID != spec.Authentication.CredentialID || record.CredentialVersion != spec.Authentication.CredentialVersion || record.Proof.SessionID != spec.SessionID || record.Proof.SessionVersion != spec.Version {
		return deny()
	}
	if _, err := oauthFirstPasswordRecordDigest(record); err != nil {
		return session.GetResult{}, auth.SignedReauthenticationRecord{}, identity.ForbiddenError{}
	}
	if oauthFirstPasswordProof(r.Proof, r.TenantID, r.UserID, s.c.Session.Profile.Audience, s.c.MaximumAge, now) != nil {
		return deny()
	}
	record.Signature = bytes.Clone(record.Signature)
	return observed, record, nil
}

func oauthFirstPasswordProof(proof auth.ReauthenticationProof, tenant identity.TenantID, user identity.UserID, audience string, maximum time.Duration, now time.Time) error {
	if proof.Proof.Method != "oauth" || proof.Proof.Assurance != auth.AssuranceSingleFactor || string(proof.Proof.Audience) != audience {
		return identity.ForbiddenError{}
	}
	// The identity provider's clock stamped the proof; judge it across clocks.
	at, err := identity.DeadlineInstant(now, proof.Proof.IssuedAt)
	if err != nil {
		return identity.ForbiddenError{}
	}
	use := auth.ReauthenticationUse{ProofUse: auth.ProofUse{Tenant: string(tenant), Subject: string(user), Purpose: "identity.password.set", Audience: proof.Proof.Audience, Now: at}, SessionID: proof.SessionID, SessionVersion: proof.SessionVersion, Action: "identity.password.set", MaximumAge: maximum}
	if proof.Validate(use) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func oauthFirstPasswordRecordDigest(record auth.SignedReauthenticationRecord) ([32]byte, error) {
	if record.ProofVersion != 1 || record.CredentialVersion == 0 || len(record.Signature) != ed25519.SignatureSize || record.Proof.Proof.Method != "oauth" || record.Proof.Proof.Assurance != auth.AssuranceSingleFactor || record.Proof.Proof.Purpose != "identity.password.set" || record.Proof.Action != "identity.password.set" {
		return [32]byte{}, password.ErrPasswordWork
	}
	frame, err := record.SigningBytes()
	defer clear(frame)
	if err != nil {
		return [32]byte{}, password.ErrPasswordWork
	}
	frame = append(frame, record.Signature...)
	return sha256.Sum256(frame), nil
}

// Set authenticates the original source before HIBP/hash preparation. The kernel
// consumes its one-use proof before Apply; native material, counters, protected
// audit and password.set.v1 share that Work. All original evidence deadlines
// bound the commit. It never changes or renews a session or security epoch.
func (s *OAuthFirstPasswordService) Set(ctx context.Context, r OAuthFirstPasswordRequest) (out OAuthFirstPasswordResult, err error) {
	if ctx == nil || s == nil || s.read == nil || s.read() == nil {
		return out, password.ErrPasswordWork
	}
	n := s.read()
	if !firstPasswordSelf(r.TenantID, r.UserID, r.Caller) {
		return out, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
		return out, password.ErrPasswordWork
	}
	ctx, cancel := context.WithTimeout(ctx, n.c.Repository.MaximumDuration)
	defer cancel()
	started := false
	var stopOriginal, stopEvidence context.CancelFunc
	defer func() {
		// Evaluate the actual operation deadline before cancelling either
		// derived context during cleanup.
		if stopOriginal != nil {
			defer stopOriginal()
		}
		if stopEvidence != nil {
			defer stopEvidence()
		}
		if recover() != nil {
			out, err = OAuthFirstPasswordResult{}, identity.UnavailableError{}
			if started {
				out = OAuthFirstPasswordResult{CommandID: r.CommandID, Outcome: identity.CommitOutcomeUnknown}
				err = identity.UnknownCommitError{CommandID: r.CommandID}
			}
		}
		if cause := identity.UncommittedCause(ctx, out.Outcome); cause != nil {
			err = cause
		}
		if err != nil {
			out.CredentialVersion = 0
		}
	}()
	p := &oauthFirstPasswordPhase{service: n, caller: r.Caller.Clone(), csrf: r.CSRFToken, origin: strings.Clone(r.Origin)}
	c, registry, err := n.coordinator(p)
	if err != nil {
		return out, err
	}
	b := n.binding(r.CommandID, r.TenantID, r.UserID)
	q := keyedFirstPasswordQuery(b)
	observed, err := c.ObserveCommandAdmission(ctx, q, n.planCaller(q, r.Caller, false))
	if err != nil {
		return out, err
	}
	if observed.Validate() != nil || !observed.Absent {
		return OAuthFirstPasswordResult{CommandID: r.CommandID, Outcome: identity.CommitOutcomeConflict}, identity.ConflictError{}
	}
	source, record, err := n.prepareOriginal(ctx, r, b)
	if err != nil {
		return out, err
	}
	p.original, p.record = source.Session, record
	spec, _ := p.original.Bindings()
	vector, _ := spec.Authority.Bindings()
	p.intent = kernel.FirstPasswordIntent{Credential: identity.CredentialRef{ID: n.c.CredentialID, TenantID: r.TenantID, UserID: r.UserID, Kind: identity.CredentialPassword, Owner: "identity/password", Version: 1}, Authority: kernel.UserAuthorityAdmission{UserAuthorityVersion: vector.User.Version, IdentifierAuthorityVersion: vector.Identifier.Version, CredentialAuthorityVersion: vector.Credential.Version}}
	fields, err := kernel.FirstPasswordFields(p.intent)
	if err != nil {
		return out, err
	}
	sourceFields, err := sessionpg.OriginalSessionFields(p.original)
	if err != nil {
		return out, err
	}
	digest, err := oauthFirstPasswordRecordDigest(record)
	if err != nil {
		return out, err
	}
	fields = append(fields, sourceFields...)
	fields = append(fields, identity.FeatureField{Name: "oauth-first-password.record", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, identity.FeatureField{Name: "oauth-first-password.origin", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: r.Origin}})
	p.scope = risk.Context{Tenant: string(r.TenantID), Operation: "identity.password.set", Attempt: string(r.CommandID)}
	p.until = source.ValidUntil()
	for _, until := range []time.Time{r.Proof.Proof.ExpiresAt, r.Proof.Proof.IssuedAt.Add(n.c.MaximumAge)} {
		if until.Before(p.until) {
			p.until = until
		}
	}
	ctx, cancelOriginal := context.WithDeadline(ctx, p.until)
	stopOriginal = cancelOriginal
	hash, err := p.prepareHash(ctx, r.Password)
	if err != nil {
		return out, err
	}
	for _, fact := range p.facts {
		if fact.ExpiresAt.Before(p.until) {
			p.until = fact.ExpiresAt
		}
	}
	if !n.c.Screening.Now().Before(p.until) {
		return out, identity.ForbiddenError{}
	}
	ctx, cancelEvidence := context.WithDeadline(ctx, p.until)
	stopEvidence = cancelEvidence
	command, err := identity.NewFeatureOAuthFirstPasswordCommand(identity.FeatureCommandSpec{Binding: b, Operation: kernel.OAuthFirstPasswordRegistration().Operation, Fields: fields}, hash, r.Session, r.Proof)
	if err != nil {
		return out, err
	}
	var primary time.Time
	if err := n.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&primary); err != nil {
		return out, readerFailure(ctx)
	}
	command, p.counters, err = n.c.Counters.PrepareCommandCounters(command, risk.Subject{User: string(r.UserID), Session: spec.SessionID, Network: r.Network}, primary.UTC())
	if err != nil {
		return out, err
	}
	p.expected = command
	declaration, err := resetServiceAuditDeclaration(b, kernel.OAuthFirstPasswordRegistration().Operation, registry.Descriptors(), "credential", 0, 1, primary)
	if err != nil {
		return out, err
	}
	declaration.Lifecycle.EventType, declaration.CommandCounters = "password.set.v1", &p.counters
	plan, err := c.PrepareCommandPlan(b, command, declaration)
	if err != nil {
		return out, err
	}
	started = true
	reservation, receipt, err := c.ReserveCommand(ctx, b, command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return oauthFirstPasswordReceipt(r.CommandID, receipt, err)
	}
	w, err := c.Begin(ctx, reservation)
	if err != nil {
		return OAuthFirstPasswordResult{CommandID: r.CommandID, Outcome: identity.CommitOutcomeUnknown}, err
	}
	defer c.Abort(w, identity.UnavailableError{})
	receipt, err = c.ApplyFeature(ctx, w, command)
	if err != nil {
		receipt, err = c.Abort(w, err)
	} else {
		receipt, err = c.Commit(w, receipt)
	}
	return oauthFirstPasswordReceipt(r.CommandID, receipt, err)
}

func oauthFirstPasswordReceipt(id identity.CommandID, receipt identity.CommandResult, err error) (OAuthFirstPasswordResult, error) {
	out := OAuthFirstPasswordResult{CommandID: id, Outcome: receipt.Outcome}
	if receipt.Outcome != identity.CommitOutcomeCommitted || err != nil {
		return out, err
	}
	if receipt.Validate() != nil || receipt.Binding.CommandID != id || receipt.Feature == nil || receipt.Feature.Operation != kernel.OAuthFirstPasswordRegistration().Operation || receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 1 {
		out.Outcome = identity.CommitOutcomeUnknown
		return out, identity.UnavailableError{}
	}
	out.CredentialVersion = 1
	return out, nil
}

// Recover reads/reconciles the exact original OAuth command under current query
// policy. It accepts no password, proof, cookie or source re-exchange. Missing or
// pending evidence never proves rollback or permits another first-password use.
func (s *OAuthFirstPasswordService) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (OAuthFirstPasswordResult, error) {
	if ctx == nil || s == nil || s.read == nil || s.read() == nil {
		return OAuthFirstPasswordResult{}, password.ErrPasswordWork
	}
	n := s.read()
	if !firstPasswordSelf(q.TenantID, q.UserID, caller) || q.OperationID != "identity.password.set" || q.ActorKind != authorization.SubjectUser || q.ActorID != identity.ActorID(q.UserID) || q.RecordID != string(n.c.CredentialID) {
		return OAuthFirstPasswordResult{}, password.ErrPasswordWork
	}
	c, _, err := n.coordinator(&oauthFirstPasswordPhase{service: n})
	if err != nil {
		return OAuthFirstPasswordResult{}, err
	}
	receipt, err := c.RecoverFeatureCommand(ctx, q, n.planCaller(q, caller, true))
	return oauthFirstPasswordReceipt(q.CommandID, receipt, err)
}

func (OAuthFirstPasswordConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.OAuthFirstPasswordConfig(redacted)"))
}
func (OAuthFirstPasswordConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (OAuthFirstPasswordConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (OAuthFirstPasswordRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.OAuthFirstPasswordRequest(redacted)"))
}
func (OAuthFirstPasswordRequest) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (OAuthFirstPasswordRequest) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (OAuthFirstPasswordService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.OAuthFirstPasswordService(redacted)"))
}
func (OAuthFirstPasswordService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (OAuthFirstPasswordService) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
