package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// FirstPasswordConfig explicitly enables initial-password creation for existing
// users authenticated by the native verified-email OTP source. CredentialID and
// PolicyID must equal the original FirstPasswordIssuer target and selected action
// policy. Screening must select identity.password.set, including HIBP and native
// command-reserved velocity. Coordinator's AdmissionPolicy independently decides
// the actual password action; QueryPolicy controls original receipt recovery.
// Install the selected kernel, password, MFA, OTP, counter, audit and lifecycle
// histories first. All dependencies remain caller-owned and concurrency-safe.
type FirstPasswordConfig struct {
	Repository        Config
	Coordinator       kernel.CoordinatorConfig
	Issuer            *otppg.FirstPasswordIssuer
	Counters          *riskpg.Repository
	Screening         password.HashPreparationConfig
	CredentialID      identity.CredentialID
	PolicyID          string
	AttemptKeyVersion uint32
}

// FirstPasswordRequest is one new logical submission. Allocate CommandID before
// calling Set and retain it with this exact scope for Recover after ambiguity.
// SendCommandID identifies the committed original native step-up issuance. Flow
// is the original authenticated bearer-only session, not a browser cookie.
// Caller and Network require trusted authentication/transport provenance.
// Password and Code are borrowed only during Set; destroy Password afterward.
// Never re-submit Set to resolve an existing command; Recover takes no secrets.
type FirstPasswordRequest struct {
	TenantID      identity.TenantID
	UserID        identity.UserID
	CommandID     identity.CommandID
	SendCommandID identity.CommandID
	Flow          otp.SendFlow
	Code          auth.OneTimeCode
	Password      primitive.Secret
	Caller        authorization.DecisionContext
	Network       string
}

// FirstPasswordResult exposes no verifier, code, session or replacement bearer.
// CredentialVersion is one only after the original known committed receipt.
// Unknown requires original-command recovery, never a new code comparison.
type FirstPasswordResult struct {
	CommandID         identity.CommandID
	Outcome           identity.CommitOutcome
	CredentialVersion uint64
	// Recovery is the existing code-free OTP attempt projection. Preserve it
	// with the original query even when the outcome or acknowledgement is lost.
	Recovery otp.CheckRecovery
}

// FirstPasswordService composes native initial material, counted/consuming OTP,
// current source/factor/action authority, durable counters, audit and lifecycle
// in the existing coordinator. It owns no transaction, journal, retry, session
// effect, goroutine or pool lifetime. Calls are independently concurrent-safe;
// the exact command and original deadlines remain invocation-local.
type FirstPasswordService struct {
	read func() *firstPasswordService
}

type firstPasswordService struct {
	pool       *database.Pool
	repository *Repository
	c          FirstPasswordConfig
}

// NewFirstPasswordService validates explicit native composition without IO,
// provider calls, password work or issuance. It cannot enable another source or
// weaken existing signup/change/reset profiles. Keep original keys and policies
// available for the supported original-command recovery interval.
func NewFirstPasswordService(pool *database.Pool, c FirstPasswordConfig) (*FirstPasswordService, error) {
	if c.Issuer == nil || c.Counters == nil || c.AttemptKeyVersion == 0 || !reauthenticationText(string(c.CredentialID), 128) || !reauthenticationText(c.PolicyID, 128) || c.Coordinator.AdmissionPolicy == nil || c.Coordinator.QueryPolicy == nil {
		return nil, password.ErrPasswordWork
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
	c.Coordinator.RetainedFingerprintKeys = maps.Clone(c.Coordinator.RetainedFingerprintKeys)
	admission, query := *c.Coordinator.AdmissionPolicy, *c.Coordinator.QueryPolicy
	c.Coordinator.AdmissionPolicy, c.Coordinator.QueryPolicy = &admission, &query
	n := &firstPasswordService{pool: pool, repository: r, c: c}
	otpOwner, err := c.Issuer.NewConfirmationRecoveryContributor()
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	if _, _, err = n.coordinator(&firstPasswordPhase{service: n}, otpOwner); err != nil {
		return nil, password.ErrPasswordWork
	}
	return &FirstPasswordService{read: func() *firstPasswordService { return n }}, nil
}

func (s *firstPasswordService) coordinator(p kernel.FirstPasswordContributor, otpOwner kernel.OTPExecutionContributor) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	if s == nil || p == nil || otpOwner == nil {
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
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, p, otpOwner, s.c.Counters})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(s.pool, registry, s.c.Coordinator)
	return coordinator, registry, err
}

func firstPasswordQuery(r FirstPasswordRequest, credential identity.CredentialID) identity.RecoveryQuery {
	return identity.RecoveryQuery{CommandID: r.CommandID, TenantID: r.TenantID, UserID: r.UserID, RecordID: string(credential), ActorID: identity.ActorID(r.UserID), ActorKind: authorization.SubjectUser, OperationID: "identity.password.set"}
}

// Set authenticates the committed original issuance and bearer, independently
// authorizes the actual action, reads known-empty MFA and screens/hashes before
// any transaction. Native early admission precedes both wrong-code charging and
// correct-code reservation. Actual material/reference, OTP finalization, audit
// and lifecycle share the sole protected Work. Existing sessions and security
// epochs are neither replaced nor renewed. Each original provider/challenge
// deadline bounds all later work, including commit; recovery never hashes again.
func (s *FirstPasswordService) Set(ctx context.Context, r FirstPasswordRequest) (out FirstPasswordResult, err error) {
	if ctx == nil || s == nil || s.read == nil {
		return out, password.ErrPasswordWork
	}
	n := s.read()
	if !firstPasswordSelf(r.TenantID, r.UserID, r.Caller) || r.CommandID == r.SendCommandID {
		return out, identity.ForbiddenError{}
	}
	if _, e := identity.ParseCommandID(string(r.CommandID)); e != nil {
		return out, password.ErrPasswordWork
	}
	ctx, cancel := context.WithTimeout(ctx, n.c.Repository.MaximumDuration)
	defer cancel()
	started := false
	var recovery otp.CheckRecovery
	var stopEvidence context.CancelFunc
	defer func() {
		// Inspect the original evidence deadline before releasing its context;
		// cleanup must not turn a known committed receipt into cancellation.
		if stopEvidence != nil {
			defer stopEvidence()
		}
		if recover() != nil {
			out, err = FirstPasswordResult{}, identity.UnavailableError{}
			if started {
				out = FirstPasswordResult{CommandID: r.CommandID, Outcome: identity.CommitOutcomeUnknown}
				err = identity.UnknownCommitError{CommandID: r.CommandID}
			}
		}
		if cause := identity.UncommittedCause(ctx, out.Outcome); cause != nil {
			err = cause
		}
		if err != nil {
			out.CredentialVersion = 0
		}
		if started {
			out.CommandID, out.Recovery = r.CommandID, recovery
		}
	}()
	q := firstPasswordQuery(r, n.c.CredentialID)
	p := &firstPasswordPhase{service: n, caller: r.Caller.Clone()}
	recoveryOTP, err := n.c.Issuer.NewConfirmationRecoveryContributor()
	if err != nil {
		return out, err
	}
	observer, _, err := n.coordinator(p, recoveryOTP)
	if err != nil {
		return out, err
	}
	observed, err := observer.ObserveCommandAdmission(ctx, q, n.planCaller(q, r.Caller, false))
	if err != nil {
		return out, err
	}
	if observed.Validate() != nil || !observed.Absent {
		return FirstPasswordResult{CommandID: r.CommandID, Outcome: identity.CommitOutcomeConflict}, identity.ConflictError{}
	}
	p.confirmation, err = n.c.Issuer.ResolveConfirmation(ctx, otppg.FirstPasswordConfirmationRequest{TenantID: r.TenantID, UserID: r.UserID, Caller: r.Caller, Flow: r.Flow, SendCommandID: r.SendCommandID})
	if err != nil {
		return out, err
	}
	authority, err := p.confirmation.OriginalAuthority()
	if err != nil {
		return out, err
	}
	p.intent = kernel.FirstPasswordIntent{Credential: identity.CredentialRef{ID: n.c.CredentialID, TenantID: r.TenantID, UserID: r.UserID, Kind: identity.CredentialPassword, Owner: "identity/password", Version: 1}, Authority: authority}
	op := kernel.FirstPasswordRegistration().Operation
	b := identity.CommandBinding{CommandID: r.CommandID, TenantID: r.TenantID, UserID: r.UserID, RecordID: string(n.c.CredentialID), ActorID: identity.ActorID(r.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: n.c.PolicyID, PolicyVersion: n.c.Coordinator.AdmissionPolicy.PolicyVersion, CorrelationID: string(r.CommandID)}
	if err = n.authorize(ctx, r.Caller, b); err != nil {
		return out, err
	}
	p.factorVersion, p.enrolled, err = mfapg.ReadPasswordSigninFactors(ctx, n.pool, r.TenantID, r.UserID, min(n.c.Repository.MaximumDuration, 5*time.Second))
	if err != nil {
		return out, err
	}
	if p.factorVersion == 0 || p.enrolled {
		return out, identity.ForbiddenError{}
	}
	fields, err := kernel.FirstPasswordFields(p.intent)
	if err != nil {
		return out, err
	}
	sourceFields, err := p.confirmation.SourceFields()
	if err != nil {
		return out, err
	}
	fields = append(fields, sourceFields...)
	fields = append(fields, identity.FeatureField{Name: "password.factor-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.factorVersion}})
	kind, sessionID, bearer, err := r.Flow.Bindings()
	if err != nil || kind != otp.FlowAuthorizationAuthenticatedSession {
		return out, identity.ForbiddenError{}
	}
	p.scope = risk.Context{Tenant: string(r.TenantID), Operation: risk.Action(op.OperationID), Attempt: string(r.CommandID)}
	hash, err := p.prepareHash(ctx, r.Password)
	if err != nil {
		return out, err
	}
	_, until, err := p.confirmation.Timeline()
	if err != nil {
		return out, err
	}
	for _, fact := range p.facts {
		if fact.ExpiresAt.Before(until) {
			until = fact.ExpiresAt
		}
	}
	if !n.c.Screening.Now().Before(until) {
		return out, identity.ForbiddenError{}
	}
	ctx, stop := context.WithDeadline(ctx, until)
	stopEvidence = stop
	command, err := identity.NewFeaturePasswordFirstSetCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields}, hash, r.Code, bearer)
	if err != nil {
		return out, err
	}
	var primary time.Time
	if err = n.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&primary); err != nil {
		return out, readerFailure(ctx)
	}
	command, p.counters, err = n.c.Counters.PrepareCommandCounters(command, risk.Subject{User: string(r.UserID), Session: sessionID, Network: r.Network}, primary.UTC())
	if err != nil {
		return out, err
	}
	command, p.otp, err = p.confirmation.Prepare(ctx, n.pool, command, n.c.AttemptKeyVersion)
	if err != nil {
		return out, err
	}
	p.expected = command
	coordinator, registry, err := n.coordinator(p, p.confirmation.Contributor())
	if err != nil {
		return out, err
	}
	declaration, err := resetServiceAuditDeclaration(b, op, registry.Descriptors(), "credential", 0, 1, primary)
	if err != nil {
		return out, err
	}
	declaration.Lifecycle.EventType = "password.set.v1"
	declaration.OTP, declaration.CommandCounters = &p.otp, &p.counters
	plan, err := coordinator.PrepareOTPReservationPlan(b, command, declaration)
	if err != nil {
		return out, err
	}
	recovery, err = otp.NewCheckRecovery(otp.CheckRecoveryBindings{SendCommandID: r.SendCommandID, Attempt: otp.AttemptRecoveryIdentity{CommandID: r.CommandID, TenantID: r.TenantID, AttemptID: otp.AttemptID(p.otp.AttemptID), Fingerprint: otp.AttemptFingerprint(base64.RawURLEncoding.EncodeToString(p.otp.AttemptFingerprint[:])), FingerprintKeyVersion: p.otp.FingerprintKeyVersion}, ExpectedVersion: p.otp.ExpectedVersion, DigestKeyVersion: p.otp.DigestKeyVersion, ScopeDigest: p.otp.ScopeDigest})
	if err != nil || p.otp.ChallengeID != string(r.SendCommandID) {
		return out, password.ErrPasswordWork
	}
	started = true
	// Wrong submissions are durably charged by the native owner. Correct ones
	// leave no denial command and continue through the same original command.
	denied, denyErr := coordinator.RecordOTPAttemptDenial(ctx, b, command, plan)
	var conflict identity.ConflictError
	if denied.Outcome != identity.CommitOutcomeConflict || !errors.As(denyErr, &conflict) {
		return firstPasswordReceipt(r.CommandID, denied, denyErr)
	}
	reservation, receipt, err := coordinator.ReserveOTPCommand(ctx, b, command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return firstPasswordReceipt(r.CommandID, receipt, err)
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return FirstPasswordResult{CommandID: r.CommandID, Outcome: identity.CommitOutcomeUnknown}, err
	}
	defer coordinator.Abort(w, identity.UnavailableError{})
	receipt, err = coordinator.ApplyFeature(ctx, w, command)
	if err != nil {
		receipt, err = coordinator.Abort(w, err)
	} else {
		receipt, err = coordinator.Commit(w, receipt)
	}
	return firstPasswordReceipt(r.CommandID, receipt, err)
}

func firstPasswordSelf(tenant identity.TenantID, user identity.UserID, caller authorization.DecisionContext) bool {
	if caller.Validate() != nil || len(caller.Request.Attributes) > 64 || len(caller.Request.Subject.Groups) > 64 || len(caller.Request.Subject.Attributes) > 64 || len(caller.Request.Resource.Attributes) > 64 || len(caller.Request.Environment.Attributes) > 64 {
		return false
	}
	return tenant != "" && user != "" && caller.Request.Tenant == authorization.TenantID(tenant) && caller.Request.Subject.Kind == authorization.SubjectUser && caller.Request.Subject.ID == authorization.SubjectID(user)
}

func (s *firstPasswordService) planCaller(q identity.RecoveryQuery, caller authorization.DecisionContext, recovery bool) authorization.DecisionContext {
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

func firstPasswordReceipt(id identity.CommandID, receipt identity.CommandResult, err error) (FirstPasswordResult, error) {
	out := FirstPasswordResult{CommandID: id, Outcome: receipt.Outcome}
	if receipt.Outcome != identity.CommitOutcomeCommitted || err != nil {
		return out, err
	}
	if receipt.Validate() != nil || receipt.Binding.CommandID != id || receipt.Feature == nil || receipt.Feature.Operation != kernel.FirstPasswordRegistration().Operation || receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 1 {
		out.Outcome = identity.CommitOutcomeUnknown
		return out, identity.UnavailableError{}
	}
	out.CredentialVersion = 1
	return out, err
}

// Recover reads/reconciles the exact original command under current scoped
// query policy. No bearer, password, code, providers, new challenge version or
// renewed freshness is accepted. Missing evidence remains unknown; current
// password absence is never treated as proof that this command did not commit.
func (s *FirstPasswordService) Recover(ctx context.Context, q identity.RecoveryQuery, original otp.CheckRecovery, caller authorization.DecisionContext) (FirstPasswordResult, error) {
	if ctx == nil || s == nil || s.read == nil || q.OperationID != "identity.password.set" || !firstPasswordSelf(q.TenantID, q.UserID, caller) || q.ActorKind != authorization.SubjectUser || q.ActorID != identity.ActorID(q.UserID) {
		return FirstPasswordResult{}, password.ErrPasswordWork
	}
	n := s.read()
	if q.RecordID != string(n.c.CredentialID) {
		return FirstPasswordResult{}, password.ErrPasswordWork
	}
	b, err := original.Bindings()
	if err != nil || b.Attempt.CommandID != q.CommandID || b.Attempt.TenantID != q.TenantID {
		return FirstPasswordResult{}, password.ErrPasswordWork
	}
	fingerprint, err := base64.RawURLEncoding.Strict().DecodeString(string(b.Attempt.Fingerprint))
	defer clear(fingerprint)
	if err != nil || len(fingerprint) != 32 {
		return FirstPasswordResult{}, password.ErrPasswordWork
	}
	plan := kernel.OTPAttemptPlan{AttemptID: string(b.Attempt.AttemptID), AttemptFingerprint: [32]byte(fingerprint), FingerprintKeyVersion: b.Attempt.FingerprintKeyVersion, ChallengeID: string(b.SendCommandID), ScopeDigest: b.ScopeDigest, DigestKeyVersion: b.DigestKeyVersion, ExpectedVersion: b.ExpectedVersion, Mode: kernel.OTPConsume}
	ctx, stop := context.WithTimeout(ctx, n.c.Repository.MaximumDuration)
	defer stop()
	otpOwner, err := n.c.Issuer.NewConfirmationRecoveryContributor()
	if err != nil {
		return FirstPasswordResult{}, err
	}
	c, _, err := n.coordinator(&firstPasswordPhase{service: n}, otpOwner)
	if err != nil {
		return FirstPasswordResult{}, err
	}
	receipt, err := c.RecoverOTPFeatureCommand(ctx, q, plan, n.planCaller(q, caller, true))
	out, err := firstPasswordReceipt(q.CommandID, receipt, err)
	out.Recovery = original
	return out, err
}

func (FirstPasswordConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.FirstPasswordConfig(redacted)"))
}
func (FirstPasswordConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (FirstPasswordConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (FirstPasswordRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.FirstPasswordRequest(redacted)"))
}
func (FirstPasswordRequest) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (FirstPasswordRequest) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (FirstPasswordService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.FirstPasswordService(redacted)"))
}
func (FirstPasswordService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (FirstPasswordService) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// This policy is independently invoked before preparation and in every native
// early/Apply/final callback. It is not the OTP send decision or a saved Allow.
func (s *firstPasswordService) authorize(ctx context.Context, caller authorization.DecisionContext, b identity.CommandBinding) error {
	if !firstPasswordSelf(b.TenantID, b.UserID, caller) {
		return identity.ForbiddenError{}
	}
	p := s.c.Coordinator.AdmissionPolicy
	dc := caller.Clone()
	dc.PolicyRevision = authorization.Revision(p.PolicyVersion)
	dc.Request.Action = "identity.password.set"
	dc.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID), Attributes: authorization.Attributes{"identity.otp.first-password.target": authorization.StringValue(b.RecordID)}}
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

// Preserve the genuine original session projection without accepting a body
// session ID as independent authority. Native confirmation has authenticated it.
func firstPasswordOriginalSession(spec identity.FeatureCommandSpec) error {
	var fields []identity.FeatureField
	for _, field := range spec.Fields {
		if strings.HasPrefix(field.Name, "source-session.") {
			fields = append(fields, field)
		}
	}
	_, err := sessionpg.OriginalSessionFromFields(spec.Binding.TenantID, spec.Binding.UserID, fields)
	return err
}
