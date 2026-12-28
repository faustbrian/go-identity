package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strings"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth/onetap"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
)

// OneTapLinkCompletionConfig selects completion of the link start owner's
// signed-in flows. FlowKeys is the bounded versioned set of retained
// browser-flow keys of that start owner's issuance.
type OneTapLinkCompletionConfig struct {
	ConfigurationID string
	FlowKeys        map[uint32]session.DigestKey
}

// OneTapLinkCompletionService links a previously unseen provider subject to the
// signed-in user who started the original link flow. It issues no session.
// Borrowed dependencies must outlive calls; it starts no resources.
type OneTapLinkCompletionService struct {
	start     *OneTapStartService
	config    OneTapLinkCompletionConfig
	profile   [32]byte
	validator oneTapCallbackValidator
}

// NewAssertionOneTapLinkCompletionService freezes the link callback for an
// owner made by NewAssertionOneTapLinkStartService, without I/O or entropy.
func NewAssertionOneTapLinkCompletionService(start *OneTapStartService, c OneTapLinkCompletionConfig) (*OneTapLinkCompletionService, error) {
	invalid := identity.InvalidInputError{Field: "oauth_onetap_link_completion"}
	if start == nil || start.config == nil || start.link == nil || start.credentialProfile != oneTapSignedAssertion || start.selected.Mode != session.PreAuthProviderCallback ||
		!rpASCII(c.ConfigurationID, 1, 128) || len(c.FlowKeys) < 1 || len(c.FlowKeys) > 32 {
		return nil, invalid
	}
	for version := range c.FlowKeys {
		if version == 0 {
			return nil, invalid
		}
	}
	base := start.config()
	validator, err := onetap.NewAssertionValidator(onetap.AssertionConfig{Provider: base.Provider, TenantID: base.TenantID, Origin: base.Issuance.Origin, PolicyID: base.Issuance.PolicyID, PolicyVersion: base.Issuance.PolicyVersion, Clock: base.Issuance.Clock})
	if err != nil {
		return nil, invalid
	}
	frame, err := json.Marshal(struct {
		Start   [32]byte
		ID, Use string
	}{start.profile, c.ConfigurationID, "onetap-signed-assertion-link-callback-v1"})
	if err != nil {
		return nil, invalid
	}
	defer clear(frame)
	c.ConfigurationID, c.FlowKeys = strings.Clone(c.ConfigurationID), maps.Clone(c.FlowKeys)
	s := &OneTapLinkCompletionService{start: start, config: c, profile: sha256.Sum256(frame), validator: oneTapAssertionValidator{validator}}
	if _, err := s.coordinator(&oneTapLinkCallbackPhase{service: s}); err != nil {
		return nil, invalid
	}
	return s, nil
}

// OneTapLinkCallbackRequest borrows the signed-in browser's original session
// bearer and CSRF token, the original link flow cookie and one direct
// assertion for the synchronous call. Network and Device come from trusted
// transport. Do not retain, log or mutate input while Link runs.
type OneTapLinkCallbackRequest struct {
	FlowID     identity.PreAuthTransactionID
	FlowCookie auth.BearerCredential
	Session    auth.BearerCredential
	CSRFToken  session.CSRFToken
	Callback   onetap.AssertionCallback
	Network    netip.Addr
	Device     string
}

// OneTapLinkCallbackResult is the original link command's outcome. Replayed
// is false only when this call applied the link itself; RecoverLink always
// reports true. RetryAfter is the coordinator's hint for a retryable outcome.
// No session or other credential is delivered.
type OneTapLinkCallbackResult struct {
	CommandID  identity.CommandID
	Outcome    identity.CommitOutcome
	Replayed   bool
	RetryAfter time.Duration
}

func (s *OneTapLinkCompletionService) coordinator(p *oneTapLinkCallbackPhase) (*kernel.Coordinator, error) {
	a, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	l, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.start.directory, a, l, p, capabilitypg.NewParticipant()})
	if err != nil {
		return nil, err
	}
	p.registry = registry
	return kernel.NewCoordinator(s.start.pool, registry, s.start.config().Coordinator)
}

// Link authenticates the original fresh session, its CSRF token, the original
// link flow cookie and the submitted assertion, then links the asserted
// provider subject to that session's own user, consuming the flow and its
// one-use grant atomically. The flow must have been started by the same user;
// a subject linked anywhere in the tenant or retired is refused. Credentials
// are single use: once a link commits, its flow is consumed and its grant
// erased, so a retry is refused and never links twice. After an unknown
// outcome or a lost response, use LinkRecoveryQuery and RecoverLink, not
// another Link.
func (s *OneTapLinkCompletionService) Link(ctx context.Context, r OneTapLinkCallbackRequest) (out OneTapLinkCallbackResult, err error) {
	if ctx == nil || s == nil || s.start == nil || s.start.link == nil {
		return out, identity.InvalidInputError{Field: "oauth_onetap_link_callback"}
	}
	c := s.start.config()
	x := oneTapSubmittedCallback{Origin: r.Callback.Origin, CSRFCookies: r.Callback.CSRFCookies, CSRFBody: r.Callback.CSRFBody, Credential: r.Callback.Assertion}
	if x.Origin != c.Issuance.Origin || len(x.CSRFCookies) != 1 || len(x.CSRFBody) != 1 ||
		len(x.CSRFCookies[0]) < 1 || len(x.CSRFCookies[0]) > 1024 || len(x.CSRFBody[0]) < 1 || len(x.CSRFBody[0]) > 1024 ||
		len(x.Credential.IDToken) == 0 || len(x.Credential.IDToken) > c.Provider.Profile().MaxTokenBytes ||
		(!r.Network.IsValid() && r.Device == "") || r.Network.Zone() != "" || len(r.Device) > 128 {
		return out, identity.ForbiddenError{}
	}
	csrfCookie, csrfBody := sha256.Sum256([]byte(x.CSRFCookies[0])), sha256.Sum256([]byte(x.CSRFBody[0]))
	if subtle.ConstantTimeCompare(csrfCookie[:], csrfBody[:]) != 1 {
		return out, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			out, err = OneTapLinkCallbackResult{CommandID: out.CommandID, Outcome: out.Outcome}, identity.UnavailableError{}
		}
	}()
	if err := s.start.refuseClaimedProviderProfile(ctx); err != nil {
		return out, err
	}
	readStarted := c.Issuance.Clock.Now().UTC().Truncate(time.Microsecond)
	p, err := s.authenticate(ctx, r, x, readStarted)
	if err != nil {
		return out, err
	}
	defer func() {
		//glippy:ignore context/no-background -- proof destruction must run even after the caller is cancelled.
		_ = p.grant.Proof.Transfer(context.WithoutCancel(ctx), func(context.Context, []byte) error { return nil })
	}()
	coordinator, err := s.coordinator(p)
	if err != nil {
		return out, err
	}
	plan, err := p.plan()
	if err != nil {
		return out, err
	}
	plan, err = coordinator.PrepareFeaturePreparationPlan(p.original, plan)
	if err != nil {
		return out, err
	}
	out.CommandID = p.binding.CommandID
	receipt, err := coordinator.ExecutePreparedFeature(ctx, p.original, plan)
	out.Outcome, out.RetryAfter = receipt.Outcome, receipt.RetryAfter
	out.Replayed = !p.applied
	return out, err
}

// authenticate proves, outside SQL and before any reservation, that the
// session, its CSRF token, the flow cookie and the grant all belong to the
// same signed-in user, and freezes that original evidence into the command.
func (s *OneTapLinkCompletionService) authenticate(ctx context.Context, r OneTapLinkCallbackRequest, x oneTapSubmittedCallback, readStarted time.Time) (*oneTapLinkCallbackPhase, error) {
	start := s.start
	c := start.config()
	link, err := start.authenticateLinkSession(ctx, c.TenantID, r.Session, r.CSRFToken)
	if err != nil {
		return nil, err
	}
	record, original, digest, err := start.readOneTapCallbackBrowser(ctx, r.FlowID, r.FlowCookie, s.config.FlowKeys)
	if err != nil {
		return nil, err
	}
	// The flow must commit to this session's own user before its grant is
	// even opened; another user's flow is refused here.
	want := session.OneTapLinkSubjectCommitment(c.TenantID, link.user, original.Transaction.Binding.ID)
	got := original.Transaction.Binding.Intent.InitiatingSubject
	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		return nil, identity.ForbiddenError{}
	}
	grant, err := start.loadOneTapLinkCallbackGrant(ctx, original, link.user)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			//glippy:ignore context/no-background -- proof destruction must run even after the caller is cancelled.
			_ = grant.Proof.Transfer(context.WithoutCancel(ctx), func(context.Context, []byte) error { return nil })
		}
	}()
	b, err := oneTapLinkCallbackBinding(grant.Original)
	if err != nil {
		return nil, err
	}
	proof, err := start.issuer.PrepareOneTapLinkCallbackConsumption(ctx, grant.Original, grant.Proof, grant.Grant.ReplayKeyVersion)
	if err != nil {
		return nil, err
	}
	if proof != grant.Grant {
		return nil, identity.ForbiddenError{}
	}
	q := kernel.DirectoryAuthorityQuery{GlobalAuthorityID: c.GlobalAuthorityID, TenantID: b.TenantID}
	directory, err := start.directory.GetDirectoryAuthority(ctx, q)
	if err != nil {
		return nil, err
	}
	// The start's authority must still be current: a global or tenant
	// advance after it, such as a compromise or logout, ends the flow.
	if !directory.Enabled || directory.GlobalVersion != grant.GlobalVersion || directory.TenantVersion != grant.TenantVersion {
		return nil, identity.ForbiddenError{}
	}
	sessionDirectory, actor, policy, err := sessionpg.OriginalSessionAdmission(start.link.session.Profile, link.observed, b)
	if err != nil {
		return nil, err
	}
	// Enrollment after the start is refused here and fenced again in Work.
	factors, err := mfapg.ReadOneTapLinkFactors(ctx, start.pool, b.TenantID, b.UserID, min(c.MaximumDuration, 5*time.Second))
	if err != nil {
		return nil, err
	}
	sessionFields, err := sessionpg.OriginalSessionFields(link.observed)
	if err != nil {
		return nil, err
	}
	intent := oneTapSubmittedCallbackIntent(c.IntentKey, digest, x)
	fields := []identity.FeatureField{
		{Name: "onetap.link.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: intent[:]}},
		{Name: "onetap.link.profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: s.profile[:]}},
		{Name: "onetap.link.directory.global", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: directory.GlobalVersion}},
		{Name: "onetap.link.directory.tenant", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: directory.TenantVersion}},
		{Name: "onetap.link.factor-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: factors.Version()}},
	}
	fields = append(fields, sessionFields...)
	cmd, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: b, Operation: kernel.OneTapLinkCallbackOperation(), Fields: fields}, r.Session)
	if err != nil {
		return nil, err
	}
	ok = true
	return &oneTapLinkCallbackPhase{service: s, request: r, submitted: x, original: cmd, binding: b, browser: record, browserSpec: original, cookie: digest,
		grant: grant, link: link, readStarted: readStarted, factorVersion: factors.Version(), actor: actor, policy: policy, sessionDirectory: sessionDirectory,
		directory: kernel.DirectoryAuthorityAdmission{Query: q, GlobalVersion: directory.GlobalVersion, TenantVersion: directory.TenantVersion}}, nil
}

// LinkRecoveryQuery derives the exact link callback command for flow and user
// from the original start command stored in the flow's grant custody row,
// whether or not that grant was erased. It needs no browser, provider or
// session credential and is not proof that user started the flow: another
// user derives a different command with no outcome. It grants no recovery
// authority; RecoverLink authorizes the caller. A flow without custody from
// this owner is Forbidden.
func (s *OneTapLinkCompletionService) LinkRecoveryQuery(ctx context.Context, flow identity.PreAuthTransactionID, user identity.UserID) (identity.RecoveryQuery, error) {
	if ctx == nil || s == nil || s.start == nil || s.start.link == nil || user == "" {
		return identity.RecoveryQuery{}, identity.InvalidInputError{Field: "oauth_onetap_link_recovery"}
	}
	c := s.start.config()
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(flow))
	if err != nil || len(id) != 16 {
		return identity.RecoveryQuery{}, identity.ForbiddenError{}
	}
	bounded, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	var command []byte
	err = s.start.pool.Raw().QueryRow(bounded, `SELECT origin_command_id FROM `+rpQuotedSchema(c.Schema)+`.onetap_callback_grants
 WHERE tenant_id=$1 AND flow_id=$2 AND origin_operation=$3`, string(c.TenantID), id, oneTapStartOperationID).Scan(&command)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.RecoveryQuery{}, identity.ForbiddenError{}
	}
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return identity.RecoveryQuery{}, cause
		}
		return identity.RecoveryQuery{}, identity.UnavailableError{}
	}
	if len(command) != 16 {
		return identity.RecoveryQuery{}, identity.UnavailableError{}
	}
	op := kernel.OneTapLinkStartOperation()
	startID := identity.CommandID(base64.RawURLEncoding.EncodeToString(command))
	start := identity.CommandBinding{CommandID: startID, CorrelationID: string(startID), TenantID: c.TenantID, UserID: user, ActorID: identity.ActorID(user),
		ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: string(flow), PolicyID: c.Issuance.PolicyID, PolicyVersion: c.Issuance.PolicyVersion}
	b, err := oneTapLinkCallbackBinding(start)
	if err != nil {
		return identity.RecoveryQuery{}, err
	}
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind,
		OperationID: b.OperationID, RecordID: b.RecordID}, nil
}

// RecoverLink returns the historical outcome of the link callback command named
// by q, normally from LinkRecoveryQuery. The coordinator authorizes caller on
// the query's user resource under current recovery policy; a query for another
// user's command is Forbidden. A command with no journaled outcome returns the
// coordinator's not-found error. It needs no browser, provider or session
// credential, and it links nothing.
func (s *OneTapLinkCompletionService) RecoverLink(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (OneTapLinkCallbackResult, error) {
	if ctx == nil || s == nil || s.start == nil || s.start.link == nil {
		return OneTapLinkCallbackResult{}, identity.InvalidInputError{Field: "oauth_onetap_link_recovery"}
	}
	c := s.start.config()
	if q.OperationID != oneTapCallbackPurpose || q.TenantID != c.TenantID || q.ActorKind != authorization.SubjectUser || q.UserID == "" ||
		string(q.ActorID) != string(q.UserID) || q.AnonymousFlowID != "" || q.RecordID == "" || q.LinkMode != 0 {
		return OneTapLinkCallbackResult{}, identity.ForbiddenError{}
	}
	ctx, stop := context.WithTimeout(ctx, c.MaximumDuration)
	defer stop()
	coordinator, err := s.coordinator(&oneTapLinkCallbackPhase{service: s})
	if err != nil {
		return OneTapLinkCallbackResult{}, err
	}
	receipt, err := coordinator.RecoverFeatureCommand(ctx, q, caller)
	if receipt.Binding.CommandID == "" {
		return OneTapLinkCallbackResult{}, err
	}
	if receipt.Feature == nil || receipt.Feature.Operation != kernel.OneTapLinkCallbackOperation() || receipt.Binding.UserID != q.UserID || receipt.Binding.RecordID != q.RecordID {
		return OneTapLinkCallbackResult{}, identity.UnavailableError{}
	}
	return OneTapLinkCallbackResult{CommandID: receipt.Binding.CommandID, Outcome: receipt.Outcome, Replayed: true, RetryAfter: receipt.RetryAfter}, err
}

func (OneTapLinkCompletionConfig) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[REDACTED]")) }
func (OneTapLinkCompletionConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OneTapLinkCompletionConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OneTapLinkCallbackRequest) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[REDACTED]")) }
func (OneTapLinkCallbackRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (OneTapLinkCallbackRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// RecoverFlowLink resolves a link callback whose answer was lost or unknown
// for the browser that holds the original link flow cookie. The link itself
// advances the linking user's credential authority, which ends the session
// that started it, so recovery proves possession of the flow instead: the
// cookie must match the flow's stored digest within its original lifetime,
// and the flow's initiating-subject commitment must name the user its grant
// recorded. It then returns RecoverLink's historical outcome for that user's
// link of the flow, authorized as that user. It needs no session, provider or
// assertion, and it links nothing; an expired or foreign flow is Forbidden.
func (s *OneTapLinkCompletionService) RecoverFlowLink(ctx context.Context, flow identity.PreAuthTransactionID, cookie auth.BearerCredential) (OneTapLinkCallbackResult, error) {
	if ctx == nil || s == nil || s.start == nil || s.start.link == nil || s.start.config == nil {
		return OneTapLinkCallbackResult{}, identity.InvalidInputError{Field: "oauth_onetap_link_recovery"}
	}
	c := s.start.config()
	bounded, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	_, original, _, err := s.start.readOneTapCallbackBrowser(bounded, flow, cookie, s.config.FlowKeys)
	if err != nil {
		return OneTapLinkCallbackResult{}, err
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(flow))
	if err != nil || len(id) != 16 {
		return OneTapLinkCallbackResult{}, identity.ForbiddenError{}
	}
	var user *string
	if err := s.start.pool.Raw().QueryRow(bounded, `SELECT origin_user_id FROM `+rpQuotedSchema(c.Schema)+`.onetap_callback_grants
 WHERE tenant_id=$1 AND flow_id=$2 AND origin_operation=$3`, string(c.TenantID), id, oneTapStartOperationID).Scan(&user); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return OneTapLinkCallbackResult{}, identity.ForbiddenError{}
		}
		if cause := identity.CallerCause(bounded); cause != nil {
			return OneTapLinkCallbackResult{}, cause
		}
		return OneTapLinkCallbackResult{}, identity.UnavailableError{}
	}
	if user == nil || *user == "" || original.Transaction.Binding.Intent.InitiatingSubject != session.OneTapLinkSubjectCommitment(c.TenantID, identity.UserID(*user), flow) {
		return OneTapLinkCallbackResult{}, identity.ForbiddenError{}
	}
	owner := identity.UserID(*user)
	q, err := s.LinkRecoveryQuery(bounded, flow, owner)
	if err != nil {
		return OneTapLinkCallbackResult{}, err
	}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(c.Issuance.PolicyVersion), Request: authorization.Request{Tenant: authorization.TenantID(c.TenantID),
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(owner)}, Action: oneTapCallbackPurpose,
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(owner)}, Environment: authorization.Environment{Time: c.Issuance.Clock.Now().UTC()}}}
	return s.RecoverLink(bounded, q, caller)
}
