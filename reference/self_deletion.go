package reference

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// SelfDeletionConfiguration selects the fresh single-factor password-cookie
// self-service deletion profile (docs/deletion.md). PolicyID binds every
// command, with the PasswordVerification coordinator's admission policy
// version. ConsumerContracts is the complete
// 29-entry identity_delete manifest (identity.DeletionConsumers) and
// RetentionPolicyVersion the retention policy every request names.
// ProofAudience is the PasswordVerification target audience for action
// identity.deletion.request, and ProofMaximumAge (at most five minutes) its
// freshness. Capability is the one-use confirmation issuer; its audience is
// the confirmation audience. KeyAuthority derives command IDs from request
// keys in a domain of its own. HTTP optionally selects the two routes. It
// requires Session, PasswordVerification with cookie CSRF keys and
// UserAnonymization, whose privacy fence the deletion schema builds on.
// Organizations declares, as for administrator user deletion, how the
// sole-owner check sees organizations; zero is invalid. Both deletions use
// the same ownership port, so the sole owner of an organization in any state
// is refused by either.
type SelfDeletionConfiguration struct {
	PolicyID               string
	RetentionPolicyVersion uint64
	ConsumerContracts      map[string]kernel.StatusConsumerContract
	ProofAudience          string
	ProofMaximumAge        time.Duration
	Capability             capabilitypg.IssuerConfig
	KeyAuthority           [32]byte
	HTTP                   *SelfDeletionHTTPConfiguration
	Organizations          AdminUserDeleteOrganizations
}

// SelfDeletionHTTPConfiguration selects POST /v1/deletion/request and POST
// /v1/deletion/confirm on the session feature for one exact HTTPS origin.
type SelfDeletionHTTPConfiguration struct {
	Origin identityhttp.Origin
}

// Format redacts capability and key custody.
func (SelfDeletionConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.SelfDeletionConfiguration(redacted)")
}

// MarshalJSON denies implicit configuration export.
func (SelfDeletionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text/map-key export.
func (SelfDeletionConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

const (
	// The labels keep command IDs derived from KeyAuthority apart from any
	// other HMAC use of it.
	selfDeletionRequestKeyLabel = "identity.deletion.request.v1"
	selfDeletionConfirmKeyLabel = "identity.deletion.confirm.v1"
	selfDeletionPasswordFirst   = 10510
)

type selfDeletionState struct {
	policyID      string
	policyVersion uint64
	retention     uint64
	manifest      [32]byte
	keyAuthority  [32]byte
	revision      authorization.Revision
	pool          *database.Pool
	domain        *kernel.Repository
	issuer        *capabilitypg.Issuer
	service       *kernel.DeletionService[passwordpg.DeletionPrimaryRequest]
	sessions      *session.SessionService
	proofs        auth.ReauthenticationSource
	http          *SelfDeletionHTTPConfiguration
	organizations AdminUserDeleteOrganizations
}

func validateSelfDeletionSelection(c StoreConfiguration) error {
	d := c.SelfDeletion
	if d == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_self_deletion"}
	if c.Session == nil || c.PasswordVerification == nil || len(c.PasswordVerification.CSRFKeys) == 0 || c.UserAnonymization == nil || c.OTP == nil ||
		c.PasswordVerification.Native.Coordinator.AdmissionPolicy == nil || d.PolicyID == "" || d.RetentionPolicyVersion == 0 || d.ProofAudience == "" || d.ProofMaximumAge <= 0 || d.ProofMaximumAge > 5*time.Minute ||
		d.KeyAuthority == ([32]byte{}) || len(d.ConsumerContracts) != len(identity.DeletionConsumers()) ||
		d.Organizations != OrganizationsShared && d.Organizations != OrganizationsAbsent || d.Organizations == OrganizationsAbsent && c.Organization != nil ||
		d.HTTP != nil && (d.HTTP.Origin == "" || c.HTTPSession == nil || c.HTTPSession.Transport != session.CredentialCookie || c.HTTPRate == nil) {
		return invalid
	}
	if _, err := kernel.DeletionConsumerManifestDigest(d.ConsumerContracts); err != nil {
		return invalid
	}
	// Journal reads and admission decide under the verification's own
	// authorization service and one policy version.
	q, a := c.PasswordVerification.Native.Coordinator.QueryPolicy, c.PasswordVerification.Native.Coordinator.AdmissionPolicy
	if q == nil || q.PolicyVersion != a.PolicyVersion || !sameServerAuthorization(q.Authorization, c.OTP.RequestKeys.Policy.Authorization) || !sameServerAuthorization(a.Authorization, c.OTP.RequestKeys.Policy.Authorization) {
		return invalid
	}
	target := false
	for _, t := range c.PasswordVerification.Native.Targets {
		target = target || t.Purpose == "identity.password.verify" && t.Action == identity.DeletionRequestOperation && t.Audience == d.ProofAudience
	}
	if !target {
		return invalid
	}
	return nil
}

func composeSelfDeletion(c StoreConfiguration, d ReferenceDependencies, verification *passwordVerificationState, sessions *sessionState) (*selfDeletionState, error) {
	if c.SelfDeletion == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_self_deletion"}
	if err := validateSelfDeletionSelection(c); err != nil {
		return nil, err
	}
	if d.PostgreSQL == nil || verification == nil || verification.native == nil || verification.proofs == nil || sessions == nil || sessions.reader == nil {
		return nil, invalid
	}
	s := c.SelfDeletion
	manifest, err := kernel.DeletionConsumerManifestDigest(s.ConsumerContracts)
	if err != nil {
		return nil, invalid
	}
	primary, err := passwordpg.NewDeletionPrimarySource(verification.native, passwordpg.DeletionPrimaryConfig{Audience: s.ProofAudience, MaximumAge: s.ProofMaximumAge, CSRFKeys: c.PasswordVerification.CSRFKeys})
	if err != nil {
		return nil, invalid
	}
	coordinatorConfig := c.PasswordVerification.Native.Coordinator
	domain, err := kernel.NewRepository(d.PostgreSQL, kernel.Config{MaximumDuration: coordinatorConfig.MaximumDuration})
	if err != nil {
		return nil, invalid
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, invalid
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, invalid
	}
	issuer, err := capabilitypg.NewIssuer(s.Capability)
	if err != nil {
		return nil, invalid
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, issuer, capabilitypg.NewParticipant()})
	if err != nil {
		return nil, invalid
	}
	coordinator, err := kernel.NewCoordinator(d.PostgreSQL, registry, coordinatorConfig)
	if err != nil {
		return nil, invalid
	}
	confirmationIssuer, confirmationAudience := s.Capability.Crypto.Issuer, s.Capability.Audience
	service, err := kernel.NewDeletionService(coordinator, domain, kernel.DeletionServiceConfig[passwordpg.DeletionPrimaryRequest]{
		RetentionPolicyVersion: s.RetentionPolicyVersion, ConsumerContracts: s.ConsumerContracts, Issuer: issuer, Ownership: ownershipPort(s.Organizations),
		PreparePassword: primary.PreparePassword, PrepareSession: primary.PrepareSession,
		PrepareConfirmation: func(ctx context.Context, spec identity.DeletionRequestCommandSpec, deadline time.Time) (kernel.DeletionPreparedConfirmation, error) {
			issued := time.Now().UTC().Truncate(time.Second)
			expires := deadline.UTC().Truncate(time.Second)
			if bound := issued.Add(5 * time.Minute); expires.After(bound) {
				expires = bound
			}
			payload, err := identity.BuildDeletionConfirmationPayload(spec, confirmationIssuer, confirmationAudience, issued, expires)
			if err != nil {
				return nil, err
			}
			return issuer.Prepare(ctx, spec.Binding, []capability.Payload{payload})
		},
	})
	if err != nil {
		return nil, invalid
	}
	version := coordinatorConfig.AdmissionPolicy.PolicyVersion
	state := &selfDeletionState{policyID: s.PolicyID, policyVersion: version, retention: s.RetentionPolicyVersion, manifest: manifest, keyAuthority: s.KeyAuthority,
		revision: authorization.Revision(version), pool: d.PostgreSQL, domain: domain, issuer: issuer, service: service,
		sessions: sessions.reader, proofs: verification.proofs, http: s.HTTP, organizations: s.Organizations}
	if state.probe() != nil {
		return nil, invalid
	}
	return state, nil
}

// probe builds one request command from the configured policy, so a
// configuration no request could use fails at startup.
func (s *selfDeletionState) probe() error {
	id, err := s.commandID(selfDeletionRequestKeyLabel, []byte("startup-probe"))
	if err != nil {
		return err
	}
	_, err = identity.NewDeletionRequestCommand(s.spec(id, selfDeletionSubject{tenant: "startup-probe", user: "startup-probe", session: "startup-probe", version: 1},
		kernel.DeletionRequestState{UserVersion: 1, AuthorityVersion: 1, PrivacyEpoch: 1, LegalHoldVersion: 1}))
	return err
}

// selfDeletionSubject is the authenticated session a request or confirmation
// is bound to.
type selfDeletionSubject struct {
	tenant  identity.TenantID
	user    identity.UserID
	session string
	version uint64
}

func (s *selfDeletionState) authenticate(ctx context.Context, source session.GetRequest) (selfDeletionSubject, error) {
	read, err := s.sessions.Get(ctx, source)
	if err != nil {
		return selfDeletionSubject{}, err
	}
	if !read.Authenticated {
		return selfDeletionSubject{}, session.ErrUnauthenticated
	}
	b, err := read.Session.Bindings()
	if err != nil || b.TenantID != source.TenantID {
		return selfDeletionSubject{}, identity.UnavailableError{}
	}
	return selfDeletionSubject{tenant: b.TenantID, user: b.UserID, session: b.SessionID, version: b.Version}, nil
}

// commandID derives a command ID from KeyAuthority under label, over
// length-prefixed parts, so equal inputs give the same command.
func (s *selfDeletionState) commandID(label string, parts ...[]byte) (identity.CommandID, error) {
	mac := hmac.New(sha256.New, s.keyAuthority[:])
	for _, part := range append([][]byte{[]byte(label)}, parts...) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		if _, err := mac.Write(append(size[:], part...)); err != nil {
			return "", identity.UnavailableError{}
		}
	}
	return identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16]))
}

// spec is the exact request intent for command id, built the same way by
// the request and, from its issuance origin, by the confirmation.
func (s *selfDeletionState) spec(id identity.CommandID, subject selfDeletionSubject, state kernel.DeletionRequestState) identity.DeletionRequestCommandSpec {
	return identity.DeletionRequestCommandSpec{
		Binding: identity.CommandBinding{CommandID: id, TenantID: subject.tenant, UserID: subject.user, ActorID: identity.ActorID(subject.user), ActorKind: authorization.SubjectUser,
			OperationID: identity.DeletionRequestOperation, SchemaID: identity.DeletionRequestSchema, SchemaVersion: 1, PolicyID: s.policyID, PolicyVersion: s.policyVersion, CorrelationID: string(id)},
		ExpectedUserVersion: state.UserVersion, ExpectedAuthorityVersion: state.AuthorityVersion, ExpectedPrivacyEpoch: state.PrivacyEpoch, ExpectedLegalHoldVersion: state.LegalHoldVersion,
		SessionID: subject.session, SessionVersion: subject.version, RetentionPolicyVersion: s.retention, ConsumerManifestSHA256: s.manifest,
	}
}

// matchesDeletionGrant reports whether the rebuilt intent is byte for byte
// the one the confirmation was issued for.
func matchesDeletionGrant(spec identity.DeletionRequestCommandSpec, payload capability.Payload) bool {
	digest, err := identity.DeletionIntentDigest(spec)
	return err == nil && len(payload.Caveats) == 1 && hmac.Equal([]byte(payload.Caveats["deletion_intent"]), []byte(hex.EncodeToString(digest[:])))
}

func (s *selfDeletionState) caller(subject selfDeletionSubject, action string) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: s.revision, Request: authorization.Request{Tenant: authorization.TenantID(subject.tenant),
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(subject.user)}, Action: authorization.Action(action),
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(subject.user)}}}
}

// request admits the caller once after authenticating the session, then
// consumes the password proof and issues the one-use confirmation.
func (s *selfDeletionState) request(ctx context.Context, in sessionhttp.DeletionRequestInput, admit sessionhttp.DeletionAdmit) (sessionhttp.DeletionRequestOutcome, error) {
	var zero sessionhttp.DeletionRequestOutcome
	subject, err := s.authenticate(ctx, in.Source)
	if err != nil {
		return zero, err
	}
	if err := admit(ctx, subject.tenant, subject.user); err != nil {
		return zero, err
	}
	key, err := in.Key.Digest(s.keyAuthority)
	if err != nil {
		return zero, identity.InvalidInputError{Field: "deletion_request_key"}
	}
	id, err := s.commandID(selfDeletionRequestKeyLabel, []byte(subject.tenant), []byte(subject.user), []byte(subject.session), key[:])
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	state, err := s.domain.DeletionRequestState(ctx, subject.tenant, subject.user)
	if err != nil {
		return zero, err
	}
	command, err := identity.NewDeletionRequestCommand(s.spec(id, subject, state))
	if err != nil {
		return zero, identity.ForbiddenError{}
	}
	result, proof, err := s.service.Request(ctx, command, passwordpg.DeletionPrimaryRequest{Session: in.Cookie, Proof: in.Proof, Caller: s.caller(subject, identity.DeletionRequestOperation), CSRFToken: in.CSRF})
	if err != nil {
		return zero, err
	}
	if result.Outcome != identity.CommitOutcomeCommitted || result.DeletionRequest == nil {
		return zero, identity.UnknownCommitError{CommandID: id}
	}
	out := sessionhttp.DeletionRequestOutcome{CommandID: id, ExpiresAt: result.DeletionRequest.ExpiresAt}
	// A replay carries no confirmation; only the issuing call releases it.
	if proof.ValidateBounds(32, 4096) == nil {
		if err := proof.Transfer(ctx, func(_ context.Context, raw []byte) error {
			out.ConfirmationToken = string(raw)
			return nil
		}); err != nil {
			return zero, identity.UnknownCommitError{CommandID: id}
		}
	}
	return out, nil
}

// confirm reads the confirmation's issuance origin, admits once, rebuilds
// the original intent and requires it to be the one the grant binds.
func (s *selfDeletionState) confirm(ctx context.Context, in sessionhttp.DeletionConfirmInput, admit sessionhttp.DeletionConfirmAdmit) (sessionhttp.DeletionConfirmOutcome, error) {
	var zero sessionhttp.DeletionConfirmOutcome
	proof, err := capability.ParseProof(in.ConfirmationToken, capability.DefaultLimits())
	if err != nil {
		return zero, identity.InvalidInputError{Field: "deletion_confirmation"}
	}
	subject, err := s.authenticate(ctx, in.Source)
	if err != nil {
		return zero, err
	}
	grant, origin, _, err := s.issuer.ReadIssuanceOrigin(ctx, s.pool, proof, identity.DeletionConfirmOperation)
	if err != nil {
		if ctx.Err() != nil || errors.As(err, new(identity.UnavailableError)) {
			return zero, identity.UnavailableError{}
		}
		return zero, identity.ForbiddenError{}
	}
	// Every attempt at one confirmation is the same command: after an
	// unknown outcome, repeating it takes the pending reservation over, and a
	// journaled refusal replays as 403. The rate budget is keyed on the origin.
	id, err := s.commandID(selfDeletionConfirmKeyLabel, []byte(subject.tenant), []byte(origin))
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	if err := admit(ctx, subject.tenant, subject.user, origin); err != nil {
		return zero, err
	}
	state, err := s.domain.DeletionRequestState(ctx, subject.tenant, subject.user)
	if err != nil {
		return zero, err
	}
	request := s.spec(origin, subject, state)
	if !matchesDeletionGrant(request, grant.Payload()) {
		return zero, identity.ForbiddenError{}
	}
	binding := request.Binding
	binding.CommandID, binding.OperationID, binding.SchemaID = id, identity.DeletionConfirmOperation, identity.DeletionConfirmSchema
	command, err := identity.NewDeletionConfirmCommand(identity.DeletionConfirmCommandSpec{Binding: binding, Request: request, Grant: grant}, proof)
	if err != nil {
		return zero, identity.ForbiddenError{}
	}
	result, err := s.service.Confirm(ctx, command, passwordpg.DeletionPrimaryRequest{Session: in.Cookie, Caller: s.caller(subject, identity.DeletionConfirmOperation), CSRFToken: in.CSRF})
	if err != nil {
		return zero, err
	}
	if result.Outcome != identity.CommitOutcomeCommitted || result.Deletion == nil {
		return zero, identity.UnknownCommitError{CommandID: id}
	}
	return sessionhttp.DeletionConfirmOutcome{CommandID: id, CascadeID: result.Deletion.CascadeID, Generation: result.Deletion.Generation}, nil
}

// selfDeletionFeature serves both self-deletion routes in the core identity
// feature, each joined to graph custody so shutdown cancels and drains it.
func (s *Server) selfDeletionFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	native, h := s.state.features.selfDeletion, s.state.features.httpSession
	if native == nil || native.http == nil {
		return nil, nil
	}
	if h == nil || h.selfDeletionRate == nil || s.state.features.session == nil {
		return nil, identity.InvalidInputError{Field: "reference_self_deletion_http"}
	}
	owner := s.state.features.session
	ops, err := sessionhttp.NewDeletionOperations(sessionhttp.DeletionConfig{Network: network, Origin: native.http.Origin, Cookie: owner.config.Cookie, Rate: h.selfDeletionRate,
		Proofs: native.proofs, MaximumDuration: owner.config.MaximumDuration, Request: native.request, Confirm: native.confirm})
	if err != nil {
		return nil, err
	}
	for i := range ops {
		ops[i].Handler = s.guardSessionLifetime(ops[i].Handler)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity", Operations: ops})
	if err != nil {
		return nil, err
	}
	return &feature, nil
}
