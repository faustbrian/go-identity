package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// PhoneSignupSendConfig selects only public, consuming phone-verification SMS.
// Numbers and Domain must select the same pinned normalization profile. Send
// must configure the genuine pre-auth owner, identity.phone.verify, explicit
// risk, request-key and delivery owners, and no authenticated-session profile.
// IdentifierKey is the trusted key used for the original signup commitment.
// This enables neither account creation nor verification/session completion.
type PhoneSignupSendConfig struct {
	Send    SendConfig
	Numbers *phone.NumberPolicy
	Domain  kernel.PhoneEnrollmentDomainConfig
}

// PhoneSignupSendService reuses native Send's coordinator, request-key journal,
// OTP counters/generation, encrypted delivery and terminal recovery. It owns no
// service lifetime, goroutine or alternate persistence engine. Calls borrow the
// configured pool/policies/crypto, which must outlive concurrent calls.
type PhoneSignupSendService struct{ read func() *SendService }

func (s *PhoneSignupSendService) state() *SendService {
	if s == nil || s.read == nil {
		return nil
	}
	return s.read()
}

type phoneSignupSendOwner struct {
	profile       *phoneSignupSendProfile
	domain        *kernel.PhoneEnrollmentDomain
	configuration [32]byte
}

// Availability exists only between the preparation callback and that same
// invocation's acknowledged generation. Retained output, never this memory,
// owns retries. Apply/final independently ask the protected kernel selector.
type phoneSignupSendInvocation struct {
	observed  bool
	available bool
}

// NewPhoneSignupSendService performs pure native composition. Install the
// selected identifier/retirement, pre-auth, request preparation, OTP, audit,
// outbox and delivery histories before Initialize and Send. It performs no IO,
// entropy, migration, account discovery or provider callback.
func NewPhoneSignupSendService(pool *database.Pool, c PhoneSignupSendConfig, crypto *envelope.Service) (*PhoneSignupSendService, error) {
	if c.Numbers == nil || c.Numbers.Profile() != phone.CurrentNumberProfile() || c.Send.Session != nil ||
		c.Send.PreAuthAction != "identity.phone.verify" || c.Domain.NormalizationProfile != c.Numbers.Profile().ID ||
		c.Domain.NormalizationVersion != c.Numbers.Profile().Version {
		return nil, ErrInvalidConfiguration
	}
	sender, err := NewSendService(pool, c.Send, crypto)
	if err != nil {
		return nil, err
	}
	profile, err := newPhoneSignupSendProfile(sender.owner.store, c.Numbers, c.Send.IdentifierKey)
	if err != nil {
		return nil, err
	}
	var repository *kernel.Repository
	for _, participant := range sender.participants {
		if candidate, ok := participant.(*kernel.Repository); ok {
			repository = candidate
		}
	}
	domain, err := kernel.NewPhoneEnrollmentDomain(repository, c.Domain)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	type domainConfiguration kernel.PhoneEnrollmentDomainConfig
	frame, err := json.Marshal(struct {
		Profile    phone.NumberProfile
		Domain     domainConfiguration
		BindingKey [32]byte
	}{c.Numbers.Profile(), domainConfiguration(c.Domain), c.Send.IdentifierKey})
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	profileFrame := append([]byte("identity-phone-signup-send-configuration-v1\x00"), frame...)
	configuration := sha256.Sum256(profileFrame)
	clear(profileFrame)
	clear(frame)
	store := *sender.owner.store
	store.phoneSignup = &phoneSignupSendOwner{profile: profile, domain: domain, configuration: configuration}
	descriptors := append([]kernel.ContributorDescriptor(nil), store.send.contributors...)
	for i, descriptor := range descriptors {
		if descriptor == store.Descriptor() {
			descriptors[i] = kernel.PhoneSignupSendRegistration().Contributor
		}
	}
	selected, err := newPreparedSendContributor(&store, store.send.delivery, preparedSendConfig{
		preparation: otp.SendPreparationConfig{Policy: c.Send.Policy, TemplateID: c.Send.TemplateID, TemplateVersion: c.Send.TemplateVersion, LocaleChain: c.Send.LocaleChain},
		provider:    c.Send.ProviderVersion, contributors: descriptors, templates: c.Send.Templates, publicAudit: true})
	if err != nil {
		return nil, err
	}
	selected, err = newSendInitiationContributor(selected, pool, sendInitiationConfig{policyID: c.Send.PolicyID, policyVersion: c.Send.PolicyVersion,
		preAuthAction: c.Send.PreAuthAction, intentKey: c.Send.IntentKey, identifierKey: c.Send.IdentifierKey, maximumDuration: c.Send.Timeout})
	if err != nil {
		return nil, err
	}
	owner, err := newAuthenticationSendContributor(selected, c.Send.Risk)
	if err != nil {
		return nil, err
	}
	updated, err := sender.withPhoneSignupOwner(owner)
	if err != nil {
		return nil, err
	}
	return &PhoneSignupSendService{read: func() *SendService { return updated }}, nil
}

func (s *SendService) withPhoneSignupOwner(owner *authenticationSendContributor) (*SendService, error) {
	if s == nil || owner == nil || owner.store == nil || owner.store.phoneSignup == nil {
		return nil, ErrInvalidConfiguration
	}
	clone := *s
	clone.owner = owner
	clone.participants = append([]kernel.Contributor(nil), s.participants...)
	for i, participant := range clone.participants {
		if participant == s.owner {
			clone.participants[i] = owner
		}
	}
	var err error
	clone.registry, err = kernel.NewContributorRegistry(clone.participants)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	clone.coordinator, err = kernel.NewCoordinatorWithRequestKeys(clone.pool, clone.registry, clone.coordinatorConfig, clone.requestKeys)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return &clone, nil
}

// Initialize binds the ordinary native OTP retained keys and shared abuse key.
// It creates no schema, pre-auth flow, account, challenge or message.
func (s *PhoneSignupSendService) Initialize(ctx context.Context) error {
	sender := s.state()
	if sender == nil {
		return ErrInvalidConfiguration
	}
	return sender.Initialize(ctx)
}

// Send accepts only the selected canonical signup request. Original cookie and
// tenant/number/purpose/remember custody are authenticated before any discovery,
// risk or generation. Committed remains neutral acceptance, never evidence of
// an available number, challenge, SMS delivery, account or session. Exact-key
// replay uses the ordinary journal and never issues another message.
func (s *PhoneSignupSendService) Send(ctx context.Context, r otp.SendRequest) (otp.SendResult, error) {
	sender := s.state()
	if ctx == nil || sender == nil || r.Validate() != nil || r.UserID != "" ||
		r.Caller.Request.Subject.Kind != authorization.SubjectServiceAccount || r.Caller.Request.Action != "identity.phone.send-verification" ||
		r.Purpose != otp.PurposePhoneVerification || r.Channel != otp.ChannelSMS || r.TargetID != "identity.phone.verify" {
		return otp.SendResult{}, ErrInvalidCommand
	}
	ctx, stop := context.WithTimeout(ctx, sender.timeout)
	defer stop()
	store := sender.owner.store
	kind, id, cookie, err := r.Flow.Bindings()
	if err != nil || kind != otp.FlowAuthorizationPreAuthTransaction {
		return otp.SendResult{}, ErrInvalidCommand
	}
	original, err := sessionpg.ReadPreAuth(ctx, sender.pool.Raw(), store.preauth.config, r.TenantID, identity.PreAuthTransactionID(id))
	if err != nil {
		return otp.SendResult{}, err
	}
	if _, err := authenticateOriginalPreAuth(ctx, store.preauth, original, cookie); err != nil {
		return otp.SendResult{}, identity.ForbiddenError{}
	}
	var at time.Time
	if err := sender.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return otp.SendResult{}, custodyFailure(ctx)
	}
	if _, _, err := store.phoneSignup.profile.checkOriginalTarget(ctx, r.TenantID, identity.PreAuthTransactionID(id), store.initiation.config.policyVersion,
		r.Destination, original, at.UTC().Truncate(time.Microsecond)); err != nil {
		return otp.SendResult{}, err
	}
	owner := *sender.owner
	owner.phoneSignup = &phoneSignupSendInvocation{}
	invocation, err := sender.withPhoneSignupOwner(&owner)
	if err != nil {
		return otp.SendResult{}, err
	}
	return invocation.send(ctx, r, nil)
}

func (p *Contributor) sendOperation(subject identity.FeatureSubjectRequirement) identity.FeatureOperation {
	if p.phoneSignup != nil {
		return phoneSignupSendOperation()
	}
	return issuanceOperation(subject)
}

func (p *Contributor) sendDescriptor() kernel.ContributorDescriptor {
	if p.phoneSignup != nil {
		return kernel.PhoneSignupSendRegistration().Contributor
	}
	return p.Descriptor()
}

// Format prevents diagnostics from traversing borrowed owners or startup keys.
func (PhoneSignupSendConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.PhoneSignupSendConfig(redacted)"))
}

// MarshalJSON denies implicit startup-key export.
func (PhoneSignupSendConfig) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// Format redacts borrowed native owners.
func (*PhoneSignupSendService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.PhoneSignupSendService(redacted)"))
}

// MarshalJSON denies implicit native-owner export.
func (*PhoneSignupSendService) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
