package passwordpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	email "github.com/faustbrian/go-identity/email"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// EmailCurrentAddressConfig explicitly selects old-address confirmation before
// pending candidate attachment. Delivery uses the same durable owner/resolver
// as new-address delivery but may select a separate template and HTTPS endpoint.
// ConfigurationID in EmailManagementConfig versions both compositions. The
// finite profile requires password, known-empty MFA, an existing verified
// primary, no resend and the same configured lifetime for both challenges.
type EmailCurrentAddressConfig struct{ Delivery SignupDeliveryConfig }

// EmailCurrentAddressRequestResult reports old-address challenge admission,
// never a pending candidate or possession. No address is attached at this step.
type EmailCurrentAddressRequestResult struct {
	CommandID  identity.CommandID
	Outcome    identity.CommitOutcome
	RetryAfter time.Duration
	// CandidateID is the server-generated candidate selected by the keyed
	// request, required by its continuation. It is not an attached address.
	// Unkeyed requests and recovery leave it empty.
	CandidateID identity.IdentifierID
}

// EmailCurrentAddressConfirmRequest supplies a separate fresh action proof and
// the original old-address token. Primary.AddressID must equal the original
// candidate. Candidate mailbox/callback are recovered from authenticated
// original custody, never replaced by this request. Network is trusted input.
type EmailCurrentAddressConfirmRequest struct {
	Primary EmailPrimaryRequest
	Token   capability.Proof
	Network string
}

type emailCurrentAddressProfile struct{ delivery SignupDeliveryConfig }

// NewEmailCurrentAddressChangeService selects the existing email owner, issuer,
// preparation journal and sole Work transaction. RequestCurrentAddress issues
// only an old-address challenge; ConfirmCurrentAddress atomically consumes it
// with pending attachment and new-address issuance. ChangeConfirm then uses the
// existing new-address verification/promotion/notification owner. No service,
// sender, SQL, proof consumption or generation runs during construction.
func NewEmailCurrentAddressChangeService(primary *EmailPrimarySource, c EmailManagementConfig, selected EmailCurrentAddressConfig, keys *keyring.Provider) (*EmailManagementService, error) {
	if primary == nil || primary.action || primary.factor != nil || primary.config.Action != "identity.email.change-request" || c.Change == nil || c.Change.CurrentAddress != email.RequirePrimaryAddress || c.ResendInterval != 0 || c.PreferredLocale != nil || selected.Delivery.Owner != c.Delivery.Owner || selected.Delivery.Resolver != c.Delivery.Resolver {
		return nil, password.ErrPasswordWork
	}
	base, err := NewEmailManagementService(primary, c, keys)
	if err != nil {
		return nil, err
	}
	oldConfig := c
	oldConfig.Delivery = selected.Delivery
	old, err := NewEmailManagementService(primary, oldConfig, keys)
	if err != nil {
		return nil, err
	}
	frame, err := json.Marshal(struct {
		Profile  string
		New, Old [32]byte
	}{"identity-email-current-address-v1", base.profile, old.profile})
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	base.profile = sha256.Sum256(frame)
	clear(frame)
	base.currentAddress = &emailCurrentAddressProfile{delivery: old.config().Delivery}
	return base, nil
}

// RequestCurrentAddress authenticates current session/fresh proof, exact
// primary versions, known-empty factor generation and risk before issuing the
// old-address challenge. The candidate remains unattached. Keep CommandID and
// use CurrentAddressRequestRecover after a submitted/unknown outcome; spent
// action proofs are not renewed by another request. No token is returned.
func (s *EmailManagementService) RequestCurrentAddress(ctx context.Context, r EmailManagementRequest) (out EmailCurrentAddressRequestResult, err error) {
	out.CommandID = r.Primary.CommandID
	if ctx == nil || s == nil || s.currentAddress == nil {
		return out, password.ErrPasswordWork
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	defer currentAddressRequestFailure(ctx, &err)
	p, err := s.prepareCurrentAddressRequest(ctx, r)
	if err != nil {
		return out, err
	}
	result, err := p.executeCurrentAddress(ctx)
	out.Outcome, out.RetryAfter = result.Outcome, result.RetryAfter
	return out, err
}

// prepareCurrentAddressRequest performs only bounded reads and preparation.
// r.Primary.AddressID names the candidate; the prepared command targets the
// selected verified primary. No counter, proof, delivery or domain effect runs.
func (s *EmailManagementService) prepareCurrentAddressRequest(ctx context.Context, r EmailManagementRequest) (*emailManagementPhase, error) {
	original, err := s.primary.source.lookup(ctx, r.Primary.TenantID, r.Primary.Session)
	if err != nil {
		return nil, err
	}
	b, err := original.Bindings()
	if err != nil {
		return nil, err
	}
	state, err := s.directory.GetIdentifierState(ctx, identity.IdentifierQuery{TenantID: r.Primary.TenantID, UserID: b.UserID, MaximumIdentifiers: 128})
	if err != nil {
		return nil, err
	}
	previous, err := s.config().Change.SelectPrevious(state, r.Primary.AddressID, verificationInstant(s.primary.source.c.Coordinator.QueryPolicy.Clock.Now(), state))
	if err != nil || !previous.Primary {
		return nil, identity.ForbiddenError{}
	}
	var query kernel.RecipientQuery
	for _, id := range state.Identifiers {
		if id.ID == previous.ID {
			query = kernel.RecipientQuery{TenantID: r.Primary.TenantID, UserID: b.UserID, Kind: identity.IdentifierEmail, CanonicalValue: id.CanonicalValue, Eligibility: kernel.RecipientVerified, NormalizationProfile: id.NormalizationProfile, NormalizationVersion: id.NormalizationVersion}
		}
	}
	recipient, err := s.directory.ResolveRecipient(ctx, query)
	if err != nil || recipient.Suppressed || recipient.Identifier.ID != previous.ID || recipient.User.Version != state.User.Version || recipient.IdentifierAuthorityVersion != state.AuthorityVersion {
		return nil, identity.ForbiddenError{}
	}
	selected := &emailCurrentAddressInvocation{original: kernel.CurrentAddressChangeConfirmationIntent{RequestCommandID: r.Primary.CommandID, Previous: recipient}, candidate: r.Primary.AddressID}
	// Select the old resource before authenticating original action custody.
	// The fresh proof is user/session/action bound, not a caller-owned mailbox.
	r.Primary.AddressID = previous.ID
	return s.prepareManagedRequest(ctx, r, "identity.email.change-request", false, selected, false)
}

// executeCurrentAddress plans and runs one prepared current-address command
// in the existing sole Work. The receipt outcome is returned unchanged.
func (p *emailManagementPhase) executeCurrentAddress(ctx context.Context) (identity.CommandResult, error) {
	plan, err := p.plan(false)
	if err != nil {
		return identity.CommandResult{}, err
	}
	return p.coordinator.ExecutePreparedFeature(ctx, p.command, plan)
}

// ConfirmCurrentAddress never commits old-proof consumption separately. The
// existing one-use participant and Kernel attachment gate execute in the same
// Work as original fresh-proof consumption, child issuance, delivery and audit.
// Explicit ChangeConfirm remains required to promote the new address.
func (s *EmailManagementService) ConfirmCurrentAddress(ctx context.Context, r EmailCurrentAddressConfirmRequest) (out EmailManagementResult, err error) {
	out.CommandID = r.Primary.CommandID
	if ctx == nil || s == nil || s.currentAddress == nil {
		return out, password.ErrPasswordWork
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	defer currentAddressRequestFailure(ctx, &err)
	p, err := s.prepareCurrentAddressConfirm(ctx, r)
	if err != nil {
		return out, err
	}
	result, err := p.executeCurrentAddress(ctx)
	out.Outcome, out.RetryAfter = result.Outcome, result.RetryAfter
	if err == nil && result.Outcome == identity.CommitOutcomeCommitted {
		out.AddressID = p.link.IdentifierID
		out.IdentifierVersion = p.link.IdentifierVersion
		out.VerificationVersion = p.link.VerificationVersion
	}
	return out, err
}

// prepareCurrentAddressConfirm reads the original committed challenge and
// prepares its continuation without consuming the proof or any other effect.
func (s *EmailManagementService) prepareCurrentAddressConfirm(ctx context.Context, r EmailCurrentAddressConfirmRequest) (*emailManagementPhase, error) {
	grant, origin, replay, err := s.issuer.ReadIssuanceOrigin(ctx, s.primary.source.pool, r.Token, "identity.email.change-request")
	if err != nil {
		return nil, err
	}
	g := grant.Payload()
	caller := r.Primary.Caller.Clone()
	if caller.Request.Resource.ID == "" {
		caller.Request.Resource.ID = authorization.ResourceID(g.Subject)
	}
	p := &emailManagementPhase{service: s}
	coordinator, _, err := s.coordinator(p)
	if err != nil {
		return nil, err
	}
	registration := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: kernel.CurrentAddressChangeRequestOperation()}
	q := identity.RecoveryQuery{CommandID: origin, TenantID: identity.TenantID(g.Tenant), UserID: identity.UserID(g.Subject), RecordID: g.Resource, ActorID: identity.ActorID(caller.Request.Subject.ID), ActorKind: caller.Request.Subject.Kind, OperationID: "identity.email.change-request"}
	binding, wire, generation, err := coordinator.QueryManagedEmailPreparation(ctx, q, caller, registration, p)
	defer clear(wire)
	if err != nil {
		return nil, err
	}
	stored, err := s.readOutput(ctx, binding, generation, wire)
	defer clear(stored.IssuanceWire)
	defer clear(stored.DeliveryWire)
	if err != nil || stored.CurrentAddress == nil {
		return nil, identity.ForbiddenError{}
	}
	selected, err := stored.CurrentAddress.restore()
	if err != nil || selected.original.RequestCommandID != origin || selected.candidate != r.Primary.AddressID || r.Primary.TenantID != binding.TenantID || r.Primary.CommandID == origin {
		return nil, identity.ForbiddenError{}
	}
	selected.confirmation = true
	op := kernel.CurrentAddressChangeConfirmationOperation()
	b := identity.CommandBinding{CommandID: r.Primary.CommandID, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, RecordID: string(selected.candidate), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.config().PolicyID, PolicyVersion: s.primary.source.c.Coordinator.AdmissionPolicy.PolicyVersion, CorrelationID: string(r.Primary.CommandID)}
	scope, err := issuerpg.NewCurrentAddressChangeConsumptionScope(origin, selected.original.Previous, selected.original.CandidateIntent)
	if err != nil {
		return nil, err
	}
	proof, err := s.issuer.PrepareCurrentAddressChangeConsumption(ctx, b, r.Token, grant.EnvelopeDigest(), replay, scope)
	if err != nil {
		return nil, err
	}
	selected.proof = &proof
	values := currentAddressFieldValues(stored.Spec.Fields)
	address, callback := values["email-attachment.canonical-address"], values["email.management.callback"]
	if address.Kind != identity.FeatureText || callback.Kind != identity.FeatureText {
		return nil, identity.ForbiddenError{}
	}
	p, err = s.prepareManagedRequest(ctx, EmailManagementRequest{Primary: r.Primary, Address: email.AddressInput(address.Text), CallbackURL: callback.Text, Network: r.Network}, op.OperationID, false, selected, false)
	if err != nil {
		return nil, err
	}
	actual, _ := p.command.Feature()
	if actual.Binding != b {
		return nil, identity.ForbiddenError{}
	}
	return p, nil
}

func currentAddressRequestFailure(ctx context.Context, err *error) {
	if recover() != nil {
		*err = identity.UnavailableError{}
	}
	if cause := identity.CallerCause(ctx); cause != nil {
		*err = cause
	}
}

type emailCurrentAddressInvocation struct {
	original     kernel.CurrentAddressChangeConfirmationIntent
	candidate    identity.IdentifierID
	confirmation bool
	proof        *kernel.CapabilityPlan
}

// Explicit private scalar custody is retained only inside the existing sealed
// preparation output. RecipientRecord deliberately has no public serializer.
type emailCurrentAddressStored struct {
	RequestCommandID                                                             identity.CommandID
	Candidate                                                                    identity.IdentifierID
	Intent                                                                       [32]byte
	User                                                                         identity.User
	Identifier                                                                   identity.Identifier
	Verification                                                                 identity.Verification
	UserAuthorityVersion, IdentifierAuthorityVersion, CredentialAuthorityVersion uint64
	ObservedAt                                                                   time.Time
}

func (v *emailCurrentAddressInvocation) stored() *emailCurrentAddressStored {
	if v == nil {
		return nil
	}
	r := v.original.Previous
	return &emailCurrentAddressStored{v.original.RequestCommandID, v.candidate, v.original.CandidateIntent, r.User, r.Identifier, r.Verification, r.UserAuthorityVersion, r.IdentifierAuthorityVersion, r.CredentialAuthorityVersion, r.ObservedAt}
}
func (v *emailCurrentAddressStored) restore() (*emailCurrentAddressInvocation, error) {
	if v == nil {
		return nil, password.ErrPasswordWork
	}
	i := v.Identifier
	r := kernel.RecipientRecord{Query: kernel.RecipientQuery{TenantID: v.User.TenantID, UserID: v.User.ID, Kind: i.Kind, CanonicalValue: i.CanonicalValue, Eligibility: kernel.RecipientVerified, NormalizationProfile: i.NormalizationProfile, NormalizationVersion: i.NormalizationVersion}, User: v.User, Identifier: i, Verification: v.Verification, UserAuthorityVersion: v.UserAuthorityVersion, IdentifierAuthorityVersion: v.IdentifierAuthorityVersion, CredentialAuthorityVersion: v.CredentialAuthorityVersion, ObservedAt: v.ObservedAt}
	original := kernel.CurrentAddressChangeConfirmationIntent{RequestCommandID: v.RequestCommandID, Previous: r, CandidateIntent: v.Intent}
	if _, err := kernel.CurrentAddressChangeConfirmationFields(original); err != nil || v.Candidate == i.ID {
		return nil, password.ErrPasswordWork
	}
	if _, err := identity.ParseIdentifierID(string(v.Candidate)); err != nil {
		return nil, password.ErrPasswordWork
	}
	return &emailCurrentAddressInvocation{original: original, candidate: v.Candidate}, nil
}

func currentAddressFieldValues(fields []identity.FeatureField) map[string]identity.FeatureValue {
	values := make(map[string]identity.FeatureValue, len(fields))
	for _, f := range fields {
		values[f.Name] = f.Value
	}
	return values
}

func (EmailCurrentAddressConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.EmailCurrentAddressConfig(redacted)"))
}
func (EmailCurrentAddressConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (EmailCurrentAddressConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (EmailCurrentAddressConfirmRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.EmailCurrentAddressConfirmRequest(redacted)"))
}
func (EmailCurrentAddressConfirmRequest) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (EmailCurrentAddressConfirmRequest) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

func currentAddressPayload(c EmailManagementConfig, original kernel.CurrentAddressChangeConfirmationIntent, at, until time.Time) (capability.Payload, error) {
	caveats, err := kernel.CurrentAddressChangeRequestCaveats(original.Previous, original.CandidateIntent)
	if err != nil {
		return capability.Payload{}, err
	}
	return capability.Payload{Version: 1, Issuer: c.Issuer.Crypto.Issuer, Audiences: []string{c.Issuer.Audience}, Tenant: string(original.Previous.Query.TenantID), Subject: string(original.Previous.User.ID), Resource: string(original.Previous.Identifier.ID), Operation: "identity.email.change-request", IssuedAt: at, NotBefore: at, ExpiresAt: until, MaxUses: 1, CorrelationID: string(original.RequestCommandID), Caveats: caveats}, nil
}

func currentAddressFieldsMatch(spec identity.FeatureCommandSpec, expected []identity.FeatureField) bool {
	for _, e := range expected {
		found := false
		for _, f := range spec.Fields {
			if f.Name == e.Name {
				a, errA := json.Marshal(f.Value)
				b, errB := json.Marshal(e.Value)
				found = errA == nil && errB == nil && slices.Equal(a, b)
				clear(a)
				clear(b)
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
