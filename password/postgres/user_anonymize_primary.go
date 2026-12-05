package passwordpostgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

// UserAnonymizePrimaryConfig selects the original password policy audience and
// cookie synchronizer keys. MaximumAge is positive and at most fifteen minutes;
// neither it nor preparing again extends the original proof/session deadline.
type UserAnonymizePrimaryConfig struct {
	Audience   string
	MaximumAge time.Duration
	CSRFKeys   []session.CSRFKey
}

// UserAnonymizePrimaryRequest borrows the original cookie credential, stored
// synchronizer and signed password proof. Caller supplies trusted authenticated
// facts, not permission. The exact typed command supplies actor, tenant and target.
type UserAnonymizePrimaryRequest struct {
	Session   bearerauth.BearerCredential
	Proof     auth.ReauthenticationProof
	Caller    authorization.DecisionContext
	CSRFToken session.CSRFToken
}

// UserAnonymizePrimarySource borrows the configured original password and
// session owners. It owns no transaction, persistence, retry or goroutine. The
// borrowed pool and immutable configuration must outlive concurrent calls.
type UserAnonymizePrimarySource struct{ primary *EmailPrimarySource }

// UserAnonymizePrimaryAdmission retains opaque original authentication custody,
// not mutation permission. Zero denies. The native owner must recheck current
// authority/session and consume this exact proof in its protected Work.
type UserAnonymizePrimaryAdmission struct {
	primary  EmailPrimaryAdmission
	original identity.Command
}

// NewUserAnonymizePrimarySource validates explicit cookie-only composition
// without I/O or issuance. The static audience is the policy target; only the
// selected typed command derives the signed audience. No generic action profile
// or feature registration is enabled.
func NewUserAnonymizePrimarySource(service *ReauthenticationService, config UserAnonymizePrimaryConfig) (*UserAnonymizePrimarySource, error) {
	if service == nil || service.c.Coordinator.AdmissionPolicy == nil ||
		service.c.Coordinator.AdmissionPolicy.Authorization == nil || !reauthenticationText(config.Audience, 212) {
		return nil, password.ErrPasswordWork
	}
	primary, err := newSelectedPrimarySource(service, nil, EmailPrimaryConfig{
		Action: identity.UserAnonymizeOperation, Audience: config.Audience, MaximumAge: config.MaximumAge,
		Transport: session.CredentialCookie, CSRFKeys: config.CSRFKeys,
	}, false, 15*time.Minute)
	if err != nil {
		return nil, err
	}
	return &UserAnonymizePrimarySource{primary: primary}, nil
}

// Prepare authenticates original persisted cookie/session, synchronizer, current
// password credential and committed signed proof against the exact distinct-
// target administrative intent. It does not write, consume, refresh evidence or
// authorize an effect. Current authority and one-use checks remain transactional.
func (s *UserAnonymizePrimarySource) Prepare(ctx context.Context, original identity.Command, request UserAnonymizePrimaryRequest) (out UserAnonymizePrimaryAdmission, err error) {
	defer func() {
		if recover() != nil {
			out, err = UserAnonymizePrimaryAdmission{}, password.ErrPasswordWork
		}
	}()
	if ctx == nil || s == nil || s.primary == nil || s.primary.source == nil {
		return out, password.ErrPasswordWork
	}
	source := s.primary.source
	bounded, cancel := context.WithTimeout(ctx, source.c.Repository.MaximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return out, err
	}
	selected, err := newUserAnonymizeVerification(original, s.primary.config.Audience)
	if err != nil {
		return out, err
	}
	spec, ok := original.UserAnonymize()
	if !ok || spec.Binding.PolicyVersion != source.c.Coordinator.AdmissionPolicy.PolicyVersion ||
		!validEmailPrimaryCaller(request.Caller) || request.CSRFToken == (session.CSRFToken{}) ||
		request.Caller.PolicyRevision != authorization.Revision(spec.Binding.PolicyVersion) ||
		request.Caller.Request.Tenant != authorization.TenantID(spec.Binding.TenantID) ||
		request.Caller.Request.Subject.Kind != authorization.SubjectUser ||
		request.Caller.Request.Subject.ID != authorization.SubjectID(spec.Binding.ActorID) ||
		request.Caller.Request.Action != identity.UserAnonymizeOperation ||
		request.Caller.Request.Resource.Type != "identity.user" ||
		request.Caller.Request.Resource.ID != authorization.ResourceID(spec.Binding.UserID) {
		return out, identity.ForbiddenError{}
	}
	originalSession, err := source.lookup(bounded, spec.Binding.TenantID, request.Session)
	if err != nil {
		return out, err
	}
	bindings, err := originalSession.Bindings()
	if err != nil || bindings.UserID != identity.UserID(spec.Binding.ActorID) || bindings.UserID == spec.Binding.UserID {
		return out, identity.ForbiddenError{}
	}
	actorBinding := spec.Binding
	actorBinding.UserID = bindings.UserID
	actor, err := originalUserAnonymizeActor(source.c.Profile, originalSession, actorBinding)
	if err != nil {
		return out, identity.ForbiddenError{}
	}
	credential := actor.credential
	csrf := reauthenticationCSRF{token: request.CSRFToken, keys: s.primary.config.CSRFKeys}
	csrfKey, err := csrf.key(originalSession)
	if err != nil {
		return out, err
	}
	caller := request.Caller.Clone()
	caller.Request.Environment.Time = source.c.Verifier.Now().UTC()
	if caller.Request.Environment.Time.IsZero() {
		return out, password.ErrPasswordWork
	}
	target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: identity.UserAnonymizeOperation, Audience: s.primary.config.Audience}
	if err := source.authorize(bounded, caller, spec.Binding, target); err != nil {
		return out, err
	}
	validator, err := s.validator(selected.audience)
	if err != nil {
		return out, err
	}
	use := auth.ReauthenticationUse{ProofUse: auth.ProofUse{
		Tenant: string(bindings.TenantID), Subject: string(bindings.UserID), Purpose: target.Purpose, Audience: selected.audience,
	}, SessionID: bindings.SessionID, SessionVersion: bindings.Version, Action: target.Action, MaximumAge: s.primary.config.MaximumAge}
	if validator.ValidateReauthenticationProof(bounded, request.Proof, use) != nil {
		if err := bounded.Err(); err != nil {
			return out, err
		}
		return out, identity.ForbiddenError{}
	}
	record, err := source.repository.Reauthentication(bounded, request.Proof.Proof.ID)
	if err != nil || record.Proof != request.Proof || record.Issuer != source.c.Issuer || record.Environment != source.c.Environment ||
		record.CredentialID != bindings.Authentication.CredentialID || record.CredentialVersion != originalSession.EffectiveCredentialVersion() {
		if err := bounded.Err(); err != nil {
			return out, err
		}
		return out, identity.ForbiddenError{}
	}
	current, err := source.repository.ReadPasswordCredential(bounded, password.CredentialKey{TenantID: bindings.TenantID, SubjectID: bindings.UserID})
	if err != nil {
		if errors.Is(err, password.ErrCredentialAbsent) {
			return out, identity.ForbiddenError{}
		}
		return out, err
	}
	now := source.c.Verifier.Now()
	if !actor.currentFactorTime(now) || identity.CheckCredentialAuthority(current.Authority(), credential.Credential, credential.CredentialAuthorityVersion, now) != nil {
		return out, identity.ForbiddenError{}
	}
	state := emailPrimaryCustody{source: s.primary, original: originalSession, record: record, use: use, csrfKey: csrfKey,
		request: EmailPrimaryRequest{TenantID: spec.Binding.TenantID, TargetSubjectID: spec.Binding.UserID,
			CommandID: spec.Binding.CommandID, Session: request.Session, Proof: request.Proof, Caller: caller, CSRFToken: request.CSRFToken}}
	if err := state.checkTime(now); err != nil {
		return out, err
	}
	if err := bounded.Err(); err != nil {
		return out, err
	}
	return UserAnonymizePrimaryAdmission{original: original, primary: EmailPrimaryAdmission{custody: func() emailPrimaryCustody { return state }}}, nil
}

func (s *UserAnonymizePrimarySource) validator(audience string) (*auth.AuthorityAuthenticator, error) {
	source := s.primary.source
	keys := make([]auth.AuthorityKey, 0, len(source.c.VerificationKeys))
	for id, key := range source.c.VerificationKeys {
		keys = append(keys, auth.AuthorityKey{ID: id, PublicKey: key})
	}
	validator, err := auth.NewAuthorityAuthenticator(auth.AuthorityConfig{
		Issuer: source.c.Issuer, Environment: source.c.Environment, Audience: audience,
		Algorithm: "EdDSA", Profile: "shared-issuer-v1", AccessKeys: keys, EvidenceKeys: keys,
		Source: passwordProofSource{source.repository}, Clock: passwordProofClock{source.c.Verifier.Now},
		ReadTimeout: min(source.c.Repository.MaximumDuration, 5*time.Second), ClockUncertainty: time.Millisecond, MaximumDelegationDepth: 1,
	})
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	return validator, nil
}

// Original returns retained immutable session provenance, not current authority.
func (a UserAnonymizePrimaryAdmission) Original() (session.Session, error) {
	return a.primary.Original()
}

// Deadline is the earliest original proof-age, proof-expiry, session or TOTP
// freshness limit. The earlier deadline remains fixed through retries.
func (a UserAnonymizePrimaryAdmission) Deadline() (time.Time, error) {
	deadline, err := a.primary.Deadline()
	if err != nil {
		return time.Time{}, err
	}
	original, err := a.primary.Original()
	if err != nil {
		return time.Time{}, err
	}
	if original.MFAAuthentication() != (session.MFAAuthentication{}) {
		factor, err := original.MFAAuthentication().Bindings()
		if err != nil || factor.Method != "totp" {
			return time.Time{}, identity.ForbiddenError{}
		}
		if factorLimit := (userAnonymizeActorAdmission{factor: factor}).factorDeadline(); factorLimit.Before(deadline) {
			deadline = factorLimit
		}
	}
	return deadline, nil
}

// Format withholds authentication and administrative request custody.
func (UserAnonymizePrimaryAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.UserAnonymizePrimaryAdmission(redacted)"))
}

// MarshalJSON rejects implicit serialization of retained authentication custody.
func (UserAnonymizePrimaryAdmission) MarshalJSON() ([]byte, error) {
	return nil, password.ErrPasswordWork
}

// MarshalText rejects implicit serialization of retained authentication custody.
func (UserAnonymizePrimaryAdmission) MarshalText() ([]byte, error) {
	return nil, password.ErrPasswordWork
}

// Format withholds original cookie, proof, caller and synchronizer material.
func (UserAnonymizePrimaryRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.UserAnonymizePrimaryRequest(redacted)"))
}

// MarshalJSON rejects implicit serialization of borrowed authentication custody.
func (UserAnonymizePrimaryRequest) MarshalJSON() ([]byte, error) {
	return nil, password.ErrPasswordWork
}

// MarshalText rejects implicit serialization of borrowed authentication custody.
func (UserAnonymizePrimaryRequest) MarshalText() ([]byte, error) {
	return nil, password.ErrPasswordWork
}

// Format withholds the borrowed password/session source and configuration.
func (*UserAnonymizePrimarySource) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.UserAnonymizePrimarySource(redacted)"))
}

// MarshalJSON rejects implicit export of the borrowed password/session source.
func (*UserAnonymizePrimarySource) MarshalJSON() ([]byte, error) {
	return nil, password.ErrPasswordWork
}

// MarshalText rejects implicit export of the borrowed password/session source.
func (*UserAnonymizePrimarySource) MarshalText() ([]byte, error) {
	return nil, password.ErrPasswordWork
}
