package postgres

import (
	"context"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

// PhoneSignupCreationLifecycleContributor persists both the verified-identifier
// lifecycle and separate account creation through the existing outbox in this
// Work. The coordinator requires the extended owner before admitting signup.
// Both staged records must retain their deterministic identities and exact
// payloads. Returning success is provisional, not a commit or delivery receipt.
// Implementations retain no Work and perform no network IO or private commit.
type PhoneSignupCreationLifecycleContributor interface {
	LifecycleContributor
	PersistPhoneSignupCreation(context.Context, Work) error
}

// The private registrationUser marker is set only after actual kernel insertion.
// The immutable checked command supplies that insertion's original identifier
// reservation; reading it here invokes no native callback or current discovery.
// In particular, neither today's account state nor the anonymous command subject
// is allowed to supply a replacement account or identifier for the lifecycle.
func phoneSignupCreationLifecycleSubject(w Work) (identity.UserID, string, error) {
	bad := func() (identity.UserID, string, error) { return "", "", invalidLifecycle() }
	if err := w.usable(); err != nil {
		return "", "", err
	}
	s := w.state
	registration := PhoneSignupVerifyRegistration()
	if s.feature == nil || *s.feature != registration || s.subjectType != "authentication_attempt" ||
		s.registrationUser == nil || s.registrationAccepted || s.otpCommand == nil ||
		s.execution == nil || s.execution.reservation == nil || s.execution.reservation.plan == nil ||
		s.lifecycle == nil || s.lifecycle.plan.EventType != "identifier.verified.v1" ||
		s.lifecycle.plan.BeforeVersion != 0 || s.lifecycle.plan.AfterVersion != 1 || s.lifecycle.plan.EventIndex == ^uint16(0) {
		return bad()
	}
	p := s.execution.reservation.plan
	if p.feature == nil || *p.feature != registration || p.binding != s.binding || p.fingerprint == ([32]byte{}) ||
		p.otp == nil || p.otp.Mode != OTPConsume || p.lifecycle == nil || *p.lifecycle != s.lifecycle.plan {
		return bad()
	}
	spec, ok := s.otpCommand.Feature()
	if !ok || spec.Binding != s.binding || spec.Operation != registration.Operation || spec.Binding.ValidateFor(registration.Operation) != nil {
		return bad()
	}
	u := *s.registrationUser
	if u.Validate(s.binding.TenantID) != nil || u.Status != identity.StatusActive || u.Version != 1 ||
		s.binding.UserID != "" || s.binding.AnonymousFlowID == "" || s.binding.RecordID != string(s.binding.CommandID) {
		return bad()
	}
	var identifier string
	var userSeen, enrollmentSeen bool
	for _, field := range spec.Fields {
		switch field.Name {
		case "phone-signup-creation.user":
			if userSeen || field.Value.Kind != identity.FeatureText || field.Value.Text != string(u.ID) {
				return bad()
			}
			userSeen = true
		case "phone-signup-creation.identifier":
			if identifier != "" || field.Value.Kind != identity.FeatureText {
				return bad()
			}
			if _, err := identity.ParseIdentifierID(field.Value.Text); err != nil {
				return bad()
			}
			identifier = field.Value.Text
		case "phone-signup-creation.enrollment-command":
			if enrollmentSeen || field.Value.Kind != identity.FeatureText || field.Value.Text != p.otp.ChallengeID || field.Value.Text == string(s.binding.CommandID) {
				return bad()
			}
			enrollmentSeen = true
		}
	}
	if !userSeen || identifier == "" || !enrollmentSeen {
		return bad()
	}
	return u.ID, identifier, nil
}

// The security audit continues to identify the original anonymous verification
// attempt. Only this known-created tuple may differ from its subject in the
// resulting identifier lifecycle; all original audit binding checks still run.
func phoneSignupCreationLifecycleAuditMatches(w Work, event *StagedLifecycle, record audit.Record) bool {
	user, identifier, err := phoneSignupCreationLifecycleSubject(w)
	if err != nil || event == nil {
		return false
	}
	binding := w.state.binding
	if event.CommandID != binding.CommandID || event.TenantID != binding.TenantID || event.OperationID != binding.OperationID ||
		event.UserID != user || event.SubjectType != "identifier" || event.SubjectID != identifier ||
		event.EventType != "identifier.verified.v1" || event.EventIndex != w.state.lifecycle.plan.EventIndex ||
		event.BeforeVersion != 0 || event.AfterVersion != 1 || event.CascadeID != "" || event.CascadeGeneration != 0 {
		return false
	}
	attributes := record.Attributes()
	if record.Action() != "identity.identifier.verify" || record.Outcome() != audit.OutcomeSucceeded ||
		!record.Changes().Redacted() || attributes["retention.class"] != "protected" ||
		attributes["aggregate.before_version"] != "0" || attributes["aggregate.after_version"] != "1" {
		return false
	}
	_, err = FeatureAuditBindingDigest(binding, PhoneSignupVerifyRegistration().Operation, "authentication_attempt", record)
	return err == nil
}

// StagedPhoneSignupCreationLifecycle returns the actual new account creation
// only after successful verified-identifier and protected audit staging in the
// same original consuming Work. It contains only opaque account/command scope,
// not the phone, browser, attributes or OTP. Its next lifecycle index uses the
// existing deterministic event-ID derivation, so repeated reads cannot create a
// new effect. The outbox persists both records atomically; this is not a durable
// commit receipt or permission to expose the provisional session.
func (w Work) StagedPhoneSignupCreationLifecycle() (StagedLifecycle, error) {
	user, identifier, err := phoneSignupCreationLifecycleSubject(w)
	if err != nil {
		return StagedLifecycle{}, err
	}
	primary, err := w.StagedLifecycle()
	if err != nil || len(primary) != 1 || primary[0].UserID != user || primary[0].SubjectType != "identifier" || primary[0].SubjectID != identifier {
		return StagedLifecycle{}, invalidLifecycle()
	}
	index := primary[0].EventIndex + 1
	binding := w.state.binding
	return StagedLifecycle{ID: lifecycleEventID(binding.CommandID, index), CommandID: binding.CommandID, TenantID: binding.TenantID,
		UserID: user, OperationID: binding.OperationID, EventType: "user.created.v1", EventIndex: index,
		SubjectType: "user", SubjectID: string(user), BeforeVersion: 0, AfterVersion: 1, OccurredAt: primary[0].OccurredAt}, nil
}
