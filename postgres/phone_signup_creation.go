package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// PhoneSignupCreationIntent is the selected native owner's prospective account
// and phone reservation. Creation and Identifier IDs are generated and retained
// by that owner, never selected by the public request. Identifier must initially
// be unverified; only the checked consuming OTP in the same Work permits its
// verified insertion. No password credential is created.
//
// EnrollmentCommandID names the original SMS send, not a possession proof. The
// native owner must authenticate retained original challenge/pre-auth custody,
// restore its exact canonical number/profile and remember policy, and bind that
// challenge to this consuming command before supplying this bounded projection.
type PhoneSignupCreationIntent struct {
	Creation            identity.CreateUserCommand
	Identifier          identity.Identifier
	EnrollmentCommandID identity.CommandID
}

// PhoneSignupCreationContributor owns native anonymous verification admission.
// The pure mapper returns the exact enlisted domain and original prepared
// creation. Admission and final checks retain the original OTP/pre-auth, number,
// policy, risk and factor authority; implementing this interface is not proof.
type PhoneSignupCreationContributor interface {
	FeatureCommitContributor
	FeatureInputAdmissionContributor
	PhoneSignupCreation(identity.Command) (PhoneSignupCreationIntent, *PhoneEnrollmentDomain, error)
}

func invalidPhoneSignupCreation() error {
	return identity.InvalidInputError{Field: "phone_signup_creation"}
}

func (PhoneSignupCreationIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PhoneSignupCreationIntent(redacted)"))
}
func (PhoneSignupCreationIntent) MarshalJSON() ([]byte, error) {
	return nil, invalidPhoneSignupCreation()
}
func (PhoneSignupCreationIntent) MarshalText() ([]byte, error) {
	return nil, invalidPhoneSignupCreation()
}

// PhoneSignupCreationFields freezes every kernel-owned creation input into the
// native consuming command before fingerprinting. It performs no IO, number
// normalization, proof comparison or admission. Returned bytes are owned.
func PhoneSignupCreationFields(i PhoneSignupCreationIntent) ([]identity.FeatureField, error) {
	command, err := identity.NewUserCreationCommand(i.Creation)
	if err != nil {
		return nil, invalidPhoneSignupCreation()
	}
	creation, _ := command.CreateUser()
	identifier := i.Identifier
	if identifier.Validate(creation.Binding.UserID) != nil || identifier.Kind != identity.IdentifierPhone ||
		identifier.Version != 1 || identifier.Verified || identifier.Primary ||
		identifier.NormalizationProfile == "" || identifier.NormalizationVersion == 0 ||
		len(identifier.DisplayValue) > 128 || !phoneEnrollmentNumberShape(identifier.CanonicalValue) {
		return nil, invalidPhoneSignupCreation()
	}
	if _, err := identity.ParseCommandID(string(i.EnrollmentCommandID)); err != nil {
		return nil, invalidPhoneSignupCreation()
	}
	attributes := make(map[string][]byte, len(creation.Attributes))
	for _, attribute := range creation.Attributes {
		encoded, err := encodeAttribute(attribute.Value)
		if err != nil {
			return nil, invalidPhoneSignupCreation()
		}
		attributes[attribute.Name] = encoded
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("identity-phone-signup-creation-attributes-v1\x00"))
	_, _ = hash.Write(cborMap(attributes))
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: "phone-signup-creation." + name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: "phone-signup-creation." + name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	return []identity.FeatureField{
		text("user", string(creation.Binding.UserID)), text("schema", creation.Binding.SchemaID),
		number("schema-version", uint64(creation.Binding.SchemaVersion)),
		{Name: "phone-signup-creation.attributes", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: hash.Sum(nil)}},
		text("identifier", string(identifier.ID)), text("canonical-number", identifier.CanonicalValue),
		text("display-number", identifier.DisplayValue), text("normalization-profile", identifier.NormalizationProfile),
		number("normalization-version", uint64(identifier.NormalizationVersion)), text("enrollment-command", string(i.EnrollmentCommandID)),
	}, nil
}

// PhoneSignupCreationDigest commits the complete structural creation intent.
// It is not a keyed command fingerprint, possession proof or admission result.
func PhoneSignupCreationDigest(i PhoneSignupCreationIntent) ([32]byte, error) {
	fields, err := PhoneSignupCreationFields(i)
	if err != nil {
		return [32]byte{}, err
	}
	encoded := make(map[string][]byte, len(fields))
	for _, field := range fields {
		encoded[field.Name], err = encodeFeatureValue(field.Value)
		if err != nil {
			return [32]byte{}, invalidPhoneSignupCreation()
		}
	}
	return sha256.Sum256(cborMap(map[string][]byte{"profile": cborText("identity-phone-signup-creation-intent-v1"), "fields": cborMap(encoded)})), nil
}

func phoneSignupCreationCommand(owner PhoneSignupCreationContributor, command identity.Command, plan CommandPlan) (PhoneSignupCreationIntent, *PhoneEnrollmentDomain, error) {
	bad := func() (PhoneSignupCreationIntent, *PhoneEnrollmentDomain, error) {
		return PhoneSignupCreationIntent{}, nil, invalidPhoneSignupCreation()
	}
	spec, ok := command.Feature()
	registration := PhoneSignupVerifyRegistration()
	_, cookie := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	_, session := command.SessionToken()
	_, recovery := command.RecoveryCode()
	if !ok || nilContributor(owner) || owner.Descriptor() != registration.Contributor || spec.Operation != registration.Operation ||
		plan.Feature == nil || *plan.Feature != registration || plan.SubjectType != "authentication_attempt" || plan.Lifecycle == nil ||
		plan.Lifecycle.EventType != "identifier.verified.v1" || plan.Lifecycle.BeforeVersion != 0 || plan.Lifecycle.AfterVersion != 1 ||
		plan.Lifecycle.EventIndex == ^uint16(0) ||
		plan.OTP == nil || plan.OTP.Mode != OTPConsume || plan.Capability != nil || plan.CapabilityIssuance != nil ||
		plan.Delivery != nil || plan.MFACompletion != nil || plan.MFAContinuation != nil || plan.SignupAcceptance ||
		!cookie || !code || session || recovery || spec.Binding.ValidateFor(registration.Operation) != nil ||
		spec.Binding.ActorKind != authorization.SubjectServiceAccount || spec.Binding.UserID != "" ||
		spec.Binding.AnonymousFlowID == "" || spec.Binding.RecordID != string(spec.Binding.CommandID) || len(plan.Audits) != 1 {
		return bad()
	}
	verificationAudit := plan.Audits[0]
	if verificationAudit.EventType != "identity.identifier.verify" || !verificationAudit.Required || verificationAudit.RetentionClass != "protected" {
		return bad()
	}
	i, domain, err := owner.PhoneSignupCreation(command)
	if err != nil || domain == nil || domain.repository == nil || !domain.reuse.valid() || domain.reuse.reuseCooldown <= 0 ||
		i.Identifier.NormalizationProfile != domain.profile || i.Identifier.NormalizationVersion != domain.version ||
		i.EnrollmentCommandID == spec.Binding.CommandID || string(i.EnrollmentCommandID) != plan.OTP.ChallengeID {
		return bad()
	}
	expected := spec.Binding
	expected.OperationID, expected.AnonymousFlowID, expected.UserID = "identity.user.create", "", i.Creation.Binding.UserID
	expected.RecordID = ""
	expected.SchemaID, expected.SchemaVersion = i.Creation.Binding.SchemaID, i.Creation.Binding.SchemaVersion
	if i.Creation.Binding != expected {
		return bad()
	}
	fields, err := PhoneSignupCreationFields(i)
	if err != nil {
		return bad()
	}
	seen := make(map[string]bool, len(fields))
	for _, actual := range spec.Fields {
		if !strings.HasPrefix(actual.Name, "phone-signup-creation.") {
			continue
		}
		if seen[actual.Name] {
			return bad()
		}
		matched := false
		for _, wanted := range fields {
			if actual.Name != wanted.Name {
				continue
			}
			a, ea := encodeFeatureValue(actual.Value)
			b, eb := encodeFeatureValue(wanted.Value)
			if actual.Value.Kind != wanted.Value.Kind || ea != nil || eb != nil || !bytes.Equal(a, b) {
				return bad()
			}
			matched, seen[actual.Name] = true, true
			break
		}
		if !matched {
			return bad()
		}
	}
	if len(seen) != len(fields) {
		return bad()
	}
	return i, domain, nil
}

// ApplySignupCreation inserts exactly one active account and verified phone
// inside the selected anonymous native verification Apply. The original checked
// consuming OTP reservation, frozen original SMS projection, exact repository
// and retained reuse policy must agree. Occupied/retired phones and existing
// prospective accounts deny, never sign in or retarget to an existing account.
// All writes and original-command recovery linkage share Work; returned User is
// provisional until OTP/pre-auth finalization, session and required effects commit.
func (d *PhoneEnrollmentDomain) ApplySignupCreation(ctx context.Context, w Work, owner PhoneSignupCreationContributor, command identity.Command) (identity.User, error) {
	if err := w.usable(); err != nil {
		return identity.User{}, err
	}
	fail := func(err error) (identity.User, error) { return identity.User{}, w.fail(w.state.ctx, err) }
	if ctx == nil || d == nil || d.repository == nil || nilContributor(owner) {
		return fail(invalidPhoneSignupCreation())
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return identity.User{}, err
	}
	consumed, err := w.OTPConsumption(owner)
	if err != nil || w.state.registrationUser != nil || w.state.registrationAccepted || w.state.creation != nil ||
		w.state.profile != nil || w.state.update != nil || w.state.status != nil || w.state.identifier != nil {
		return fail(invalidPhoneSignupCreation())
	}
	i, domain, err := phoneSignupCreationCommand(owner, command, w.state.execution.reservation.plan.snapshot())
	if err != nil || domain != d || consumed.Command != w.state.binding || consumed.Plan.Mode != OTPConsume ||
		consumed.Plan.ChallengeID != string(i.EnrollmentCommandID) {
		return fail(invalidPhoneSignupCreation())
	}
	enlisted := false
	for _, entry := range w.state.execution.reservation.plan.contributors {
		if entry.descriptor.Owner == "identity/postgres" && entry.contributor == d.repository {
			enlisted = true
		}
	}
	if !enlisted {
		return fail(invalidWork())
	}
	commandID, err := base64.RawURLEncoding.DecodeString(string(consumed.Command.CommandID))
	if err != nil || len(commandID) != 16 {
		return fail(invalidPhoneSignupCreation())
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return identity.User{}, err
	}
	identifier := i.Identifier
	blocked, err := classifyIdentifierReuse(ctx, w, identity.IdentifierChange{Action: identity.IdentifierAttach,
		TenantID: consumed.Command.TenantID, UserID: identifier.UserID, ID: identifier.ID,
		Kind: identity.IdentifierPhone, CanonicalValue: identifier.CanonicalValue}, d.reuse, now, false)
	if err != nil {
		return identity.User{}, err
	}
	if blocked {
		return fail(identity.ConflictError{})
	}
	creationCommand, _ := identity.NewUserCreationCommand(i.Creation)
	creation, _ := creationCommand.CreateUser()
	user, err := d.repository.insertCreation(ctx, w, creation)
	if err != nil {
		return identity.User{}, err
	}
	count, err := w.Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,verified,is_primary,version,verification_state,verification_version,verified_at,normalization_profile,normalization_version) VALUES($1,$2,$3,'phone',$4,$5,true,false,1,2,1,$6,$7,$8)`, string(user.TenantID), string(user.ID), string(identifier.ID), identifier.CanonicalValue, identifier.DisplayValue, now, identifier.NormalizationProfile, int64(identifier.NormalizationVersion))
	if err != nil {
		return identity.User{}, err
	}
	if count != 1 {
		return fail(identity.UnavailableError{})
	}
	verifiedIdentifier := identifier
	verifiedIdentifier.Verified = true
	verification := identity.Verification{IdentifierID: identifier.ID, State: identity.VerificationVerified, Version: 1, VerifiedAt: now}
	if err := recordPhoneVerificationHistory(ctx, w, user.TenantID, user.ID, verifiedIdentifier, verification, false, now); err != nil {
		return identity.User{}, err
	}
	count, err = w.Exec(ctx, `INSERT INTO identity.registration_bindings(tenant_id,purpose,command_id,user_id,identifier_id,credential_id,accepted_only) VALUES($1,$2,$3,$4,$5,NULL,false)`, string(user.TenantID), consumed.Command.OperationID, commandID, string(user.ID), string(identifier.ID))
	if err != nil {
		return identity.User{}, err
	}
	if count != 1 {
		return fail(identity.UnavailableError{})
	}
	w.state.registrationUser = &user
	return user, nil
}

// SignupCreationRecipient reads this Work's actual newly created verified phone
// during the same native Apply invocation. The original anonymous query scope
// remains unchanged; the selected stored account must match the frozen creation.
// It does not fabricate a recipient, grant authentication or renew OTP validity.
func (d *PhoneEnrollmentDomain) SignupCreationRecipient(ctx context.Context, w Work, owner FeatureExecutionContributor, command identity.Command) (RecipientRecord, error) {
	if err := w.usable(); err != nil {
		return RecipientRecord{}, err
	}
	fail := func(err error) (RecipientRecord, error) { return RecipientRecord{}, w.fail(w.state.ctx, err) }
	if ctx == nil || d == nil || d.repository == nil || nilContributor(owner) {
		return fail(invalidPhoneSignupCreation())
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return RecipientRecord{}, err
	}
	consumed, err := w.OTPConsumption(owner)
	if err != nil {
		return fail(err)
	}
	native, ok := owner.(PhoneSignupCreationContributor)
	if !ok {
		return fail(invalidPhoneSignupCreation())
	}
	i, domain, err := phoneSignupCreationCommand(native, command, w.state.execution.reservation.plan.snapshot())
	if err != nil || domain != d || w.state.registrationUser == nil || *w.state.registrationUser != (identity.User{ID: i.Identifier.UserID, TenantID: consumed.Command.TenantID, Status: identity.StatusActive, Version: 1}) {
		return fail(invalidPhoneSignupCreation())
	}
	query := RecipientQuery{TenantID: consumed.Command.TenantID, Kind: identity.IdentifierPhone,
		CanonicalValue: i.Identifier.CanonicalValue, Eligibility: RecipientVerified,
		NormalizationProfile: i.Identifier.NormalizationProfile, NormalizationVersion: i.Identifier.NormalizationVersion}
	rows, err := w.Query(ctx, recipientSelection(query)+" FOR SHARE OF i", string(query.TenantID), string(query.Kind), query.CanonicalValue)
	if err != nil {
		return RecipientRecord{}, err
	}
	record, err := readRecipient(query, rows)
	rows.Close()
	if err != nil {
		return fail(err)
	}
	if record.Suppressed || record.User != *w.state.registrationUser || record.Identifier.ID != i.Identifier.ID ||
		record.Identifier.DisplayValue != i.Identifier.DisplayValue || !record.Identifier.Verified || record.Identifier.Primary ||
		record.Identifier.Version != 1 || record.Verification.Version != 1 {
		return fail(invalidPhoneSignupCreation())
	}
	return record, nil
}

// Original command linkage survives later account changes and payload pruning;
// current account/phone existence must never recreate a committed registration.
func recoverPhoneSignupCreation(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	binding, err := w.Scope()
	if err != nil {
		return RecoveryUnknown, err
	}
	if w.state.plan.feature == nil || *w.state.plan.feature != PhoneSignupVerifyRegistration() || binding.UserID != "" || binding.AnonymousFlowID == "" {
		return RecoveryUnknown, invalidPhoneSignupCreation()
	}
	commandID, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil || len(commandID) != 16 {
		return RecoveryUnknown, invalidPhoneSignupCreation()
	}
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity.registration_bindings WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3),EXISTS(SELECT 1 FROM identity.registration_bindings WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3 AND user_id IS NOT NULL AND identifier_id IS NOT NULL AND credential_id IS NULL AND NOT accepted_only)`, string(binding.TenantID), binding.OperationID, commandID)
	if err != nil {
		return RecoveryUnknown, err
	}
	defer rows.Close()
	var exists, matches bool
	if !rows.Next() || rows.Scan(&exists, &matches) != nil || rows.Next() || rows.Err() != nil {
		return RecoveryUnknown, identity.UnavailableError{}
	}
	if matches {
		return RecoveryCommitted, nil
	}
	if exists {
		return RecoveryUnknown, nil
	}
	return RecoveryNotCommitted, nil
}
