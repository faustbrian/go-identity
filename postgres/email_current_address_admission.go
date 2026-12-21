package postgres

import (
	"bytes"
	"context"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// CurrentAddressChangeRequestContributor is the existing managed email owner
// selected for old-address challenge issuance only. Admission must retain the
// genuine initiating session/recent proof, current policy and candidate intent
// in original encrypted preparation. Generation/restoration use the existing
// preparation protocol; Apply and final checks repeat current admission. There
// is no candidate mutation or independently executable verification service.
type CurrentAddressChangeRequestContributor interface {
	FeaturePreparationContributor
	FeatureCommitContributor
	ValidateCurrentAddressChangeRequest(identity.Command, CommandPlan) error
}

type currentAddressChangeRequestAdmission struct {
	owner     CurrentAddressChangeRequestContributor
	recipient RecipientRecord
	intent    [32]byte
}

func validCurrentAddressChangeRecipient(r RecipientRecord, intent [32]byte) bool {
	return r.Validate() == nil && !r.Suppressed && r.Query.UserID == r.User.ID && r.Query.Kind == identity.IdentifierEmail && r.Query.Eligibility == RecipientVerified && r.Identifier.Primary && r.Identifier.Version < ^uint64(0) && r.Verification.Version < ^uint64(0) && intent != ([32]byte{})
}

// CurrentAddressChangeRequestFields binds a genuine verified primary snapshot
// and the native owner's original candidate/request commitment. The commitment
// must include the complete candidate, callback and initiating proof intent;
// an input digest or these scalar fields alone grants no authority. The native
// owner authenticates retained ciphertext; RequireCurrentAddressChangeRequest
// independently fences the exact current address in the coordinator Work.
// Inputs remain immutable; this pure mapper owns no resources or proof custody.
func CurrentAddressChangeRequestFields(r RecipientRecord, intent [32]byte) ([]identity.FeatureField, error) {
	if !validCurrentAddressChangeRecipient(r, intent) {
		return nil, invalidEmailVerification()
	}
	prefix := "email-current-address."
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: prefix + name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: prefix + name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	return []identity.FeatureField{
		text("identifier", string(r.Identifier.ID)), text("canonical-address", r.Identifier.CanonicalValue),
		number("identifier-version", r.Identifier.Version), number("verification-version", r.Verification.Version),
		number("user-version", r.User.Version), number("user-authority-version", r.UserAuthorityVersion),
		number("identifier-authority-version", r.IdentifierAuthorityVersion), number("credential-authority-version", r.CredentialAuthorityVersion),
		{Name: prefix + "intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bytes.Clone(intent[:])}},
	}, nil
}

func currentAddressChangeRequestFieldsMatch(command identity.Command, r RecipientRecord, intent [32]byte) bool {
	spec, ok := command.Feature()
	fields, err := CurrentAddressChangeRequestFields(r, intent)
	if !ok || err != nil || spec.Operation != CurrentAddressChangeRequestOperation() || spec.Binding.TenantID != r.Query.TenantID || spec.Binding.UserID != r.User.ID || spec.Binding.RecordID != string(r.Identifier.ID) {
		return false
	}
	matched := 0
	for _, actual := range spec.Fields {
		if !strings.HasPrefix(actual.Name, "email-current-address.") {
			continue
		}
		found := false
		for _, expected := range fields {
			if actual.Name != expected.Name {
				continue
			}
			a, ea := encodeFeatureValue(actual.Value)
			b, eb := encodeFeatureValue(expected.Value)
			if ea != nil || eb != nil || actual.Value.Kind != expected.Value.Kind || !bytes.Equal(a, b) {
				return false
			}
			found = true
			matched++
			break
		}
		if !found {
			return false
		}
	}
	return matched == len(fields)
}

// RequireCurrentAddressChangeRequest fences the exact verified primary through
// the existing recipient/authority locks and retains it only for this native
// invocation. The original command must already bind its versions and candidate
// intent. Preparation cannot lend admission to Apply or another Work. This does
// not prove old-address possession, attach a candidate, sign a grant or authorize
// delivery; those remain the selected native and issuer owners. Failure poisons
// Work. Calls borrow serial invocation scope and honor cancellation.
func (w Work) RequireCurrentAddressChangeRequest(ctx context.Context, owner CurrentAddressChangeRequestContributor, r RecipientRecord, intent [32]byte) error {
	if err := w.usable(); err != nil {
		return err
	}
	binding, feature, life, err := w.FeatureScope(owner)
	if ctx == nil || err != nil || feature.Operation != CurrentAddressChangeRequestOperation() || feature.Contributor != (ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}) || !validCurrentAddressChangeRecipient(r, intent) || binding.UserID != r.User.ID || binding.RecordID != string(r.Identifier.ID) || life.BeforeVersion != r.Identifier.Version || life.AfterVersion != r.Identifier.Version || w.state.currentAddressChangeRequest != nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	command := w.state.featurePreparationCommand
	if w.state.featureApplying {
		command = w.state.featureApplyCommand
	}
	if command == nil || !currentAddressChangeRequestFieldsMatch(*command, r, intent) {
		return w.fail(w.state.ctx, invalidWork())
	}
	if err := w.RequireRecipient(ctx, owner, r); err != nil {
		return err
	}
	w.state.currentAddressChangeRequest = &currentAddressChangeRequestAdmission{owner: owner, recipient: r, intent: intent}
	return nil
}

// CurrentAddressChangeRequestCaveats returns the closed unsigned old-address
// metadata for the existing issuer. The native owner must bind the full original
// candidate/callback/proof intent and exact payload tenant, subject, old resource,
// initiating command and exclusive expiry before signing. These copied strings
// carry no signature, proof, permission or resource ownership. Invalid snapshots
// return nil and a redacted error; no signing, persistence or callbacks run.
func CurrentAddressChangeRequestCaveats(r RecipientRecord, intent [32]byte) (map[string]string, error) {
	if !validCurrentAddressChangeRecipient(r, intent) {
		return nil, invalidEmailVerification()
	}
	return currentAddressChangeRequestCaveats(r, intent), nil
}

func currentAddressChangeRequestCaveats(r RecipientRecord, intent [32]byte) map[string]string {
	return map[string]string{
		"email.profile": "management-current-address-v1", "email.confirm_operation": "identity.email.change-request",
		"email.intent":             hex.EncodeToString(intent[:]),
		"email.identifier-version": strconv.FormatUint(r.Identifier.Version, 10), "email.verification-version": strconv.FormatUint(r.Verification.Version, 10),
		"email.user-version": strconv.FormatUint(r.User.Version, 10), "email.user-authority-version": strconv.FormatUint(r.UserAuthorityVersion, 10),
		"email.identifier-authority-version": strconv.FormatUint(r.IdentifierAuthorityVersion, 10), "email.credential-authority-version": strconv.FormatUint(r.CredentialAuthorityVersion, 10),
	}
}

func currentAddressChangeRequestSubject(s *workState, p CommandPlan, payload capability.Payload) (identity.UserID, error) {
	if s == nil || s.currentAddressChangeRequest == nil || !s.featureApplying || !sameParticipant(s.featureInvocation, s.currentAddressChangeRequest.owner) || !validCurrentAddressChangeRequestPlan(s.binding, p, false) || s.featureApplyCommand == nil {
		return "", invalidWork()
	}
	a := s.currentAddressChangeRequest
	if !currentAddressChangeRequestFieldsMatch(*s.featureApplyCommand, a.recipient, a.intent) || payload.Subject != string(s.binding.UserID) || payload.Tenant != string(s.binding.TenantID) || payload.Resource != s.binding.RecordID || payload.CorrelationID != string(s.binding.CommandID) || payload.Operation != "identity.email.change-request" || payload.Bearer || payload.MaxUses != 1 || !payload.ExpiresAt.Equal(p.CapabilityIssuance.Grants[0].ExpiresAt) {
		return "", invalidWork()
	}
	expected := currentAddressChangeRequestCaveats(a.recipient, a.intent)
	if len(payload.Caveats) != len(expected) {
		return "", invalidWork()
	}
	for key, value := range expected {
		if payload.Caveats[key] != value {
			return "", invalidWork()
		}
	}
	return a.recipient.User.ID, nil
}
