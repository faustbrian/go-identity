package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"github.com/faustbrian/go-capability/v2"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// This decoder deliberately discards the proof's JSON value. Retirement opens
// authenticated original metadata but never parses or returns a usable proof.
type oneTapRetirementDiscardedProof struct{}

func (*oneTapRetirementDiscardedProof) UnmarshalJSON([]byte) error { return nil }

func (s *OneTapStartService) openOneTapRetirementGrant(ctx context.Context, original identity.CommandBinding, expires time.Time, ciphertext []byte) (kernel.CapabilityPlan, error) {
	// Custody is sealed under the profile of the policy version the original
	// ran under, which admission allows to be earlier than the current one.
	if s.profileAt == nil {
		return kernel.CapabilityPlan{}, identity.ForbiddenError{}
	}
	profile, err := s.profileAt(original.PolicyVersion)
	if err != nil {
		return kernel.CapabilityPlan{}, identity.ForbiddenError{}
	}
	aad, err := oneTapCallbackAAD(original, profile, expires)
	if err != nil {
		return kernel.CapabilityPlan{}, err
	}
	var stored struct {
		Original rpStoredBinding
		Grant    rpStoredGrant
		Proof    oneTapRetirementDiscardedProof
		Device   string `json:",omitempty"`
		// Retirement does not depend on the start's authority versions, and
		// retires custody sealed before they were recorded.
		GlobalVersion, TenantVersion uint64 `json:",omitempty"`
	}
	if err := s.openOneTapClassified(ctx, aad, ciphertext, 65536, &stored); err != nil {
		return kernel.CapabilityPlan{}, err
	}
	grant := kernel.CapabilityPlan(stored.Grant)
	purpose := capability.Purpose(oneTapCallbackPurpose)
	if s.link != nil {
		purpose = oneTapLinkCallbackPurpose
	}
	// A redirect start records the initiating device beside its grant; a popup
	// start records none.
	redirect := s.selected.Mode == session.PreAuthProviderRedirect
	if identity.CommandBinding(stored.Original) != original || (stored.Device != "") != redirect || grant.Purpose != purpose || grant.MaxUses != 1 || !grant.ExpiresAt.Equal(expires) {
		return kernel.CapabilityPlan{}, identity.ForbiddenError{}
	}
	return grant, nil
}

type oneTapRetirementErasure struct {
	schema string
	args   []any
	issued time.Time
}

func (p *oneTapRetirementPhase) authenticateOneTapRetirementCustody(ctx context.Context, w kernel.Work, scope kernel.OneTapOriginRetirementScope, grant kernel.CapabilityPlan) (identity.CommandBinding, session.PreAuthTransaction, oneTapRetirementErasure, error) {
	deny := func(err error) (identity.CommandBinding, session.PreAuthTransaction, oneTapRetirementErasure, error) {
		return identity.CommandBinding{}, session.PreAuthTransaction{}, oneTapRetirementErasure{}, err
	}
	s, c := p.service, p.service.config()
	record, err := sessionpg.ReadProviderPreAuth(ctx, w, c.Session, scope.TenantID, scope.FlowID, s.selected)
	if err != nil {
		return deny(err)
	}
	bound, err := record.ProviderBindings()
	if err != nil || !s.oneTapRetirementRecordAdmitted(bound) {
		return deny(identity.ForbiddenError{})
	}
	flow := bound.Transaction.Binding
	if (s.link != nil) != (scope.OriginUserID != "") {
		return deny(identity.ForbiddenError{})
	}
	op := kernel.OneTapStartOperation()
	// The original start ran under the policy version its flow recorded, which
	// admission allows to be earlier than this service's current one.
	original := identity.CommandBinding{CommandID: scope.OriginCommandID, TenantID: scope.TenantID, ActorID: c.Issuance.ActorID,
		ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: string(scope.FlowID), RecordID: string(scope.FlowID), CorrelationID: string(scope.OriginCommandID),
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: flow.Intent.PolicyID, PolicyVersion: flow.Intent.PolicyVersion}
	if s.link != nil {
		// The signed-in link start is its user's own; the sealed custody binds
		// that exact start, so another user's name cannot open it.
		link := kernel.OneTapLinkStartOperation()
		original.AnonymousFlowID, original.ActorID, original.ActorKind, original.UserID = "", identity.ActorID(scope.OriginUserID), authorization.SubjectUser, scope.OriginUserID
		original.SchemaID, original.SchemaVersion = link.SchemaID, link.SchemaVersion
	}
	flowID, _ := base64.RawURLEncoding.Strict().DecodeString(string(scope.FlowID))
	originID, _ := base64.RawURLEncoding.Strict().DecodeString(string(scope.OriginCommandID))
	var storedOrigin, ciphertext []byte
	var operation string
	var issued, expires time.Time
	var erased bool
	var storedUser *string
	if s.link != nil {
		err = readRetirementCustody(ctx, w, oneTapLinkRetirementCustodySQL(c.Schema), []any{string(scope.TenantID), flowID}, &storedOrigin, &operation, &issued, &expires, &ciphertext, &erased, &storedUser)
	} else {
		err = readRetirementCustody(ctx, w, oneTapRetirementCustodySQL(c.Schema), []any{string(scope.TenantID), flowID}, &storedOrigin, &operation, &issued, &expires, &ciphertext, &erased)
	}
	defer clear(ciphertext)
	if err != nil {
		return deny(err)
	}
	if erased || !bytes.Equal(storedOrigin, originID) || operation != oneTapStartOperationID || !issued.Equal(flow.IssuedAt) || !expires.Equal(flow.ExpiresAt) ||
		s.link != nil && (storedUser == nil || *storedUser != string(scope.OriginUserID)) {
		return deny(identity.ForbiddenError{})
	}
	sealedGrant, err := s.openOneTapRetirementGrant(ctx, original, flow.ExpiresAt, ciphertext)
	if err != nil {
		return deny(err)
	}
	if sealedGrant != grant {
		return deny(identity.ForbiddenError{})
	}
	digest := sha256.Sum256(ciphertext)
	mutation := oneTapRetirementErasure{schema: c.Schema, args: []any{string(scope.TenantID), flowID, originID, operation, issued, expires, digest[:]}, issued: issued}
	return original, record, mutation, nil
}

// oneTapRetirementRecordAdmitted is the intent admission retirement applies to
// a restored original: this service's provider binding, origin, policy ID,
// start action, popup callback and five-minute whole-second lifetime, issued
// under the current policy version or an earlier one. Discovery applies the
// same check so it never offers a flow retirement refuses.
func (s *OneTapStartService) oneTapRetirementRecordAdmitted(bound session.ProviderPreAuthTransactionSpec) bool {
	return s.oneTapRetirementPolicy(bound) == oneTapRetirementPolicyAdmitted
}

type oneTapRetirementPolicyFit uint8

const (
	oneTapRetirementPolicyForeign oneTapRetirementPolicyFit = iota
	oneTapRetirementPolicyAdmitted
	// oneTapRetirementPolicyNewer is this service's own flow issued under a
	// later version of its policy, which a newer rollout owns.
	oneTapRetirementPolicyNewer
)

// oneTapRetirementPolicy classifies a restored original. Versions only rise
// within one policy ID, so an earlier version is this deployment's own earlier
// rollout and retires here; live callbacks still require the current version.
func (s *OneTapStartService) oneTapRetirementPolicy(bound session.ProviderPreAuthTransactionSpec) oneTapRetirementPolicyFit {
	c := s.config()
	flow, intent := bound.Transaction.Binding, bound.Transaction.Binding.Intent
	// A link owner and an anonymous owner of the same provider share one
	// selected binding and custody table; each retires only its own flows.
	if (intent.InitiatingSubject != ([32]byte{})) != (s.link != nil) {
		return oneTapRetirementPolicyForeign
	}
	if bound.Provider != s.selected || flow.ExpiresAt.Sub(flow.IssuedAt) != 5*time.Minute || flow.IssuedAt.Nanosecond() != 0 ||
		intent.Action != oneTapStartOperationID || intent.Origin != c.Issuance.Origin || intent.CallbackURL != c.Issuance.CallbackURL ||
		intent.PolicyID != c.Issuance.PolicyID || intent.PolicyVersion == 0 {
		return oneTapRetirementPolicyForeign
	}
	if intent.PolicyVersion > c.Issuance.PolicyVersion {
		return oneTapRetirementPolicyNewer
	}
	return oneTapRetirementPolicyAdmitted
}

func oneTapRetirementCustodySQL(schema string) string {
	return `SELECT origin_command_id,origin_operation,issued_at,expires_at,proof_ciphertext,erased_at IS NOT NULL
 FROM ` + rpQuotedSchema(schema) + `.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$2`
}

func oneTapLinkRetirementCustodySQL(schema string) string {
	return `SELECT origin_command_id,origin_operation,issued_at,expires_at,proof_ciphertext,erased_at IS NOT NULL,origin_user_id
 FROM ` + rpQuotedSchema(schema) + `.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$2`
}

func oneTapRetirementEraseSQL(schema string) string {
	// Unlike live callback erasure, source-authorized retirement must also erase
	// expired custody. The immutable original deadline is compared, not renewed.
	// $8 is oneTapGrantEraseInstant over database time and the issuance stamp:
	// issued_at may lead database time by up to identity.MaximumStampLead, and
	// erased_at records the later instant so erased_at>=issued_at holds.
	return `UPDATE ` + rpQuotedSchema(schema) + `.onetap_callback_grants
 SET proof_ciphertext=NULL,erased_at=greatest(pg_catalog.clock_timestamp(),$8::timestamptz)
 WHERE tenant_id=$1 AND flow_id=$2 AND origin_command_id IS NOT DISTINCT FROM $3 AND origin_operation=$4
 AND issued_at=$5 AND expires_at=$6 AND issued_at<=$8::timestamptz AND erased_at IS NULL
 AND pg_catalog.sha256(proof_ciphertext)=$7`
}

func (m oneTapRetirementErasure) erase(ctx context.Context, w kernel.Work) error {
	database, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	at, err := oneTapGrantEraseInstant(database, m.issued)
	if err != nil {
		return err
	}
	count, err := w.Exec(ctx, oneTapRetirementEraseSQL(m.schema), append(append([]any(nil), m.args...), at)...)
	if err != nil {
		return err
	}
	if count != 1 {
		return identity.ConflictError{}
	}
	return nil
}
