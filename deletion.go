package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
)

const (
	// DeletionRequestOperation starts the self-service password confirmation profile.
	DeletionRequestOperation = "identity.deletion.request"
	// DeletionConfirmOperation consumes its one-use confirmation and admits denial.
	DeletionConfirmOperation = "identity.deletion.confirm"
	// DeletionRequestSchema identifies the immutable version-one request intent.
	DeletionRequestSchema = "identity.deletion.request.v1"
	// DeletionConfirmSchema identifies the version-one confirmation command.
	DeletionConfirmSchema = "identity.deletion.confirm.v1"
	// DeletionManifestVersion identifies the exact required cleanup owner set.
	DeletionManifestVersion = "identity-lifecycle-consumers-v1"
)

// DeletionRequestCommandSpec freezes self-service scope before native password
// reauthentication. Values are not evidence of authentication or freshness.
// The native owner must check the original session, proof, all expected primary
// versions and configured consumer manifest atomically. No deletion occurs here.
type DeletionRequestCommandSpec struct {
	Binding                                                             CommandBinding
	ExpectedUserVersion, ExpectedAuthorityVersion, ExpectedPrivacyEpoch uint64
	ExpectedLegalHoldVersion                                            uint64
	SessionID                                                           string
	SessionVersion                                                      uint64
	RetentionPolicyVersion                                              uint64
	ConsumerManifestSHA256                                              [32]byte
}

// DeletionConfirmCommandSpec retains the original frozen request rather than
// adopting newly observed versions. Binding has a distinct confirmation command
// ID and the same tenant, user, actor and policy. Grant is authenticated metadata,
// not proof custody or a committed consumption result.
type DeletionConfirmCommandSpec struct {
	Binding CommandBinding
	Request DeletionRequestCommandSpec
	Grant   capability.Grant
}

type deletionConfirmCommand struct {
	spec  DeletionConfirmCommandSpec
	proof capability.Proof
}

// NewDeletionRequestCommand validates structural self intent without I/O.
func NewDeletionRequestCommand(s DeletionRequestCommandSpec) (Command, error) {
	if !validDeletionRequest(s) {
		return Command{}, InvalidInputError{Field: "deletion_request"}
	}
	return Command{deletionRequest: &s}, nil
}

// RequestDeletion returns the exact immutable structural request, not authority.
func (c Command) RequestDeletion() (DeletionRequestCommandSpec, bool) {
	if c.deletionRequest == nil {
		return DeletionRequestCommandSpec{}, false
	}
	s := *c.deletionRequest
	c.deletionRequest = nil
	return s, c == (Command{})
}

// NewDeletionConfirmCommand binds original opaque capability custody to the
// complete request digest. Issuer trust, exclusive expiry, original issuance,
// native session eligibility and atomic one-use consumption remain native-owner
// checks. The command cannot be serialized or used as an authentication result.
func NewDeletionConfirmCommand(s DeletionConfirmCommandSpec, proof capability.Proof) (Command, error) {
	if !validDeletionConfirmBinding(s.Binding) || !validDeletionRequest(s.Request) || s.Binding.CommandID == s.Request.Binding.CommandID ||
		s.Binding.TenantID != s.Request.Binding.TenantID || s.Binding.UserID != s.Request.Binding.UserID || s.Binding.ActorID != s.Request.Binding.ActorID ||
		s.Binding.PolicyID != s.Request.Binding.PolicyID || s.Binding.PolicyVersion != s.Request.Binding.PolicyVersion ||
		s.Grant.EnvelopeDigest() == ([32]byte{}) || proof.ValidateBounds(32, 4096) != nil {
		return Command{}, InvalidInputError{Field: "deletion_confirmation"}
	}
	p := s.Grant.Payload()
	if p.MaxUses != 1 || p.Bearer || len(p.Audiences) != 1 || len(p.Caveats) != 1 ||
		s.Grant.Authorize(capability.Use{Issuer: p.Issuer, Audience: p.Audiences[0], Tenant: string(s.Binding.TenantID), Subject: string(s.Binding.UserID),
			Resource: string(s.Binding.UserID), Operation: DeletionConfirmOperation, Caveats: deletionCaveats(s.Request)}) != nil {
		return Command{}, InvalidInputError{Field: "deletion_confirmation"}
	}
	return Command{deletionConfirm: &deletionConfirmCommand{spec: s, proof: proof}}, nil
}

// ConfirmDeletion returns the exact metadata projection for native mapping.
func (c Command) ConfirmDeletion() (DeletionConfirmCommandSpec, bool) {
	if c.deletionConfirm == nil {
		return DeletionConfirmCommandSpec{}, false
	}
	s := c.deletionConfirm.spec
	c.deletionConfirm = nil
	return s, c == (Command{})
}

// DeletionConfirmationProof retains original opaque custody, never token bytes.
func (c Command) DeletionConfirmationProof() (capability.Proof, bool) {
	if _, ok := c.ConfirmDeletion(); !ok {
		return capability.Proof{}, false
	}
	return c.deletionConfirm.proof, true
}

func validDeletionRequest(s DeletionRequestCommandSpec) bool {
	return validDeletionRequestBinding(s.Binding) && canAdvanceAnonymizeVersion(s.ExpectedUserVersion) && canAdvanceAnonymizeVersion(s.ExpectedAuthorityVersion) &&
		canAdvanceAnonymizeVersion(s.ExpectedPrivacyEpoch) && s.ExpectedLegalHoldVersion > 0 && validDirectoryID(s.SessionID) && s.SessionVersion > 0 &&
		s.RetentionPolicyVersion > 0 && s.ConsumerManifestSHA256 != ([32]byte{})
}

func validDeletionRequestBinding(b CommandBinding) bool {
	return validDeletionBinding(b, DeletionRequestOperation, DeletionRequestSchema)
}
func validDeletionConfirmBinding(b CommandBinding) bool {
	return validDeletionBinding(b, DeletionConfirmOperation, DeletionConfirmSchema)
}
func validDeletionBinding(b CommandBinding, operation, schema string) bool {
	_, ok := decodeID(string(b.CommandID))
	return ok && b.OperationID == operation && b.SchemaID == schema && b.SchemaVersion == 1 && b.ActorKind == authorization.SubjectUser &&
		b.ActorID == ActorID(b.UserID) && validDirectoryID(string(b.TenantID)) && validDirectoryID(string(b.UserID)) &&
		b.AnonymousFlowID == "" && b.RecordID == "" && b.LinkMode == 0 && validDirectoryID(b.PolicyID) && b.PolicyVersion > 0 && validDirectoryID(b.CorrelationID)
}

// DeletionIntentDigest binds every original field to a stable, domain-separated
// confirmation caveat. This digest grants neither proof issuance nor deletion.
func DeletionIntentDigest(s DeletionRequestCommandSpec) ([32]byte, error) {
	if !validDeletionRequest(s) {
		return [32]byte{}, InvalidInputError{Field: "deletion_intent"}
	}
	b := s.Binding
	wire, err := json.Marshal([]any{"identity-deletion-request-v1", b.CommandID, b.TenantID, b.UserID, b.ActorID, b.ActorKind, b.OperationID, b.PolicyID, b.PolicyVersion,
		b.SchemaID, b.SchemaVersion, b.CorrelationID, s.ExpectedUserVersion, s.ExpectedAuthorityVersion, s.ExpectedPrivacyEpoch, s.ExpectedLegalHoldVersion,
		s.SessionID, s.SessionVersion, s.RetentionPolicyVersion, s.ConsumerManifestSHA256})
	if err != nil {
		return [32]byte{}, UnavailableError{}
	}
	return sha256.Sum256(wire), nil
}

func deletionCaveats(s DeletionRequestCommandSpec) map[string]string {
	digest, _ := DeletionIntentDigest(s)
	return map[string]string{"deletion_intent": hex.EncodeToString(digest[:])}
}

// BuildDeletionConfirmationPayload builds unsigned one-use capability intent
// for the selected native issuer after password/session verification. The native
// issuer owns the random ID. Whole-second expiry is exclusive and at most five
// minutes after trusted issuance. This helper cannot mint or consume authority.
func BuildDeletionConfirmationPayload(s DeletionRequestCommandSpec, issuer, audience string, issued, expires time.Time) (capability.Payload, error) {
	if !validDeletionRequest(s) || !validClaimIssuer(issuer) || !validDirectoryID(audience) || issued.IsZero() || expires.IsZero() || issued.Nanosecond() != 0 || expires.Nanosecond() != 0 ||
		!expires.After(issued) || expires.Sub(issued) > 5*time.Minute {
		return capability.Payload{}, InvalidInputError{Field: "deletion_confirmation"}
	}
	return capability.Payload{Version: 1, Issuer: issuer, Audiences: []string{audience}, Subject: string(s.Binding.UserID), Tenant: string(s.Binding.TenantID), Resource: string(s.Binding.UserID),
		Operation: DeletionConfirmOperation, MaxUses: 1, IssuedAt: issued.UTC(), NotBefore: issued.UTC(), ExpiresAt: expires.UTC(), Caveats: deletionCaveats(s)}, nil
}

// DeletionConsumers returns the complete ordered identity_delete manifest.
// Unavailable consumers remain pending; this is not the anonymization manifest.
func DeletionConsumers() []string {
	return []string{"identity/session", "identity/session/valkey", "identity/password", "identity/email", "identity/phone", "identity/otp", "identity/mfa", "webauthn", "passkey",
		"identity/oauth", "identity/oauth/onetap", "identity/oauth/proxy", "identity/apikey", "identity/apikey/valkey", "identity/impersonation", "identity/i18n", "organization", "sso", "scim", "scim/organization",
		"oauth-server", "oauth-server/device", "oauth-server/oidc", "identity/risk", "identity/delivery", "authorization", "authorization/valkey", "capability/postgres", "audit"}
}

// DeletionRequestReceipt is original confirmation issuance, not denial or cleanup.
// It contains no bearer and is not sufficient to recover or reissue one.
type DeletionRequestReceipt struct {
	IntentDigest [32]byte
	ExpiresAt    time.Time
}

// DeletionReceipt is an immutable authority-denying pending admission. It never
// acknowledges consumer effects, hard deletion, external deletion or completion.
type DeletionReceipt struct {
	RequestCommandID                           CommandID
	PreviousUserVersion, UserVersion           uint64
	PreviousAuthorityVersion, AuthorityVersion uint64
	PreviousPrivacyEpoch, PrivacyEpoch         uint64
	CascadeID                                  CascadeID
	Generation                                 uint64
	Status                                     RevocationStatus
	ManifestVersion                            string
	ConsumerManifestSHA256                     [32]byte
}

func validDeletionResult(r CommandResult) bool {
	request := r.Binding.OperationID == DeletionRequestOperation
	if request && !validDeletionRequestBinding(r.Binding) || !request && !validDeletionConfirmBinding(r.Binding) {
		return false
	}
	switch r.Outcome {
	case CommitOutcomeCommitted:
		if !validDirectoryID(r.AuditEventID) {
			return false
		}
		if request {
			if r.DeletionRequest == nil || r.DeletionRequest.IntentDigest == ([32]byte{}) || r.DeletionRequest.ExpiresAt.IsZero() || r.DeletionRequest.ExpiresAt.Nanosecond() != 0 {
				return false
			}
			r.DeletionRequest = nil
		} else {
			p := r.Deletion
			if p == nil || p.RequestCommandID == r.Binding.CommandID || !validDeletionPending(*p) {
				return false
			}
			r.Deletion = nil
		}
		r.AuditEventID = ""
	case CommitOutcomeNotCommitted, CommitOutcomeUnknown, CommitOutcomeConflict:
	case CommitOutcomeInProgress:
		if r.RetryAfter <= 0 || r.RetryAfter > time.Minute {
			return false
		}
		r.RetryAfter = 0
	case CommitOutcomeInvalid:
		return false
	default:
		return false
	}
	r.Binding = CommandBinding{}
	r.Outcome = CommitOutcomeInvalid
	return r == (CommandResult{})
}

func validDeletionPending(p DeletionReceipt) bool {
	_, command := decodeID(string(p.RequestCommandID))
	_, cascade := decodeID(string(p.CascadeID))
	return command && cascade && p.Generation == 1 && p.Status == RevocationPending && p.ManifestVersion == DeletionManifestVersion && p.ConsumerManifestSHA256 != ([32]byte{}) &&
		canAdvanceAnonymizeVersion(p.PreviousUserVersion) && p.UserVersion == p.PreviousUserVersion+1 &&
		canAdvanceAnonymizeVersion(p.PreviousAuthorityVersion) && p.AuthorityVersion == p.PreviousAuthorityVersion+1 &&
		canAdvanceAnonymizeVersion(p.PreviousPrivacyEpoch) && p.PrivacyEpoch == p.PreviousPrivacyEpoch+1
}

func (DeletionRequestCommandSpec) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.DeletionRequestCommandSpec(redacted)")
}
func (DeletionConfirmCommandSpec) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.DeletionConfirmCommandSpec(redacted)")
}

// SoleOrganizationOwnerError refuses deleting a user who is the only owner of
// an organization in any state: nobody would remain able to manage or delete
// it. It is definite, journaled and replayed as itself, and is neither a
// ForbiddenError nor a ConflictError; transports map it explicitly.
type SoleOrganizationOwnerError struct{}

func (SoleOrganizationOwnerError) Error() string { return "identity: sole organization owner" }

// OrganizationOwnershipUnboundedError refuses deleting a user whose
// organization ownership exceeds what the sole-owner check reads in one
// bound, so the check cannot decide. It is definite, journaled and replayed
// as itself, and is neither a ForbiddenError nor a ConflictError.
type OrganizationOwnershipUnboundedError struct{}

func (OrganizationOwnershipUnboundedError) Error() string {
	return "identity: organization ownership exceeds the sole-owner bound"
}
