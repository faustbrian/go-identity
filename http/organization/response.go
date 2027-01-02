package organizationhttp

import (
	"errors"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

// CommandScope is explicit safe original-command correlation, never permission
// to disclose or execute. Persist it for direct current-authorized recovery;
// no separate HTTP recovery endpoint is selected by this finite feature.
type CommandScope struct {
	CommandID     identity.CommandID        `json:"commandID"`
	TenantID      identity.TenantID         `json:"tenantID"`
	UserID        identity.UserID           `json:"userID"`
	ActorID       identity.ActorID          `json:"actorID"`
	ActorKind     authorization.SubjectKind `json:"actorKind"`
	OperationID   string                    `json:"operationID"`
	RecordID      string                    `json:"recordID"`
	PolicyID      string                    `json:"policyID"`
	PolicyVersion uint64                    `json:"policyVersion"`
	SchemaID      string                    `json:"schemaID"`
	SchemaVersion uint32                    `json:"schemaVersion"`
	CorrelationID string                    `json:"correlationID"`
}

// MutationResponse retains the native outcome even alongside an error. Only an
// actual validated committed receipt sets Committed. Unknown never means safe
// retry execution; keep the original request key/input or direct recovery scope.
type MutationResponse struct {
	Committed      bool               `json:"committed"`
	CommitOutcome  string             `json:"commitOutcome"`
	CommandID      identity.CommandID `json:"commandID,omitempty"`
	OrganizationID organization.ID    `json:"organizationID,omitempty"`
	MemberID       identity.UserID    `json:"memberID,omitempty"`
	BeforeVersion  uint64             `json:"beforeVersion,omitempty"`
	AfterVersion   uint64             `json:"afterVersion,omitempty"`
	Recovery       *CommandScope      `json:"recovery,omitempty"`
	// Cascade is set only for a committed identity.organization.delete.
	Cascade *CascadeView `json:"cascade,omitempty"`
	Error   string       `json:"error,omitempty"`
}

// SlugAvailableResponse is advisory tenant-local occupancy, not a reservation.
// No organization identity, membership or reusable authority is disclosed.
type SlugAvailableResponse struct {
	Available bool `json:"available"`
}

// OrganizationView discloses selected organization metadata, no authority vector.
type OrganizationView struct {
	ID      organization.ID `json:"id"`
	Name    string          `json:"name"`
	Slug    string          `json:"slug"`
	Version uint64          `json:"version"`
}

// ActiveOrganizationResponse is the exact current session's selection. An
// unselected session returns selected:false and organization:null.
type ActiveOrganizationResponse struct {
	Selected     bool              `json:"selected"`
	Organization *OrganizationView `json:"organization"`
}

func activeOrganizationResponse(in *requestInput, result organization.ActiveOrganizationView) (ActiveOrganizationResponse, error) {
	var zero ActiveOrganizationResponse
	source, err := in.observed.Session.Bindings()
	if err != nil || result.SessionID != source.SessionID || result.SessionVersion != source.Version {
		return zero, identityhttp.ErrUnavailable
	}
	authority, err := source.Authority.Bindings()
	if err != nil || result.Selected != authority.Organization.Present {
		return zero, identityhttp.ErrUnavailable
	}
	if !result.Selected {
		if result.Organization != (organization.Organization{}) || result.Member != (organization.Member{}) {
			return zero, identityhttp.ErrUnavailable
		}
		return zero, nil
	}
	if !boundedID(authority.ActiveOrganizationID) || result.Organization.Version != authority.Organization.Binding.Version {
		return zero, identityhttp.ErrUnavailable
	}
	scoped := *in
	scoped.org = organization.ID(authority.ActiveOrganizationID)
	view, err := readResponse(&scoped, organization.View{Organization: result.Organization, Actor: result.Member})
	if err != nil {
		return zero, err
	}
	return ActiveOrganizationResponse{Selected: true, Organization: &view.Organization}, nil
}

// OrganizationListResponse is the current subject's bounded metadata page.
// Organizations is always an array. NextCursor is an optional non-authoritative
// native continuation, not an active organization or reusable membership proof.
type OrganizationListResponse struct {
	Organizations []OrganizationView              `json:"organizations"`
	NextCursor    organization.OrganizationCursor `json:"nextCursor,omitempty"`
}

func organizationListResponse(in *requestInput, result organization.ListOrganizationsResult) (OrganizationListResponse, error) {
	var zero OrganizationListResponse
	if len(result.Organizations) > int(in.limit) || result.NextCursor != "" && (!boundedOrganizationCursor(string(result.NextCursor)) || len(result.Organizations) == 0) {
		return zero, identityhttp.ErrUnavailable
	}
	out := OrganizationListResponse{Organizations: make([]OrganizationView, len(result.Organizations)), NextCursor: result.NextCursor}
	for i, org := range result.Organizations {
		if org.TenantID != in.auth.TenantID || !org.Active || org.Version == 0 || !boundedID(string(org.ID)) || len(org.Name) < 1 || len(org.Name) > 256 || !utf8.ValidString(org.Name) || !validSlugCandidate(org.Slug) || i > 0 && result.Organizations[i-1].ID >= org.ID {
			return zero, identityhttp.ErrUnavailable
		}
		out.Organizations[i] = OrganizationView{ID: org.ID, Name: org.Name, Slug: org.Slug, Version: org.Version}
	}
	return out, nil
}

// MemberView contains current safe membership metadata, never reusable authority.
type MemberView struct {
	UserID  identity.UserID   `json:"userID"`
	Role    organization.Role `json:"role"`
	Version uint64            `json:"version"`
}

// ReadResponse is the explicit authorized get/page projection. A list always
// returns Members (including an empty array) and an exclusive optional cursor.
type ReadResponse struct {
	Organization OrganizationView `json:"organization"`
	Membership   MemberView       `json:"membership"`
	Members      *[]MemberView    `json:"members,omitempty"`
	NextCursor   identity.UserID  `json:"nextCursor,omitempty"`
}

// ambiguousMutation answers a mutation the owner ran and may have committed
// when nothing ties its receipt to this request: the outcome is unknown and
// the owner-supplied command is withheld, never echoed.
func ambiguousMutation() MutationResponse {
	return MutationResponse{CommitOutcome: "unknown", Error: "unavailable"}
}

func mutationResponse(in *requestInput, result organization.StoreResult, err error) (int, MutationResponse) {
	out := MutationResponse{CommitOutcome: "none"}
	status := 200
	if err != nil {
		status, out.Error = domainFailure(err)
	}
	r := result.Receipt
	b := r.Binding
	if b == (identity.CommandBinding{}) {
		if err == nil {
			status, out.Error = 503, "unavailable"
		}
		return status, out
	}
	target := in.user
	if in.op == organization.ActiveSet || in.op == organization.Create || in.op == organization.Update || in.op == organization.LeaveMember || in.op == organization.InvitationCancel || in.op == organization.InvitationReject || in.op == organization.InvitationExpire || lifecycleOperation(in.op) || in.op == organization.Delete || teamCRUDMutation(in.op) || roleCRUDMutation(in.op) {
		target = in.actor
	}
	if in.op == organization.InvitationResend {
		// The recipient is fixed by the exact native invitation, not a new
		// transport selector. Validate its native receipt without inventing one.
		target = result.MemberID
	}
	validRecord := result.OrganizationID == organization.ID(b.RecordID) && (in.op == organization.Create || organization.ID(b.RecordID) == in.org)
	if in.op == organization.ActiveSet {
		source, e := in.observed.Session.Bindings()
		// Native selection receipts describe the transition of one session.
		// They never disclose the target organization, including after a retry.
		validRecord = e == nil && b.RecordID == source.SessionID && result.OrganizationID == ""
	}
	if in.op == organization.InvitationSend {
		validRecord = boundedID(string(result.InvitationID)) && result.InvitationID == organization.ID(b.RecordID) && result.OrganizationID == in.org
	}
	if in.op == organization.InvitationAccept {
		validRecord = result.InvitationID == in.invitationID && b.RecordID == string(in.invitationID) && result.OrganizationID == in.org && b.CommandID == in.commandID && b.CorrelationID == in.correlation
	}
	if in.op == organization.InvitationResend || in.op == organization.InvitationCancel || in.op == organization.InvitationReject || in.op == organization.InvitationExpire {
		validRecord = result.InvitationID == in.invitationID && b.RecordID == string(in.invitationID) && result.OrganizationID == in.org
	}
	if b.ValidateFor(in.commandDescriptor()) != nil || b.TenantID != in.auth.TenantID || b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(in.actor) || b.UserID != target || result.MemberID != b.UserID || !validRecord {
		return 503, ambiguousMutation()
	}
	// The binding does not contain the organization epoch. A committed mutation
	// for another epoch cannot establish this request's original correlation;
	// reject it before exporting metadata. Genuine unknown receipts have no
	// committed versions and retain their validated binding for reconciliation.
	if (in.op == organization.LeaveMember || in.op == organization.OwnerTransfer || lifecycleOperation(in.op) || in.op == organization.Delete || teamMembershipMutation(in.op) || teamCRUDMutation(in.op) || roleCRUDMutation(in.op)) && r.Outcome == identity.CommitOutcomeCommitted && (r.Feature == nil || r.Feature.BeforeVersion != in.orgVersion || r.Feature.AfterVersion != in.orgVersion+1) {
		return 503, ambiguousMutation()
	}
	// Native expiry receipts advance the invitation epoch, not the organization
	// epoch. Withhold another intent's binding before exporting correlation.
	if in.op == organization.InvitationExpire && r.Outcome == identity.CommitOutcomeCommitted && (r.Feature == nil || r.Feature.Operation != in.op.Descriptor() || r.Feature.BeforeVersion != in.invitationVersion || r.Feature.AfterVersion != in.invitationVersion+1) {
		return 503, ambiguousMutation()
	}
	out.CommandID, out.OrganizationID, out.MemberID = b.CommandID, result.OrganizationID, result.MemberID
	if teamCRUDMutation(in.op) {
		out.MemberID = "" // Team CRUD does not create or replace organization membership.
	}
	if roleCRUDMutation(in.op) {
		out.MemberID = "" // Custom-role CRUD changes policy, not a member snapshot.
	}
	if in.op == organization.InvitationSend || in.op == organization.InvitationResend || in.op == organization.InvitationCancel || in.op == organization.InvitationReject || in.op == organization.InvitationExpire {
		out.MemberID = "" // These invitation transitions do not create membership.
	}
	out.Recovery = &CommandScope{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID, PolicyID: b.PolicyID, PolicyVersion: b.PolicyVersion, SchemaID: b.SchemaID, SchemaVersion: b.SchemaVersion, CorrelationID: b.CorrelationID}
	if r.Outcome == identity.CommitOutcomeInvalid {
		if status >= 500 || err == nil {
			// A receipt bound to this request without a valid outcome does not
			// prove the owner did not commit: unknown, with the validated
			// correlation kept for reconciliation as for an unknown outcome.
			out.CommitOutcome, status, out.Error = "unknown", 503, "unavailable"
		}
		return status, out
	}
	if r.Validate() != nil || r.Feature == nil || r.Feature.Operation != in.commandDescriptor() {
		out.CommitOutcome, out.Error = "unknown", "unavailable"
		return 503, out
	}
	expectedBefore := in.orgVersion
	if in.op == organization.ActiveSet {
		// A later switch may have advanced the live session on a matching
		// retry. Report the original transition, not the current selection.
		expectedBefore = r.Feature.BeforeVersion
		if r.Outcome == identity.CommitOutcomeCommitted && (expectedBefore == 0 || expectedBefore == ^uint64(0)) {
			return 503, ambiguousMutation()
		}
	}
	if in.op == organization.Create || in.op == organization.InvitationSend {
		expectedBefore = 0
	}
	if in.op == organization.InvitationAccept || in.op == organization.InvitationResend || in.op == organization.InvitationCancel || in.op == organization.InvitationReject || in.op == organization.InvitationExpire {
		expectedBefore = in.invitationVersion
	}
	if r.Outcome == identity.CommitOutcomeCommitted && (r.Feature.BeforeVersion != expectedBefore || r.Feature.AfterVersion != expectedBefore+1) {
		out.CommitOutcome, out.Error = "unknown", "unavailable"
		return 503, out
	}
	switch r.Outcome {
	case identity.CommitOutcomeCommitted:
		out.CommitOutcome, out.Committed = "committed", true
		out.BeforeVersion, out.AfterVersion = r.Feature.BeforeVersion, r.Feature.AfterVersion
	case identity.CommitOutcomeNotCommitted:
		out.CommitOutcome = "not_committed"
		if err == nil {
			status, out.Error = 503, "unavailable"
		}
	case identity.CommitOutcomeUnknown:
		out.CommitOutcome = "unknown"
		status, out.Error = 503, "unavailable"
	case identity.CommitOutcomeConflict:
		out.CommitOutcome = "conflict"
		status, out.Error = 409, "conflict"
	case identity.CommitOutcomeInProgress:
		out.CommitOutcome = "in_progress"
		status, out.Error = 409, "in_progress"
	default:
		return 503, ambiguousMutation()
	}
	return status, out
}
func domainFailure(err error) (int, string) {
	switch {
	case errors.Is(err, organization.ErrInvalidInput):
		return 400, "invalid_request"
	case errors.Is(err, organization.ErrHoldUninitialized):
		return 409, "hold_uninitialized"
	case errors.Is(err, organization.ErrForbidden):
		return 403, "forbidden"
	case errors.Is(err, organization.ErrLastOwner):
		return 409, "last_owner"
	case errors.Is(err, organization.ErrConflict):
		return 409, "conflict"
	case errors.Is(err, organization.ErrLimit):
		return 409, "limit_exceeded"
	default:
		return 503, "unavailable"
	}
}
func readResponse(in *requestInput, v organization.View) (ReadResponse, error) {
	var out ReadResponse
	if v.Organization.TenantID != in.auth.TenantID || v.Organization.ID != in.org || !v.Organization.Active || v.Organization.Version == 0 || len(v.Organization.Name) == 0 || len(v.Organization.Name) > 256 || !utf8.ValidString(v.Organization.Name) || len(v.Organization.Slug) == 0 || len(v.Organization.Slug) > 63 || !utf8.ValidString(v.Organization.Slug) || v.Actor.TenantID != in.auth.TenantID || v.Actor.OrganizationID != in.org || v.Actor.UserID != in.actor || !validMember(v.Actor) {
		return out, identityhttp.ErrUnavailable
	}
	out.Organization = OrganizationView{ID: v.Organization.ID, Name: v.Organization.Name, Slug: v.Organization.Slug, Version: v.Organization.Version}
	out.Membership = MemberView{UserID: v.Actor.UserID, Role: v.Actor.Role, Version: v.Actor.Version}
	if in.op == organization.ListMembers {
		if len(v.Members) > int(in.limit) || v.NextCursor != "" && !boundedID(string(v.NextCursor)) {
			return ReadResponse{}, identityhttp.ErrUnavailable
		}
		members := make([]MemberView, len(v.Members))
		previous := in.cursor
		for i, m := range v.Members {
			if !validMember(m) || m.TenantID != in.auth.TenantID || m.OrganizationID != in.org || string(m.UserID) <= string(previous) {
				return ReadResponse{}, identityhttp.ErrUnavailable
			}
			previous = m.UserID
			members[i] = MemberView{UserID: m.UserID, Role: m.Role, Version: m.Version}
		}
		if v.NextCursor != "" && (len(members) == 0 || v.NextCursor != previous) {
			return ReadResponse{}, identityhttp.ErrUnavailable
		}
		out.Members, out.NextCursor = &members, v.NextCursor
	}
	return out, nil
}
func validMember(m organization.Member) bool {
	return m.Active && m.Version > 0 && m.Role.Valid() && boundedID(string(m.UserID))
}
