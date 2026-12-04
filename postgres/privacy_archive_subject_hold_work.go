package postgres

import (
	"context"
	"reflect"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const (
	privacyArchiveHoldPlaceID   = "identity.privacy-export.hold-place"
	privacyArchiveHoldReleaseID = "identity.privacy-export.hold-release"
	privacyArchiveHoldSubject   = "privacy_archive_hold"
)

// PrivacyArchiveHoldPlaceRegistration selects the session PostgreSQL owner of
// the native subject hold placement. The declaration grants no authority.
func PrivacyArchiveHoldPlaceRegistration() FeatureRegistration {
	return archiveHoldRegistration(privacyArchiveHoldPlaceID)
}

// PrivacyArchiveHoldReleaseRegistration selects the session PostgreSQL owner
// of the native subject hold release. The declaration cannot release storage.
func PrivacyArchiveHoldReleaseRegistration() FeatureRegistration {
	return archiveHoldRegistration(privacyArchiveHoldReleaseID)
}

func archiveHoldRegistration(operation string) FeatureRegistration {
	return FeatureRegistration{
		Operation: identity.FeatureOperation{
			Owner: "identity/postgres", OperationID: operation, SchemaID: operation + ".native-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequential,
		},
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.privacy_export.hold", Version: 1},
	}
}

func privacyArchiveHoldClaimed(operation, schema string) bool {
	return operation == privacyArchiveHoldPlaceID || operation == privacyArchiveHoldReleaseID ||
		schema == privacyArchiveHoldPlaceID+".native-v1" || schema == privacyArchiveHoldReleaseID+".native-v1"
}

func privacyArchiveHoldSelected(r *FeatureRegistration) bool {
	return r != nil && (*r == PrivacyArchiveHoldPlaceRegistration() || *r == PrivacyArchiveHoldReleaseRegistration())
}

func privacyArchiveHoldEvents(placing bool) (lifecycle, audit string) {
	if placing {
		return "privacy.archive_hold_placed.v1", "identity.privacy_export.place_hold"
	}
	return "privacy.archive_hold_released.v1", "identity.privacy_export.release_hold"
}

func validPrivacyArchiveHoldBinding(b identity.CommandBinding, operation identity.FeatureOperation) bool {
	if b.ValidateFor(operation) != nil || b.ActorKind != authorization.SubjectUser ||
		b.RecordID != string(b.UserID) || b.AnonymousFlowID != "" {
		return false
	}
	_, tenantErr := identity.ParseSubjectID(string(b.TenantID))
	_, subjectErr := identity.ParseSubjectID(string(b.UserID))
	_, actorErr := identity.ParseSubjectID(string(b.ActorID))
	return tenantErr == nil && subjectErr == nil && actorErr == nil
}

func validPrivacyArchiveHoldLifecycle(p LifecyclePlan, placing bool) bool {
	lifecycle, _ := privacyArchiveHoldEvents(placing)
	return p.EventType == lifecycle && p.BeforeVersion > 0 && p.BeforeVersion < ^uint64(0) && p.AfterVersion == p.BeforeVersion+1
}

func validPrivacyArchiveHoldPlan(b identity.CommandBinding, p CommandPlan) bool {
	if !privacyArchiveHoldSelected(p.Feature) || !validPrivacyArchiveHoldBinding(b, p.Feature.Operation) ||
		p.SubjectType != privacyArchiveHoldSubject || p.Lifecycle == nil || len(p.Audits) != 1 {
		return false
	}
	placing := p.Feature.Operation.OperationID == privacyArchiveHoldPlaceID
	_, audit := privacyArchiveHoldEvents(placing)
	a := p.Audits[0]
	if !validPrivacyArchiveHoldLifecycle(*p.Lifecycle, placing) || a.EventType != audit || !a.Required ||
		a.SchemaVersion != 1 || a.EventIndex != 0 || a.RequiredRecordCount != 1 || a.RetentionClass != "protected" {
		return false
	}
	// Holds use only the ordinary feature envelope. Reject every optional
	// effect, including an alternate feature envelope added in the future.
	p.Feature, p.Lifecycle, p.Audits, p.Contributors = nil, nil, nil, nil
	p.SubjectType, p.Digest = "", [32]byte{}
	return reflect.ValueOf(p).IsZero()
}

func validPrivacyArchiveHoldCommand(command identity.Command, registration FeatureRegistration, lifecycle LifecyclePlan) bool {
	spec, ok := command.Feature()
	if !ok || spec.Operation != registration.Operation || !validPrivacyArchiveHoldBinding(spec.Binding, spec.Operation) ||
		len(spec.Fields) != 4 || !validPrivacyArchiveHoldLifecycle(lifecycle, spec.Operation.OperationID == privacyArchiveHoldPlaceID) {
		return false
	}
	for _, field := range spec.Fields {
		value := field.Value
		switch field.Name {
		case "archive-hold.expected-version":
			if value.Kind != identity.FeatureUint64 || value.Uint64 != lifecycle.BeforeVersion {
				return false
			}
		case "archive-hold.actor-session":
			if _, err := identity.ParseSubjectID(value.Text); value.Kind != identity.FeatureText || err != nil {
				return false
			}
		case "archive-hold.actor-session-version":
			if value.Kind != identity.FeatureUint64 || value.Uint64 == 0 {
				return false
			}
		case "archive-hold.reason":
			if value.Kind != identity.FeatureText || !featureEventName(value.Text) {
				return false
			}
		default:
			return false
		}
	}
	return true // Feature commands have already rejected duplicate fields.
}

const lockPrivacyArchiveHoldSubjectsSQL = `SELECT user_id FROM identity.users
 WHERE tenant_id=$1 AND user_id IN($2,$3) ORDER BY user_id FOR UPDATE`

// LockPrivacyArchiveHoldSubjects acquires the original actor and target rows in
// the same order used by other two-subject commands. Call before taking lower
// level session or factor locks. It proves neither current authority nor a hold.
func (w Work) LockPrivacyArchiveHoldSubjects(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) error {
	b, _, _, err := w.privacyArchiveHoldScope(ctx, owner, command)
	if err != nil {
		return err
	}
	if w.state.privacyArchiveHoldSubjectsLocked {
		return nil
	}
	actor, subject := string(b.ActorID), string(b.UserID)
	rows, err := w.Query(ctx, lockPrivacyArchiveHoldSubjectsSQL, string(b.TenantID), actor, subject)
	if err != nil {
		return err
	}
	defer rows.Close()
	actorFound, subjectFound := false, false
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		switch id {
		case actor:
			actorFound = true
			subjectFound = subjectFound || actor == subject
		case subject:
			subjectFound = true
		default:
			return w.fail(ctx, identity.UnavailableError{})
		}
	}
	if err := rows.Err(); err != nil {
		return w.fail(ctx, err)
	}
	if !actorFound || !subjectFound {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	w.state.privacyArchiveHoldSubjectsLocked = true
	return nil
}

// ApplyPrivacyArchiveHold changes the original subject and its retained current
// export in the same Work. Only the exact registered execution participant may
// call it after current actor authorization and ordered subject locking. The
// provisional receipt never authorizes storage access; the transaction can
// still roll back on a later authority, audit, lifecycle or commit failure.
func (w Work) ApplyPrivacyArchiveHold(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, keys []identity.PrivacyExportEvidenceKey) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	b, registration, lifecycle, err := w.privacyArchiveHoldScope(ctx, owner, command)
	if err != nil {
		return zero, err
	}
	s := w.state
	if !s.privacyArchiveHoldSubjectsLocked || s.privacyArchiveHoldApplied {
		return zero, w.fail(ctx, invalidWork())
	}
	s.sqlStarted = true
	call, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	placing := registration.Operation.OperationID == privacyArchiveHoldPlaceID
	result, err := applyPrivacyArchiveHoldForWork(call, s.tx, b.TenantID, b.UserID, lifecycle.BeforeVersion, placing, keys)
	if err != nil {
		return zero, w.fail(ctx, err)
	}
	s.privacyArchiveHoldApplied = true
	return identity.FeatureReceipt{Operation: registration.Operation, BeforeVersion: lifecycle.BeforeVersion, AfterVersion: result.version}, nil
}

func (w Work) privacyArchiveHoldScope(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) (identity.CommandBinding, FeatureRegistration, LifecyclePlan, error) {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return identity.CommandBinding{}, FeatureRegistration{}, LifecyclePlan{}, err
	}
	b, registration, lifecycle, err := w.FeatureScope(owner)
	if err != nil || w.state.rows != nil || w.state.tx == nil ||
		!privacyArchiveHoldSelected(&registration) || !validPrivacyArchiveHoldCommand(command, registration, lifecycle) {
		return identity.CommandBinding{}, FeatureRegistration{}, LifecyclePlan{}, w.fail(ctx, invalidWork())
	}
	return b, registration, lifecycle, nil
}
