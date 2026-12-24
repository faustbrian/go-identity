package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"strconv"
	"strings"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func nativeRevokeOne(command identity.Command) (session.SessionCommand, error) {
	native, _, err := nativeRevokeIntent(command)
	return native, err
}

func (r *Repository) validateRevokeOnePlan(command identity.Command, p kernel.CommandPlan) error {
	if r == nil || r.issueAdmission == nil {
		return session.ErrInvalidSessionCommand
	}
	native, source, err := nativeRevokeIntent(command)
	if err != nil {
		return err
	}
	one, _ := revokeOneCommandScope(native)
	return r.validateRevokeOneScope(one, source, p)
}

func (r *Repository) validateCanonicalRevokeOnePlan(command identity.Command, p kernel.CommandPlan) error {
	if r == nil || r.issueAdmission == nil {
		return session.ErrInvalidSessionCommand
	}
	native, source, err := nativeCanonicalRevokeIntent(command)
	if err != nil {
		return err
	}
	one, _ := revokeOneCommandScope(native)
	if p.Lifecycle == nil || p.Lifecycle.EventIndex != 0 {
		return session.ErrInvalidSessionCommand
	}
	return r.validateRevokeOneScope(one, source, p)
}

func (r *Repository) validateRevokeOneScope(one revokeOneScope, source *revokeSource, p kernel.CommandPlan) error {
	spec, _ := one.target.Bindings()
	// A referenced caller is admitted in Work once its record is re-read.
	if source != nil && source.reference == nil {
		if _, err := r.revokeRecordAdmission(source.record, one.binding); err != nil {
			return err
		}
	}
	if _, err := r.revokeRecordAdmission(one.target, one.binding); err != nil {
		return err
	}
	if p.Feature == nil || p.Feature.Contributor != r.Descriptor() || p.Feature.Operation != one.operation || p.SubjectType != "session" || p.Capability != nil || p.Lifecycle == nil || p.Lifecycle.EventType != "session.revoked.v1" || p.Lifecycle.BeforeVersion != spec.Version || p.Lifecycle.AfterVersion != spec.Version+1 || p.Lifecycle.CanonicalEventID != one.eventID || len(p.Audits) != 1 {
		return session.ErrInvalidSessionCommand
	}
	a := p.Audits[0]
	if a.EventType != "identity.session.revoke" || a.SchemaVersion != 1 || !a.Required || a.RequiredRecordCount != 1 || a.RetentionClass != "standard" && a.RetentionClass != "protected" {
		return session.ErrInvalidSessionCommand
	}
	return nil
}

// The native mutation is not caller authentication. The owned service must
// supply opaque current caller custody and policy Allow before reservation.
// Here every original target owner is checked on the coordinator's primary
// transaction, with locks retained until its terminal commit/abort. Supported
// single-factor targets cannot omit another applicable authority dimension.
func (r *Repository) applyRevokeOne(ctx context.Context, w kernel.Work, one session.RevokeOneCommandSpec) (identity.FeatureReceipt, error) {
	if r.issueAdmission == nil || r.maximumDuration <= 0 {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	spec, err := one.Session.Bindings()
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	b, feature, transition, err := w.FeatureScope(r)
	if err != nil || b != one.Binding || feature.Operation != session.RevokeOneOperation() || transition.BeforeVersion != spec.Version || transition.AfterVersion != spec.Version+1 {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	return r.applySingleSessionRevocation(ctx, w, r, b, feature, transition, one.Session)
}

func (r *Repository) applySingleSessionRevocation(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, b identity.CommandBinding, feature kernel.FeatureRegistration, transition kernel.LifecyclePlan, original session.Session) (identity.FeatureReceipt, error) {
	return r.applySingleSessionRevocationWithCSRF(ctx, w, owner, b, feature, transition, original, nil)
}

// Local signout and federated effects share the same session mutation and
// journal. Enterprise logout checks its original CSRF after the write lock;
// the other profiles have independent admission and retain their old checks.
func (r *Repository) applySingleSessionRevocationWithCSRF(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, b identity.CommandBinding, feature kernel.FeatureRegistration, transition kernel.LifecyclePlan, original session.Session, csrf *revokeCSRFInput) (identity.FeatureReceipt, error) {
	// Provider logout starts (enterprise and identity/oauth) carry the
	// original session's CSRF; the other profiles retain their old checks.
	enterprise := b.OperationID == kernel.SSOOIDCLogoutOperation().OperationID || b.OperationID == kernel.SSOSAMLLogoutStartOperation().OperationID ||
		b.OperationID == kernel.OAuthLogoutStartOperation().OperationID
	if enterprise != (csrf != nil) {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	spec, err := original.Bindings()
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err = r.requireRevokeRecordAuthorityFor(bounded, w, owner, original, b); err != nil {
		return identity.FeatureReceipt{}, err
	}
	vector, _ := spec.Authority.Bindings()
	if vector.Organization.Present {
		if err := r.requireIssueFamily(bounded, w, spec, true); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	// Acquire the mutation lock before the shared record admission, so two
	// revokers cannot both hold SHARE then deadlock upgrading the same target.
	rows, err := w.Query(bounded, `SELECT record::text FROM `+r.schema+`.sessions WHERE tenant_id=$1 AND user_id=$2 AND session_id=$3 AND version=$4::numeric AND state='active' FOR UPDATE`, string(b.TenantID), string(b.UserID), b.RecordID, strconv.FormatUint(spec.Version, 10))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	var locked []byte
	err = readSessionAdmission(rows, &locked)
	rows.Close()
	if err != nil {
		return identity.FeatureReceipt{}, admissionError(bounded, err)
	}
	// This remains the exact original active record, not a refreshed vector.
	// Family share locks prevent concurrent family revocation from crossing the
	// transition; no family or sibling version is advanced by this operation.
	c := Config{Schema: strings.Trim(r.schema, "\""), MaximumDuration: r.maximumDuration}
	if csrf != nil {
		err = RequireCSRF(bounded, w, c, original, csrf.token, csrf.key)
	} else {
		err = RequireSession(bounded, w, c, original)
	}
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := r.requireRevokeOrganization(bounded, w, owner, b, original); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return r.writeSingleSessionRevocation(bounded, w, b, feature, transition, original)
}

// The caller owns admission and any locks; this CAS retains the existing
// terminal state and journal for both self-service and administrator writes.
func (r *Repository) writeSingleSessionRevocation(ctx context.Context, w kernel.Work, b identity.CommandBinding, feature kernel.FeatureRegistration, transition kernel.LifecyclePlan, original session.Session) (identity.FeatureReceipt, error) {
	payload, _, err := encodeRecord(original)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	n, err := w.Exec(ctx, `UPDATE `+r.schema+`.sessions SET state='revoked' WHERE tenant_id=$1 AND user_id=$2 AND session_id=$3 AND version=$4::numeric AND state='active' AND record=$5::jsonb`, string(b.TenantID), string(b.UserID), b.RecordID, strconv.FormatUint(transition.BeforeVersion, 10), string(payload))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	id, digest := revocationEvidence(b, transition)
	recordDigest := sha256.Sum256(payload)
	// The original record/version remains immutable. The terminal successor is
	// retained independently of payload cleanup, never used to resurrect a row.
	n, err = w.Exec(ctx, `INSERT INTO `+r.schema+`.session_revocations(tenant_id,command_id,purpose,user_id,session_id,before_version,after_version,binding_digest,record_digest) VALUES($1,$2,$3,$4,$5,$6::numeric,$7::numeric,$8,$9)`, string(b.TenantID), id, b.OperationID, string(b.UserID), b.RecordID, strconv.FormatUint(transition.BeforeVersion, 10), strconv.FormatUint(transition.AfterVersion, 10), digest[:], recordDigest[:])
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: feature.Operation, BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}, nil
}

func (r *Repository) recoverRevokeOne(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return r.recoverSingleSessionRevocation(ctx, w, r, session.RevokeOneOperation())
}

func (r *Repository) recoverSingleSessionRevocation(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor, op identity.FeatureOperation) (kernel.RecoveryStatus, error) {
	b, feature, transition, err := w.FeatureScope(owner)
	if err != nil || feature.Operation != op || transition.BeforeVersion == 0 || transition.BeforeVersion == ^uint64(0) || transition.AfterVersion != transition.BeforeVersion+1 {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	return r.readSingleSessionRevocationReceipt(ctx, w, b, transition, nil)
}

func (r *Repository) readSingleSessionRevocationReceipt(ctx context.Context, w kernel.RecoveryWork, b identity.CommandBinding, transition kernel.LifecyclePlan, expectedRecord []byte) (kernel.RecoveryStatus, error) {
	id, digest := revocationEvidence(b, transition)
	rows, err := w.Query(ctx, `SELECT purpose,user_id,session_id,before_version::text,after_version::text,binding_digest,record_digest FROM `+r.schema+`.session_revocations WHERE tenant_id=$1 AND command_id=$2`, string(b.TenantID), id)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err = rows.Err(); err != nil {
			return kernel.RecoveryUnknown, err
		}
		return kernel.RecoveryNotCommitted, nil
	}
	var purpose, user, target, before, after string
	var stored, record []byte
	if err = rows.Scan(&purpose, &user, &target, &before, &after, &stored, &record); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if purpose != b.OperationID || user != string(b.UserID) || target != b.RecordID || before != strconv.FormatUint(transition.BeforeVersion, 10) || after != strconv.FormatUint(transition.AfterVersion, 10) || subtle.ConstantTimeCompare(stored, digest[:]) != 1 || len(record) != sha256.Size ||
		expectedRecord != nil && subtle.ConstantTimeCompare(record, expectedRecord) != 1 {
		return kernel.RecoveryUnknown, nil
	}
	return kernel.RecoveryCommitted, nil
}
