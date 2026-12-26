package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const userAnonymizeSettleSubject = "user"

// UserAnonymizeSettleRegistration identifies the identity owner's terminal
// settlement of one anonymization cascade generation. It is a record-subject
// command of a deployment service account whose record is the user; no
// session authorizes it. Registration grants no authority or waiver.
func UserAnonymizeSettleRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/postgres", ContractID: "identity.user.anonymize-settlement", Version: 1},
		Operation:   identity.UserAnonymizeSettleOperation(),
	}
}

// ErrUserAnonymizeSettlementPending means the generation cannot terminalize
// yet: a frozen consumer has no owner application or an export object is not
// erased (or retained under the live hold). Nothing was written; the cascade
// stays pending and fail closed.
var ErrUserAnonymizeSettlementPending = errors.New("postgres: user anonymization settlement pending")

// UserAnonymizeSettlement is the identity owner's settlement participant. It
// verifies, in the settlement's own Work, that the cascade generation is still
// pending, that the user version and privacy epoch are the ones the cascade
// froze, and that every frozen consumer has an owner application and every
// export object is erased, or retained encrypted while the live legal hold
// stands. It then moves the user to anonymized and the cascade to anonymized,
// or anonymized-held under the hold. It holds no pool or resources.
//
// Closure trusts only identity.user_anonymize_consumer_applications. Each
// consumer's application service alone decides which acknowledgement statuses
// close it (applied, and not-applicable only where that consumer's rule
// permits it, as LIFECYCLE_CASCADES and LIFECYCLE_CONSUMERS require), so
// settlement never reinterprets an acknowledgement. Limited outcomes and
// waivers are not accepted yet.
type UserAnonymizeSettlement struct {
	// absence proves never-composed consumers; nil proves none.
	absence UserAnonymizeConsumerAbsence
}

// Descriptor selects the identity owner's settlement participant.
func (UserAnonymizeSettlement) Descriptor() ContributorDescriptor {
	return UserAnonymizeSettleRegistration().Contributor
}

// FeatureOperations claims only the settlement operation.
func (UserAnonymizeSettlement) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{identity.UserAnonymizeSettleOperation()}
}

// UserAnonymizeSettlementScope selects one exact generation and the user
// version the reconciler observed with the cascade still pending.
type UserAnonymizeSettlementScope struct {
	Cascade     UserAnonymizeCascadeScope
	UserVersion uint64
}

// Format keeps pseudonymous subject and cascade identifiers out of diagnostics.
func (UserAnonymizeSettlementScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeSettlementScope(redacted)"))
}

// PrepareSettle freezes one settlement intent. It is not authorization, and
// it does not observe whether the generation can settle.
func (UserAnonymizeSettlement) PrepareSettle(b identity.CommandBinding, scope UserAnonymizeSettlementScope) (identity.Command, error) {
	if !userAnonymizeSettleBinding(b) || b.RecordID != string(scope.Cascade.UserID) || b.TenantID != scope.Cascade.TenantID ||
		!validSettlementScope(scope) {
		return identity.Command{}, identity.InvalidInputError{Field: "user_anonymize_settle"}
	}
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: identity.UserAnonymizeSettleOperation(), Binding: b, Fields: []identity.FeatureField{
		{Name: "anonymize.cascade-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(scope.Cascade.CascadeID)}},
		{Name: "anonymize.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: scope.Cascade.Generation}},
		{Name: "anonymize.user-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: scope.UserVersion}},
	}})
}

func validSettlementScope(scope UserAnonymizeSettlementScope) bool {
	_, err := identity.ParseCascadeID(string(scope.Cascade.CascadeID))
	return err == nil && scope.Cascade.Generation == 1 && scope.UserVersion > 0 && scope.UserVersion < ^uint64(0) &&
		validDirectoryText(string(scope.Cascade.TenantID)) && validDirectoryText(string(scope.Cascade.UserID))
}

func validDirectoryText(s string) bool {
	return queryScopeText(s)
}

func userAnonymizeSettleBinding(b identity.CommandBinding) bool {
	if b.ValidateFor(identity.UserAnonymizeSettleOperation()) != nil || b.ActorKind != authorization.SubjectServiceAccount || b.UserID != "" ||
		b.AnonymousFlowID != "" || b.RecordID == "" || b.CorrelationID != string(b.CommandID) {
		return false
	}
	_, err := identity.ParseSubjectID(string(b.ActorID))
	return err == nil
}

func decodeUserAnonymizeSettle(c identity.Command) (identity.FeatureCommandSpec, UserAnonymizeSettlementScope, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_settle"}
	s, ok := c.Feature()
	if !ok || s.Operation != identity.UserAnonymizeSettleOperation() || !userAnonymizeSettleBinding(s.Binding) || len(s.Fields) != 3 {
		return s, UserAnonymizeSettlementScope{}, invalid
	}
	scope := UserAnonymizeSettlementScope{Cascade: UserAnonymizeCascadeScope{TenantID: s.Binding.TenantID, UserID: identity.UserID(s.Binding.RecordID)}}
	for _, f := range s.Fields {
		switch {
		case f.Name == "anonymize.cascade-id" && f.Value.Kind == identity.FeatureText:
			scope.Cascade.CascadeID = identity.CascadeID(f.Value.Text)
		case f.Name == "anonymize.generation" && f.Value.Kind == identity.FeatureUint64:
			scope.Cascade.Generation = f.Value.Uint64
		case f.Name == "anonymize.user-version" && f.Value.Kind == identity.FeatureUint64:
			scope.UserVersion = f.Value.Uint64
		default:
			return s, UserAnonymizeSettlementScope{}, invalid
		}
	}
	if !validSettlementScope(scope) {
		return s, UserAnonymizeSettlementScope{}, invalid
	}
	return s, scope, nil
}

// ValidateFeatureCommand binds the settlement to its plain lifecycle event
// (the user version before and after) and one required protected audit.
func (UserAnonymizeSettlement) ValidateFeatureCommand(c identity.Command, p CommandPlan) error {
	s, scope, err := decodeUserAnonymizeSettle(c)
	if err != nil || p.Feature == nil || *p.Feature != UserAnonymizeSettleRegistration() || p.SubjectType != userAnonymizeSettleSubject ||
		p.Lifecycle == nil || p.Lifecycle.EventType != identity.UserAnonymizedEvent || p.Lifecycle.EventIndex != 0 ||
		p.Lifecycle.BeforeVersion != scope.UserVersion || p.Lifecycle.AfterVersion != scope.UserVersion+1 || len(p.Audits) != 1 ||
		p.Capability != nil || p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation {
		return identity.InvalidInputError{Field: "user_anonymize_settle"}
	}
	a := p.Audits[0]
	if a.EventType != s.Operation.OperationID || a.SchemaVersion != 1 || !a.Required || a.RequiredRecordCount != 1 || a.RetentionClass != "protected" || a.RetentionPolicyVersion == 0 {
		return identity.InvalidInputError{Field: "user_anonymize_settle"}
	}
	return nil
}

type settlementQuery interface {
	Query(context.Context, string, ...any) (*WorkRows, error)
}

// settlementScan scans the single row of one settlement read.
type settlementScan func(ctx context.Context, sql string, args []any, dest ...any) error

// workScan reads through the settlement's own Work.
func workScan(q settlementQuery) settlementScan {
	return func(ctx context.Context, sql string, args []any, dest ...any) error {
		return settlementRow(ctx, q, sql, args, dest...)
	}
}

// settlementRow scans the single row a settlement read selects. No row is
// pgx.ErrNoRows; more than one is UnavailableError.
func settlementRow(ctx context.Context, q settlementQuery, sql string, args []any, dest ...any) error {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return pgx.ErrNoRows
	}
	if err := rows.Scan(dest...); err != nil {
		return err
	}
	if rows.Next() {
		return identity.UnavailableError{}
	}
	return rows.Err()
}

// ApplyFeature rechecks the whole closure under the user and cascade locks and
// commits the terminal transition in the same Work. A closure that reopened
// after the service observed it, or a moved user, epoch or generation, is
// ConflictError. Every error rolls the Work back.
func (o UserAnonymizeSettlement) ApplyFeature(ctx context.Context, w Work, c identity.Command) (identity.FeatureReceipt, error) {
	s, scope, err := decodeUserAnonymizeSettle(c)
	if ctx == nil || err != nil || w.RequireFeatureCommand(ctx, o, c) != nil {
		return identity.FeatureReceipt{}, identity.InvalidInputError{Field: "user_anonymize_settle"}
	}
	b, reg, life, err := w.FeatureScope(o)
	if err != nil || b != s.Binding || reg != UserAnonymizeSettleRegistration() || life.BeforeVersion != scope.UserVersion || life.AfterVersion != scope.UserVersion+1 {
		return identity.FeatureReceipt{}, identity.InvalidInputError{Field: "user_anonymize_settle"}
	}
	held, err := lockUserAnonymizeSettlement(ctx, w, scope)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	// Consumers this graph never composed close as never-composed, proven
	// under the composition record's share lock in this same Work.
	if o.absence != nil {
		pending, err := openUserAnonymizeClosure(ctx, workScan(w), scope.Cascade, held)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		proven, err := neverComposed(ctx, o.absence, UserAnonymizeAbsenceRead(workScan(w)), scope.Cascade, pending.ConsumerIDs, true)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if err := recordNeverComposed(ctx, w, scope.Cascade, proven); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if open, err := openUserAnonymizeClosure(ctx, workScan(w), scope.Cascade, held); err != nil {
		return identity.FeatureReceipt{}, err
	} else if open.Consumers != 0 || open.Objects != 0 {
		// The service already observed a complete closure before reserving;
		// Work keeps only typed outcomes, so a reopened closure is a conflict.
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	tenant, user, cascade := string(scope.Cascade.TenantID), string(scope.Cascade.UserID), string(scope.Cascade.CascadeID)
	before := strconv.FormatUint(scope.UserVersion, 10)
	n, err := w.Exec(ctx, `UPDATE identity.users SET status='anonymized',privacy_disposition='idle',version=version+1
 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::text::numeric AND privacy_disposition='anonymization-pending' AND status IN ('suspended','banned')`, tenant, user, before)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	state := "anonymized"
	if held {
		state = "anonymized-held"
	}
	n, err = w.Exec(ctx, `UPDATE identity.user_anonymize_cascades SET state=$4,settled_at=statement_timestamp(),settled_command_key=$5
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending'`, tenant, cascade, strconv.FormatUint(scope.Cascade.Generation, 10), state, key)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: scope.UserVersion, AfterVersion: scope.UserVersion + 1}, nil
}

// lockUserAnonymizeSettlement locks the user, then the cascade, and returns
// the live legal hold. The user must still be the pending, denied subject at
// the observed version, with the cascade's frozen user version and epoch.
func lockUserAnonymizeSettlement(ctx context.Context, q settlementQuery, scope UserAnonymizeSettlementScope) (bool, error) {
	tenant, user := string(scope.Cascade.TenantID), string(scope.Cascade.UserID)
	var status, disposition, version, epoch, holdVersion string
	var held bool
	err := settlementRow(ctx, q, `SELECT status,privacy_disposition,version::text,privacy_epoch::text,legal_hold,legal_hold_version::text FROM identity.users
 WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, []any{tenant, user}, &status, &disposition, &version, &epoch, &held, &holdVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, identity.ConflictError{}
	}
	if err != nil {
		return false, readFailure(ctx, err)
	}
	if disposition != "anonymization-pending" || (status != "suspended" && status != "banned") || version != strconv.FormatUint(scope.UserVersion, 10) {
		return false, identity.ConflictError{}
	}
	var cascadeUser, cascadeVersion, cascadeEpoch, cascadeHoldVersion, state string
	var cascadeHeld bool
	err = settlementRow(ctx, q, `SELECT user_id,user_version::text,privacy_epoch::text,legal_hold,legal_hold_version::text,state FROM identity.user_anonymize_cascades
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric FOR UPDATE`, []any{tenant, string(scope.Cascade.CascadeID), strconv.FormatUint(scope.Cascade.Generation, 10)},
		&cascadeUser, &cascadeVersion, &cascadeEpoch, &cascadeHeld, &cascadeHoldVersion, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, identity.ConflictError{}
	}
	if err != nil {
		return false, readFailure(ctx, err)
	}
	if cascadeUser != user || state != "pending" || cascadeVersion != version {
		return false, identity.ConflictError{}
	}
	// The hold may move after admission. Accept only the epoch and hold
	// history the native hold writer can produce, by the same rule the export
	// cut and consumer admission use; the live hold decides the outcome.
	cut, cutErr := strconv.ParseUint(cascadeEpoch, 10, 64)
	now, nowErr := strconv.ParseUint(epoch, 10, 64)
	oldHold, oldHoldErr := strconv.ParseUint(cascadeHoldVersion, 10, 64)
	hold, holdErr := strconv.ParseUint(holdVersion, 10, 64)
	if cutErr != nil || nowErr != nil || oldHoldErr != nil || holdErr != nil {
		return false, identity.UnavailableError{}
	}
	if now < cut || hold < oldHold || !anonymizedExportHoldMatches(cascadeHeld, held, hold-oldHold, now-cut) {
		return false, identity.ConflictError{}
	}
	return held, nil
}

// UserAnonymizeOpenClosure counts what still blocks settlement: frozen
// consumers without an owner application and export objects that are neither
// erased nor retained encrypted under the live hold.
type UserAnonymizeOpenClosure struct {
	Consumers, Objects int
	// ConsumerIDs names the frozen consumers without an owner application and
	// ObjectIDs the blocking export objects, each sorted and capped at 32.
	ConsumerIDs, ObjectIDs []string
}

func openUserAnonymizeClosure(ctx context.Context, scan settlementScan, scope UserAnonymizeCascadeScope, held bool) (UserAnonymizeOpenClosure, error) {
	var open UserAnonymizeOpenClosure
	var consumers, objects string
	err := scan(ctx, `WITH consumers AS (
 SELECT m.consumer_id FROM identity.user_anonymize_consumers m WHERE m.tenant_id=$1 AND m.cascade_id=$2 AND m.generation=$3::text::numeric
  AND NOT EXISTS (SELECT 1 FROM identity.user_anonymize_consumer_applications a
   WHERE (a.tenant_id,a.cascade_id,a.generation,a.consumer_id)=(m.tenant_id,m.cascade_id,m.generation,m.consumer_id))),
objects AS (
 SELECT o.object_id FROM identity.privacy_export_objects o WHERE o.tenant_id=$1 AND o.user_id=$4
  AND o.status<>'erased' AND NOT ($5 AND o.status='retained-encrypted-under-hold'))
SELECT (SELECT count(*) FROM consumers),(SELECT count(*) FROM objects),
 COALESCE((SELECT json_agg(consumer_id ORDER BY consumer_id) FROM (SELECT consumer_id FROM consumers ORDER BY consumer_id LIMIT 32) c),'[]')::text,
 COALESCE((SELECT json_agg(object_id ORDER BY object_id) FROM (SELECT object_id FROM objects ORDER BY object_id LIMIT 32) b),'[]')::text`,
		[]any{string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID), held},
		&open.Consumers, &open.Objects, &consumers, &objects)
	if err != nil {
		return UserAnonymizeOpenClosure{}, readFailure(ctx, err)
	}
	// Work scans only scalar destinations, so the capped identifier lists
	// travel as JSON text arrays.
	if json.Unmarshal([]byte(consumers), &open.ConsumerIDs) != nil || json.Unmarshal([]byte(objects), &open.ObjectIDs) != nil {
		return UserAnonymizeOpenClosure{}, identity.UnavailableError{}
	}
	return open, nil
}

// CheckFeatureCommit repeats the terminal effect check after every other
// participant and journal write, just before commit.
func (o UserAnonymizeSettlement) CheckFeatureCommit(ctx context.Context, w Work, c identity.Command) error {
	s, scope, err := decodeUserAnonymizeSettle(c)
	if err != nil {
		return err
	}
	b, reg, _, err := w.FeatureScope(o)
	if err != nil || b != s.Binding || reg != UserAnonymizeSettleRegistration() {
		return identity.InvalidInputError{Field: "user_anonymize_settle"}
	}
	status, err := userAnonymizeSettlementEffect(ctx, w, b, scope)
	if err != nil {
		return err
	}
	if status != RecoveryCommitted {
		return identity.ConflictError{}
	}
	return nil
}

func userAnonymizeSettlementEffect(ctx context.Context, q settlementQuery, b identity.CommandBinding, scope UserAnonymizeSettlementScope) (RecoveryStatus, error) {
	var state, version, userStatus, disposition string
	var key []byte
	err := settlementRow(ctx, q, `SELECT c.state,c.settled_command_key,u.version::text,u.status,u.privacy_disposition
 FROM identity.user_anonymize_cascades c JOIN identity.users u ON (u.tenant_id,u.user_id)=(c.tenant_id,c.user_id)
 WHERE c.tenant_id=$1 AND c.cascade_id=$2 AND c.generation=$3::text::numeric AND c.user_id=$4`, []any{string(scope.Cascade.TenantID), string(scope.Cascade.CascadeID), strconv.FormatUint(scope.Cascade.Generation, 10), string(scope.Cascade.UserID)}, &state, &key, &version, &userStatus, &disposition)
	if errors.Is(err, pgx.ErrNoRows) {
		return RecoveryNotCommitted, nil
	}
	if err != nil {
		return RecoveryUnknown, readFailure(ctx, err)
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	if key == nil {
		return RecoveryNotCommitted, nil
	}
	after, _ := strconv.ParseUint(version, 10, 64)
	if bytes.Equal(key, command) && (state == "anonymized" || state == "anonymized-held") && userStatus == "anonymized" && disposition == "idle" && after >= scope.UserVersion+1 {
		return RecoveryCommitted, nil
	}
	return RecoveryUnknown, identity.UnavailableError{}
}

// RecoverParticipant proves only the retained settlement effect of the exact
// original command.
func (o UserAnonymizeSettlement) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	b, reg, life, err := w.FeatureScope(o)
	if ctx == nil || err != nil || !userAnonymizeSettleBinding(b) || reg != UserAnonymizeSettleRegistration() || life.BeforeVersion == 0 || life.AfterVersion != life.BeforeVersion+1 {
		return RecoveryUnknown, identity.UnavailableError{}
	}
	return userAnonymizeSettlementRecovery(ctx, w, b, life.BeforeVersion)
}

// userAnonymizeSettlementRecovery finds the generation this command settled.
func userAnonymizeSettlementRecovery(ctx context.Context, q settlementQuery, b identity.CommandBinding, before uint64) (RecoveryStatus, error) {
	command, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	var cascade, generation string
	err := settlementRow(ctx, q, `SELECT cascade_id,generation::text FROM identity.user_anonymize_cascades
 WHERE tenant_id=$1 AND user_id=$2 AND settled_command_key=$3`, []any{string(b.TenantID), b.RecordID, command}, &cascade, &generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return RecoveryNotCommitted, nil
	}
	if err != nil {
		return RecoveryUnknown, readFailure(ctx, err)
	}
	g, _ := strconv.ParseUint(generation, 10, 64)
	scope := UserAnonymizeSettlementScope{Cascade: UserAnonymizeCascadeScope{TenantID: b.TenantID, UserID: identity.UserID(b.RecordID), CascadeID: identity.CascadeID(cascade), Generation: g}, UserVersion: before}
	return userAnonymizeSettlementEffect(ctx, q, b, scope)
}
