package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Scratch prerequisite only: none of these private functions selects a native
// operation, captures approval, or grants permission. The missing native owner
// must authenticate separate original admin/approver sessions and CSRF, load and
// reserve the retained approval in this same Work, and check its original cutoff
// after its lock. Caller-supplied values and hashes establish none of that.
//
// Before selection, reconcile the tentative target-user record schema
// below with the real coordinator, and move the canonical intent encoding to
// one acyclic consumed contract shared with the MFA approval storage owner.
type adminMFAResetApprovedIntent struct {
	tenant           identity.TenantID
	target           identity.UserID
	administrator    identity.ActorID
	approver         identity.ActorID
	factorTarget     uint8
	factorID         identity.CommandID
	authorityVersion uint64
	reason           string
}

type adminMFAResetActorEpoch struct {
	user          identity.User
	authorization UserAuthorizationAdmission
}

// This projection contains all original intent and captured epochs. It is not
// an authenticated record or portable approval. It has no public constructor.
type adminMFAResetApprovalWorkOriginal struct {
	intent            adminMFAResetApprovedIntent
	approvalReference identity.CommandID
	target            identity.User
	administrator     adminMFAResetActorEpoch
	approver          adminMFAResetActorEpoch
	capturedAt        time.Time
	validUntil        time.Time
}

func (adminMFAResetApprovedIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.adminMFAResetApprovedIntent(redacted)"))
}
func (adminMFAResetApprovalWorkOriginal) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.adminMFAResetApprovalWorkOriginal(redacted)"))
}

func (i adminMFAResetApprovedIntent) validate() bool {
	for _, value := range []string{string(i.tenant), string(i.target), string(i.administrator), string(i.approver)} {
		if _, err := identity.ParseIdentifierID(value); err != nil {
			return false
		}
	}
	if i.approver == i.administrator || i.approver == identity.ActorID(i.target) || i.authorityVersion == 0 || i.authorityVersion == math.MaxUint64 {
		return false
	}
	if len(i.reason) == 0 || len(i.reason) > 1024 || !utf8.ValidString(i.reason) || strings.TrimSpace(i.reason) == "" {
		return false
	}
	for _, r := range i.reason {
		if unicode.IsControl(r) {
			return false
		}
	}
	switch i.factorTarget {
	case 1: // mfa.OneFactor in the typed donor; no optional reverse dependency.
		_, err := identity.ParseCommandID(string(i.factorID))
		return err == nil
	case 2: // mfa.AllFactors; absence never infers this scope.
		return i.factorID == ""
	default:
		return false
	}
}

// This exact ordered JSON wire matches adminMFAResetApprovalOriginal.digest in
// the private MFA storage donor. It is one proposed common encoding, not an
// independently authoritative approval format. Tests pin its bytes explicitly.
func (i adminMFAResetApprovedIntent) digest() ([32]byte, error) {
	if !i.validate() {
		return [32]byte{}, invalidWork()
	}
	wire, err := json.Marshal(struct {
		Version                                                uint8
		Operation, Tenant, TargetUser, Administrator, Approver string
		Target                                                 uint8
		Factor                                                 string
		AuthorityVersion                                       uint64
		Reason                                                 string
	}{1, "identity.admin.mfa-reset", string(i.tenant), string(i.target), string(i.administrator), string(i.approver), i.factorTarget, string(i.factorID), i.authorityVersion, i.reason})
	if err != nil {
		return [32]byte{}, invalidWork()
	}
	defer clear(wire)
	return sha256.Sum256(wire), nil
}

func adminMFAResetApprovalWorkOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-reset",
		SchemaID: "mfa-admin-reset", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser}
}

func (o adminMFAResetApprovalWorkOriginal) validate(b identity.CommandBinding) bool {
	i := o.intent
	if !i.validate() || b.ValidateFor(adminMFAResetApprovalWorkOperation()) != nil || b.ActorKind != authorization.SubjectUser ||
		b.TenantID != i.tenant || b.UserID != i.target || b.RecordID != string(i.target) || b.ActorID != i.administrator {
		return false
	}
	if _, err := identity.ParseCommandID(string(o.approvalReference)); err != nil || o.approvalReference == b.CommandID {
		return false
	}
	if o.target.Validate(i.tenant) != nil || o.target.ID != i.target || o.target.Status != identity.StatusActive {
		return false
	}
	for _, member := range []struct {
		epoch adminMFAResetActorEpoch
		id    identity.ActorID
	}{
		{o.administrator, i.administrator}, {o.approver, i.approver},
	} {
		u, a := member.epoch.user, member.epoch.authorization
		if u.Validate(i.tenant) != nil || u.ID != identity.UserID(member.id) || u.Status != identity.StatusActive ||
			a.Scope.Validate() != nil || a.Version == 0 || a.Scope.TenantID != authorization.TenantID(i.tenant) || a.Scope.SubjectID != authorization.SubjectID(member.id) {
			return false
		}
	}
	// An administrator resetting their own account cannot supply contradictory
	// snapshots for the same row under its two roles.
	if i.administrator == identity.ActorID(i.target) && o.administrator.user.Version != o.target.Version {
		return false
	}
	validTime := func(t time.Time) bool {
		return !t.IsZero() && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999 && t.Nanosecond()%1000 == 0
	}
	return validTime(o.capturedAt) && validTime(o.validUntil) && o.capturedAt.Before(o.validUntil)
}

// The command field correlates the complete intent, opaque native locator,
// original validity interval, target row and both captured actor epochs. It
// contains no credential and is never accepted as proof of approval existence.
func adminMFAResetApprovalWorkField(b identity.CommandBinding, o adminMFAResetApprovalWorkOriginal) (identity.FeatureField, error) {
	if !o.validate(b) {
		return identity.FeatureField{}, invalidWork()
	}
	intent, err := o.intent.digest()
	if err != nil {
		return identity.FeatureField{}, err
	}
	wire := append([]byte("identity.admin.mfa-reset.approval-work.v1"), intent[:]...)
	writeText := func(s string) { wire = binary.BigEndian.AppendUint64(wire, uint64(len(s))); wire = append(wire, s...) }
	writeText(string(b.CommandID))
	writeText(b.PolicyID)
	wire = binary.BigEndian.AppendUint64(wire, b.PolicyVersion)
	writeText(string(o.approvalReference))
	wire = binary.BigEndian.AppendUint64(wire, o.target.Version)
	for _, actor := range []adminMFAResetActorEpoch{o.administrator, o.approver} {
		wire = binary.BigEndian.AppendUint64(wire, actor.user.Version)
		writeText(actor.authorization.Scope.PolicyNamespace)
		wire = binary.BigEndian.AppendUint64(wire, actor.authorization.Version)
	}
	writeText(o.capturedAt.UTC().Format(time.RFC3339Nano))
	writeText(o.validUntil.UTC().Format(time.RFC3339Nano))
	digest := sha256.Sum256(wire)
	return identity.FeatureField{Name: "mfa.admin-reset.approval-work", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}

func adminMFAResetApprovalWorkMatches(b identity.CommandBinding, registration FeatureRegistration, life LifecyclePlan, command identity.Command, original adminMFAResetApprovalWorkOriginal) bool {
	op := adminMFAResetApprovalWorkOperation()
	owner := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	spec, ok := command.Feature()
	if !ok || spec.Binding != b || spec.Operation != op || registration != (FeatureRegistration{Contributor: owner, Operation: op}) ||
		life != (LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: original.intent.authorityVersion, AfterVersion: original.intent.authorityVersion + 1}) {
		return false
	}
	expected, err := adminMFAResetApprovalWorkField(b, original)
	if err != nil {
		return false
	}
	for _, field := range spec.Fields {
		if field.Name == expected.Name {
			return field.Value.Kind == identity.FeatureBytes && bytes.Equal(field.Value.Bytes, expected.Value.Bytes)
		}
	}
	return false
}

// requireAdminMFAResetApprovalWorkEpochs is deliberately private and uncalled.
// It only fences captured target/actor versions in the unchanged reset's live
// Apply or commit invocation. The actual Work binding and opaque command are
// never replaced: local actor lookup keys do not become commands or permission.
// No approval/session is created, admitted or consumed. Native custody and
// current policy checks remain mandatory before this may ever be selected.
func (w Work) requireAdminMFAResetApprovalWorkEpochs(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, original adminMFAResetApprovalWorkOriginal) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, life, err := w.FeatureScope(owner)
	if err != nil || !adminMFAResetApprovalWorkMatches(binding, registration, life, command, original) {
		return w.fail(ctx, invalidWork())
	}
	// All user rows precede authorization locks. Existing lifecycle writers
	// share these exact row/epoch locks through the coordinator transaction.
	for _, user := range []identity.User{original.target, original.administrator.user, original.approver.user} {
		if err := w.requireActiveUserRecord(ctx, user); err != nil {
			return err
		}
	}
	for _, actor := range []adminMFAResetActorEpoch{original.administrator, original.approver} {
		lookup := binding
		lookup.UserID = actor.user.ID
		if err := w.requireActiveUserAuthorization(ctx, lookup, actor.authorization); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	return nil
}
