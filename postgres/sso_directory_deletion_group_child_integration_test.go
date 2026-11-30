//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Native coordinator admission, journaling and transaction rollback are real.
// The existing SQL audit/outbox seams do not prove production SSO composition.
type directoryDeletionOriginalGroupPhase struct {
	expected identity.Command
	before   uint64
	after    uint64
	deny     bool
}

func (*directoryDeletionOriginalGroupPhase) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-team-membership", Version: 1}
}

func (*directoryDeletionOriginalGroupPhase) FeatureOperations() []identity.FeatureOperation {
	// go-sso.DirectoryTeamMembershipOperation is also used for role children;
	// only the ordinary membership lifecycle identifies the selected profile.
	return []identity.FeatureOperation{{Owner: "sso", OperationID: "identity.sso.directory-sync.apply-child",
		SchemaID: "sso.directory-team-membership", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
}

func (p *directoryDeletionOriginalGroupPhase) ValidateFeatureCommand(command identity.Command, _ CommandPlan) error {
	if command != p.expected {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *directoryDeletionOriginalGroupPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.deny {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	spec, _ := command.Feature()
	_, err := w.Exec(ctx, `INSERT INTO public.identity_test_directory_delete_group_effect(command_id) VALUES($1)`, string(spec.Binding.CommandID))
	return identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: p.before, AfterVersion: p.after}, err
}

func (p *directoryDeletionOriginalGroupPhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	return w.RequireFeatureExecutionCommand(ctx, p, command)
}

func (*directoryDeletionOriginalGroupPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return recoveryTestEvidence(ctx, w, "public.identity_test_directory_delete_group_effect")
}

type directoryDeletionGroupCleanupPhase struct {
	expected identity.Command
	scope    SSODirectoryDeletionCommittedGroupChildScope
	mode     string
	observed [][]byte
	leaked   bool
	denied   bool
}

func (*directoryDeletionGroupCleanupPhase) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-scim-deletion", Version: 1}
}

func (*directoryDeletionGroupCleanupPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{{Owner: "sso", OperationID: "identity.sso.directory-sync-scim-deletion",
		SchemaID: "sso-directory-sync-scim-deletion-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}}
}

func (p *directoryDeletionGroupCleanupPhase) ValidateFeatureCommand(command identity.Command, _ CommandPlan) error {
	if command != p.expected {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *directoryDeletionGroupCleanupPhase) observe(ctx context.Context, w Work, command identity.Command, final bool) error {
	scope, owner := p.scope, FeatureExecutionContributor(p)
	switch p.mode {
	case "foreign-owner":
		foreign := *p
		owner = &foreign
	case "reconstructed-command":
		spec, _ := command.Feature()
		command, _ = identity.NewFeatureCommand(spec)
	case "changed-scope-final":
		if final {
			scope.BatchCommitment[0] ^= 1
		}
	}
	result, err := w.SSODirectoryDeletionCommittedGroupChild(ctx, owner, command, scope)
	if err != nil {
		p.leaked = p.leaked || !reflect.DeepEqual(result, identity.CommandResult{})
		return err
	}
	if result.Validate() != nil {
		return identity.UnavailableError{}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	p.observed = append(p.observed, encoded)
	return nil
}

func (p *directoryDeletionGroupCleanupPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if p.mode == "ignore-bad-lookup" {
		wrong := p.scope
		wrong.GrantRecordID = strings.Repeat("b4", 32)
		result, err := w.SSODirectoryDeletionCommittedGroupChild(ctx, p, command, wrong)
		p.denied = err != nil
		p.leaked = p.leaked || !reflect.DeepEqual(result, identity.CommandResult{})
		// A successful retry must not erase the failed lookup's transaction fence.
	}
	if err := p.observe(ctx, w, command, false); err != nil {
		return identity.FeatureReceipt{}, err
	}
	spec, _ := command.Feature()
	_, err := w.Exec(ctx, `INSERT INTO public.identity_test_directory_delete_group_effect(command_id) VALUES($1)`, string(spec.Binding.CommandID))
	return identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 5, AfterVersion: 6}, err
}

func (p *directoryDeletionGroupCleanupPhase) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	return p.observe(ctx, w, command, true)
}

func (*directoryDeletionGroupCleanupPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return recoveryTestEvidence(ctx, w, "public.identity_test_directory_delete_group_effect")
}

func directoryDeletionGroupTestCommandID(t *testing.T) identity.CommandID {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSSODirectoryDeletionCommittedGroupChildPostgres(t *testing.T) {
	ctx, pool, repository := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_directory_delete_group_effect(command_id text PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	generationID := directoryDeletionGroupTestCommandID(t)
	batch := [32]byte{1, 3, 5, 7, 9, 11, 13, 15}
	grant := strings.Repeat("a3", 32)
	// Independent oracle for go-sso/postgres directorySyncChild.childBinding:
	// the generation's encoded command ID is hashed, not its decoded bytes.
	correlationHash := sha256.New()
	_, _ = correlationHash.Write([]byte("sso/postgres/directory-child/v1\x00"))
	_, _ = correlationHash.Write([]byte(generationID))
	_, _ = correlationHash.Write(batch[:])
	correlation := hex.EncodeToString(correlationHash.Sum(nil))

	type originalChild struct {
		binding identity.CommandBinding
		result  []byte
		history []byte
		work    Work
	}
	originals := make(map[string]originalChild)
	for _, profile := range []string{"ordinary", "role", "unresolved", "not-committed", "wrong-correlation"} {
		phase := &directoryDeletionOriginalGroupPhase{before: 3, after: 4, deny: profile == "not-committed"}
		operation := phase.FeatureOperations()[0]
		binding := codecBinding()
		binding.CommandID = directoryDeletionGroupTestCommandID(t)
		binding.ActorKind, binding.ActorID = authorization.SubjectServiceAccount, "directory-sync-service"
		binding.OperationID, binding.SchemaID = operation.OperationID, operation.SchemaID
		binding.RecordID, binding.CorrelationID = grant, correlation
		if profile == "wrong-correlation" {
			binding.CorrelationID = strings.Repeat("f0", 32)
		}
		command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: operation,
			Fields: []identity.FeatureField{{Name: "sso.directory-batch", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bytes.Clone(batch[:])}}}})
		phase.expected = command
		lifecycle := LifecyclePlan{EventType: "sso.directory_sync.team_membership_changed.v1", BeforeVersion: 3, AfterVersion: 4}
		if profile == "role" {
			lifecycle.EventType = "sso.directory_sync.team_role_changed.v1"
		}
		coordinator, work, _ := prepareSCIMDeletionAuditWork(t, ctx, pool, repository, phase, command, "team_membership", operation.OperationID, lifecycle)
		original := originalChild{binding: binding, work: work}
		if profile != "unresolved" {
			var result identity.CommandResult
			var err error
			if profile == "not-committed" {
				_, denied := coordinator.ApplyFeature(ctx, work, command)
				if !errors.As(denied, new(identity.ForbiddenError)) {
					t.Fatal("original contributor denial did not reach native Apply", denied)
				}
				result, err = coordinator.Abort(work, denied)
				if err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("original child did not reach native not-committed outcome", err)
				}
			} else {
				result, err = coordinator.ApplyFeature(ctx, work, command)
				if err != nil {
					t.Fatal("apply original directory Group child", profile, err)
				}
				result, err = coordinator.Commit(work, result)
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Validate() != nil {
					t.Fatal("commit original directory Group child", profile, err)
				}
			}
			original.result, err = json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
		}
		original.history = scimDeletionAuditHistory(t, ctx, pool, binding.CommandID)
		originals[profile] = original
	}
	original := originals["ordinary"]
	for _, mode := range []string{"exact", "wrong-batch", "wrong-grant", "wrong-target-user", "foreign-tenant", "missing-original",
		"unresolved", "not-committed", "role", "wrong-correlation", "wrong-generation", "service-caller", "wrong-current-correlation",
		"wrong-subject", "wrong-final-lifecycle", "foreign-owner", "reconstructed-command", "wrong-field-type", "changed-scope-final",
		"outside-invocation", "ignore-bad-lookup"} {
		t.Run(mode, func(t *testing.T) {
			scope := SSODirectoryDeletionCommittedGroupChildScope{CommandID: original.binding.CommandID, UserID: original.binding.UserID,
				GrantRecordID: grant, BatchCommitment: batch}
			phase := &directoryDeletionGroupCleanupPhase{mode: mode}
			operation := phase.FeatureOperations()[0]
			binding := codecBinding()
			binding.CommandID = directoryDeletionGroupTestCommandID(t)
			binding.UserID = "directory-cleanup-administrator"
			binding.ActorID = identity.ActorID(binding.UserID)
			binding.OperationID, binding.SchemaID = operation.OperationID, operation.SchemaID
			binding.RecordID, binding.CorrelationID = string(generationID), string(binding.CommandID)
			subject := "directory_sync"
			lifecycle := LifecyclePlan{EventType: "sso.directory_sync.scim_deletion_reconciled.v1", BeforeVersion: 5, AfterVersion: 6}
			switch mode {
			case "wrong-batch":
				scope.BatchCommitment[0] ^= 1
			case "wrong-grant":
				scope.GrantRecordID = strings.Repeat("b4", 32)
			case "wrong-target-user":
				scope.UserID = "another-directory-user"
			case "foreign-tenant":
				binding.TenantID = "foreign-tenant"
			case "missing-original":
				scope.CommandID = directoryDeletionGroupTestCommandID(t)
			case "unresolved", "not-committed", "role", "wrong-correlation":
				scope.CommandID = originals[mode].binding.CommandID
			case "wrong-generation":
				binding.RecordID = string(directoryDeletionGroupTestCommandID(t))
			case "service-caller":
				binding.ActorKind = authorization.SubjectServiceAccount
			case "wrong-current-correlation":
				binding.CorrelationID = "unbound-cleanup-correlation"
			case "wrong-subject":
				subject = "team_membership"
			case "wrong-final-lifecycle":
				lifecycle.EventType = "sso.directory_sync.team_membership_changed.v1"
			}
			fields, err := scope.Fields()
			if err != nil {
				t.Fatal("valid lookup scope fields", err)
			}
			wantFields := []identity.FeatureField{
				{Name: "directory.cleanup.original-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(scope.CommandID)}},
				{Name: "directory.cleanup.original-user", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(scope.UserID)}},
				{Name: "directory.cleanup.original-grant", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: scope.GrantRecordID}},
				{Name: "directory.cleanup.original-batch", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bytes.Clone(scope.BatchCommitment[:])}},
			}
			if !reflect.DeepEqual(fields, wantFields) {
				t.Fatal("scope fields changed the typed immutable cleanup binding")
			}
			if mode == "wrong-field-type" {
				fields[3].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(scope.BatchCommitment[:])}
			}
			// Other native owner fields must coexist with the four lookup fields.
			fields = append(fields, identity.FeatureField{Name: "directory.cleanup.native-scope", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "exact-local-owner-scope"}})
			command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: fields})
			phase.expected, phase.scope = command, scope
			coordinator, work, _ := prepareSCIMDeletionAuditWork(t, ctx, pool, repository, phase, command, subject, operation.OperationID, lifecycle)
			if mode == "outside-invocation" {
				result, err := work.SSODirectoryDeletionCommittedGroupChild(ctx, phase, command, scope)
				if err == nil || !reflect.DeepEqual(result, identity.CommandResult{}) {
					t.Fatal("detached Work disclosed original Group child")
				}
			}
			result, applyErr := coordinator.ApplyFeature(ctx, work, command)
			if applyErr != nil {
				result, err = coordinator.Abort(work, applyErr)
			} else {
				result, err = coordinator.Commit(work, result)
			}
			if mode == "exact" {
				if err != nil || applyErr != nil || result.Outcome != identity.CommitOutcomeCommitted || len(phase.observed) != 2 ||
					!bytes.Equal(phase.observed[0], original.result) || !bytes.Equal(phase.observed[1], original.result) {
					t.Fatal("cleanup did not receive the exact committed original in Apply and final check", err, applyErr)
				}
			} else if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("mismatched or unresolved original authorized cleanup", mode, err, applyErr)
			}
			if mode == "changed-scope-final" && (applyErr != nil || len(phase.observed) != 1 || !bytes.Equal(phase.observed[0], original.result)) {
				t.Fatal("changed scope did not reach the final fence after successful Apply", applyErr)
			}
			if mode == "ignore-bad-lookup" && (!phase.denied || applyErr == nil || len(phase.observed) != 0) {
				t.Fatal("ignored lookup denial did not poison Work", applyErr)
			}
			if phase.leaked {
				t.Fatal("denied lookup returned original protected history")
			}
			var effects, successAudits, events int
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM public.identity_test_directory_delete_group_effect WHERE command_id=$1), (SELECT count(*) FROM public.identity_test_audits WHERE command_id=$1 AND succeeded), (SELECT count(*) FROM public.identity_test_lifecycle WHERE command_id=$1)`, string(binding.CommandID)).Scan(&effects, &successAudits, &events); err != nil {
				t.Fatal(err)
			}
			want := 0
			if mode == "exact" {
				want = 1
			}
			if effects != want || successAudits != want || events != want {
				t.Fatal("cleanup effects, success audit and lifecycle were not atomic", effects, successAudits, events)
			}
			for profile, retained := range originals {
				if !bytes.Equal(retained.history, scimDeletionAuditHistory(t, ctx, pool, retained.binding.CommandID)) {
					t.Fatal("cleanup changed original command or command-ID claim history", profile)
				}
			}
			for _, detached := range []Work{{}, work, original.work} {
				result, err := detached.SSODirectoryDeletionCommittedGroupChild(ctx, phase, command, scope)
				if err == nil || !reflect.DeepEqual(result, identity.CommandResult{}) {
					t.Fatal("zero, returned or original-child Work disclosed original Group child")
				}
			}
		})
	}
}
