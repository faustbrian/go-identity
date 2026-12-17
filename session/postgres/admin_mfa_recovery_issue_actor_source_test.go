package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func recoveryIssueActorIntentFixture(t *testing.T) mfa.AdminMFARecoveryIssueIntent {
	t.Helper()
	intent, err := mfa.NewAdminMFARecoveryIssueIntent(mfa.AdminMFARecoveryIssueIntentSpec{
		TenantID: "tenant", UserID: "target", AdministratorID: "administrator", ApproverID: "approver",
		ResetCommandID: "AAAAAAAAAAAAAAAAAAAAAQ", ResetFactorAuthorityVersion: 8,
		ResetCascadeID: "AAAAAAAAAAAAAAAAAAAABA", ResetCascadeGeneration: 1,
		IdentifierKind: identity.IdentifierEmail, IdentifierID: "verified-channel", IdentifierVersion: 3, VerificationVersion: 5,
		Reason: "private recovery reason",
	})
	if err != nil {
		t.Fatal(err)
	}
	return intent
}

// These selectors do not assert authenticated possession or current Work.
// Those require the real password+TOTP cookie fixture and native owner rows.
func TestAdminMFARecoveryIssueActorSourceSeparatesCaptureAndIssueIdentities(t *testing.T) {
	intent := recoveryIssueActorIntentFixture(t)
	if !adminMFARecoveryIssueActorIdentityMatches(intent, adminMFARecoveryIssueAction, "tenant", "administrator") || !adminMFARecoveryIssueActorIdentityMatches(intent, adminMFARecoveryIssueApprovalAction, "tenant", "approver") {
		t.Fatal("exact distinct actor selector rejected structurally")
	}
	for _, candidate := range []struct {
		operation string
		tenant    identity.TenantID
		actor     identity.ActorID
	}{
		{adminMFARecoveryIssueApprovalAction, "tenant", "administrator"},
		{adminMFARecoveryIssueApprovalAction, "tenant", "target"},
		{adminMFARecoveryIssueAction, "tenant", "approver"},
		{adminMFARecoveryIssueAction, "foreign", "administrator"},
		{"identity.admin.mfa-reset", "tenant", "administrator"},
		{"identity.mfa.admin-reset-approval", "tenant", "approver"},
	} {
		if adminMFARecoveryIssueActorIdentityMatches(intent, candidate.operation, candidate.tenant, candidate.actor) {
			t.Fatal("wrong role, tenant or reset operation selected issue actor")
		}
	}
}

func recoveryIssueActorCommandFixture(operation string) (identity.CommandBinding, kernel.FeatureRegistration) {
	schema, actor, record := "mfa-admin-recovery-issue", identity.ActorID("administrator"), "target"
	if operation == adminMFARecoveryIssueApprovalAction {
		schema, actor, record = "mfa-admin-recovery-issue-approval", "approver", "AAAAAAAAAAAAAAAAAAAABQ"
	}
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: operation, SchemaID: schema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if operation == adminMFARecoveryIssueAction {
		op.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
	}
	b := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAABQ", TenantID: "tenant", UserID: "target", ActorID: actor, ActorKind: authorization.SubjectUser, OperationID: operation, SchemaID: schema, SchemaVersion: 1, PolicyID: "recovery", PolicyVersion: 1, CorrelationID: "recovery-source", RecordID: record}
	return b, kernel.FeatureRegistration{Operation: op, Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}}
}

func TestAdminMFARecoveryIssueActorSourceRequiresExactNamedSchemaOwnerAndSubject(t *testing.T) {
	intent := recoveryIssueActorIntentFixture(t)
	for _, operation := range []string{adminMFARecoveryIssueAction, adminMFARecoveryIssueApprovalAction} {
		b, registration := recoveryIssueActorCommandFixture(operation)
		if !adminMFARecoveryIssueActorCommandMatches(intent, operation, b, registration) {
			t.Fatal("exact native binding rejected structurally")
		}
		for name, mutate := range map[string]func(*identity.CommandBinding){
			"actor":          func(b *identity.CommandBinding) { b.ActorID = "other" },
			"target":         func(b *identity.CommandBinding) { b.UserID = "other" },
			"tenant":         func(b *identity.CommandBinding) { b.TenantID = "other" },
			"record":         func(b *identity.CommandBinding) { b.RecordID = "other" },
			"non-human":      func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectAPIKey },
			"schema":         func(b *identity.CommandBinding) { b.SchemaID = "mfa-admin-reset" },
			"schema version": func(b *identity.CommandBinding) { b.SchemaVersion++ },
			"reset scope":    func(b *identity.CommandBinding) { b.OperationID = "identity.admin.mfa-reset" },
		} {
			t.Run(operation+"/"+name, func(t *testing.T) {
				changed := b
				mutate(&changed)
				if adminMFARecoveryIssueActorCommandMatches(intent, operation, changed, registration) {
					t.Fatal("changed binding selected actor source")
				}
			})
		}
		foreign := registration
		foreign.Contributor.Owner = "identity/session/postgres"
		if adminMFARecoveryIssueActorCommandMatches(intent, operation, b, foreign) {
			t.Fatal("foreign participant selected actor source")
		}
	}
}

func TestAdminMFARecoveryIssueActorZeroSourceAndCustodyDenyWithoutIO(t *testing.T) {
	intent := recoveryIssueActorIntentFixture(t)
	var source *AdminMFARecoveryIssueActorSource
	if actor, err := source.PrepareIssue(context.Background(), intent, session.GetRequest{}, session.CSRFToken{}); err == nil || actor.state != nil {
		t.Fatal("zero source fabricated issue custody")
	}
	if actor, err := source.PrepareApproval(context.Background(), intent, session.GetRequest{}, session.CSRFToken{}); err == nil || actor.state != nil {
		t.Fatal("zero source fabricated approver custody")
	}
	actor := AdminMFARecoveryIssueActor{}
	if _, err := actor.Original(); err == nil || !actor.ValidUntil().IsZero() || actor.CheckOriginalAt(time.Now()) == nil {
		t.Fatal("zero actor exposed observation or freshness")
	}
	if err := actor.RequireCurrent(context.Background(), kernel.Work{}, nil, identity.Command{}); err == nil {
		t.Fatal("zero actor admitted missing Work")
	}
	for _, value := range []any{actor, AdminMFARecoveryIssueActorSource{}} {
		if data, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) || len(data) != 0 {
			t.Fatal("actor custody allowed implicit export")
		}
		if formatted := fmt.Sprintf("%v %+v %#v", value, value, value); !strings.Contains(formatted, "redacted") {
			t.Fatal("source/custody omitted fixed redaction marker")
		}
	}
}
