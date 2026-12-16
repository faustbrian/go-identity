package postgres

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func resetActorIntentFixture(t *testing.T) mfa.AdminMFAResetIntent {
	t.Helper()
	intent, err := mfa.NewAdminMFAResetIntent(mfa.AdminMFAResetIntentSpec{TenantID: "tenant", UserID: "target", AdministratorID: "administrator", ApproverID: "approver", Target: mfa.AllFactors, ExpectedAuthorityVersion: 7, Reason: "verified recovery request"})
	if err != nil {
		t.Fatal(err)
	}
	return intent
}

// These are structural selector tests, not authenticated session/CSRF probes.
// Native positive possession/current-authority proof requires the real source
// cookie lookup and original coordinator Work against its actual owner rows.
func TestAdminMFAResetActorSourceKeepsApprovalAndResetIdentitiesSeparate(t *testing.T) {
	intent := resetActorIntentFixture(t)
	if !adminMFAResetActorIdentityMatches(intent, adminMFAResetAction, "tenant", "administrator") || !adminMFAResetActorIdentityMatches(intent, adminMFAResetApprovalAction, "tenant", "approver") {
		t.Fatal("exact native actor role rejected structurally")
	}
	for _, candidate := range []struct {
		operation string
		tenant    identity.TenantID
		actor     identity.ActorID
	}{
		{adminMFAResetApprovalAction, "tenant", "administrator"},
		{adminMFAResetApprovalAction, "tenant", "target"},
		{adminMFAResetAction, "tenant", "approver"},
		{adminMFAResetAction, "foreign", "administrator"},
		{"identity.mfa.disable", "tenant", "administrator"},
		{"identity.admin.mfa-recovery-issue", "tenant", "administrator"},
	} {
		if adminMFAResetActorIdentityMatches(intent, candidate.operation, candidate.tenant, candidate.actor) {
			t.Fatal("structural actor selector accepted foreign role/action/tenant")
		}
	}
}

func resetActorCommandFixture(operation string) (identity.CommandBinding, kernel.FeatureRegistration) {
	schema, actor, record := "mfa-admin-reset", identity.ActorID("administrator"), "target"
	if operation == adminMFAResetApprovalAction {
		schema, actor, record = "mfa-admin-reset-approval", "approver", "AAAAAAAAAAAAAAAAAAAAAQ"
	}
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: operation, SchemaID: schema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	binding := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant", UserID: "target", ActorID: actor, ActorKind: authorization.SubjectUser, OperationID: operation, SchemaID: schema, SchemaVersion: 1, PolicyID: "recovery", PolicyVersion: 1, CorrelationID: "reset-source", RecordID: record}
	return binding, kernel.FeatureRegistration{Operation: op}
}

func TestAdminMFAResetActorSourceRequiresExactOperationActorSubjectAndRecord(t *testing.T) {
	intent := resetActorIntentFixture(t)
	for _, operation := range []string{adminMFAResetAction, adminMFAResetApprovalAction} {
		binding, registration := resetActorCommandFixture(operation)
		if !adminMFAResetActorCommandMatches(intent, operation, binding, registration) {
			t.Fatal("exact structural command scope rejected")
		}
		for name, mutate := range map[string]func(*identity.CommandBinding){
			"actor":     func(b *identity.CommandBinding) { b.ActorID = "other" },
			"non-human": func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectAPIKey },
			"tenant":    func(b *identity.CommandBinding) { b.TenantID = "other" },
			"target":    func(b *identity.CommandBinding) { b.UserID = "other" },
			"record":    func(b *identity.CommandBinding) { b.RecordID = "other" },
			"operation": func(b *identity.CommandBinding) { b.OperationID = "identity.mfa.disable" },
		} {
			t.Run(operation+"/"+name, func(t *testing.T) {
				changed := binding
				mutate(&changed)
				if adminMFAResetActorCommandMatches(intent, operation, changed, registration) {
					t.Fatal("changed command selected native actor custody")
				}
			})
		}
	}
}

func TestAdminMFAResetActorZeroCannotExposeOriginalCustodyOrFreshness(t *testing.T) {
	actor := AdminMFAResetActor{}
	if _, err := actor.Original(); err == nil || !actor.ValidUntil().IsZero() || actor.CheckOriginalAt(time.Now()) == nil {
		t.Fatal("zero actor custody produced original observation or freshness")
	}
	for _, value := range []any{actor, AdminMFAResetActorSource{}} {
		if data, err := json.Marshal(value); err == nil || len(data) != 0 {
			t.Fatal("native source/custody permitted implicit export")
		}
		if fmt.Sprintf("%v", value) == "" {
			t.Fatal("native custody omitted fixed diagnostic marker")
		}
	}
}
