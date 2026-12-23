package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

func TestPlatformStatementIDIsStableAndDomainSeparated(t *testing.T) {
	command := identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	id := platformStatementID("deployment-a", command)
	if _, err := authorization.NewStatementID(string(id)); err != nil {
		t.Fatal("derived ID is not canonical", id)
	}
	if platformStatementID("deployment-a", command) != id || platformStatementID("deployment-b", command) == id || platformStatementID("deployment-a", "AwEBAQEBAQEBAQEBAQEBAQ") == id {
		t.Fatal("derived ID is not a function of the deployment and command")
	}
	for _, action := range platformBuiltinActions {
		if platformStatementID("deployment-a", command) == platformBuiltinStatementID(action) {
			t.Fatal("derived ID collides with a built-in statement")
		}
	}
}

func TestPlatformCatalogServiceConfigRedactsAndRefusesInvalid(t *testing.T) {
	if got := fmt.Sprintf("%v %+v", PlatformCatalogServiceConfig{KeyAuthority: [32]byte{7}}, PlatformCatalogServiceConfig{}); got != "postgres.PlatformCatalogServiceConfig(redacted) postgres.PlatformCatalogServiceConfig(redacted)" {
		t.Fatal("config not redacted", got)
	}
	if _, err := NewPlatformCatalogService(nil, nil, PlatformCatalogServiceConfig{}); err == nil {
		t.Fatal("invalid service accepted")
	}
}

func TestPlatformCatalogOperationsAuthorizeOnThePlatformResource(t *testing.T) {
	for _, id := range []string{platformStatementCreateAction, platformStatementUpdateAction} {
		if !platformCatalogOperation(id) {
			t.Fatal("platform catalog operation not recognized", id)
		}
	}
	if platformCatalogOperation(adminUserRoleSetAction) {
		t.Fatal("admin role set treated as a platform catalog operation")
	}
}

func TestPlatformGlobalRefusesControlCharacters(t *testing.T) {
	for _, id := range []string{"", "a\x00b", "a\nb", "a\x7fb", "a\u0085b", "\xff", strings.Repeat("a", 129)} {
		if validPlatformGlobal(id) {
			t.Fatalf("global authority %q accepted", id)
		}
	}
	if !validPlatformGlobal("deployment-a") {
		t.Fatal("plain global authority refused")
	}
}

func TestPlatformFailureCodesStayWithPlatformOperations(t *testing.T) {
	statement := platformOperation(platformStatementCreateAction)
	for _, code := range []FeatureFailureCode{FeatureFailurePlatformCatalogMoved, FeatureFailurePlatformActorMoved} {
		if !code.valid() || !featureFailureCodeAllowed(statement, code) || featureFailureCodeAllowed(adminUserRoleSetOperation(), code) || !userFailureCode(code) || userFailureSubject(statement) != platformStatementRecord || userFailureSubject(platformOperation(platformRoleUpdateAction)) != platformRoleRecord {
			t.Fatal("platform code scope", code)
		}
	}
	if featureFailureCodeAllowed(statement, FeatureFailureAdminRoleCatalogMoved) || featureFailureCodeAllowed(statement, FeatureFailureConflict) {
		t.Fatal("platform operation accepted a foreign code")
	}
	forged := statement
	forged.SchemaVersion = 2
	if featureFailureCodeAllowed(forged, FeatureFailurePlatformCatalogMoved) {
		t.Fatal("platform code accepted for another schema")
	}
}

// TestPlatformOutcomesMapJournaledAborts pins the platform owners' outcome
// mapping: a journaled cancellation is Cancelled and a journaled outage
// Unavailable, on the first call and on a same-key retry reading the
// terminal record; a result that is not definite stays an unknown commit.
func TestPlatformOutcomesMapJournaledAborts(t *testing.T) {
	binding := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "control-plane", UserID: "root", ActorID: "root", OperationID: platformStatementCreateAction, PolicyVersion: 3}
	operation := platformOperation(platformStatementCreateAction)
	p := &platformPhase{action: platformStatementCreateAction, binding: binding}
	drainOperation := platformDrainOperation()
	drainBinding := binding
	drainBinding.OperationID = platformDrainAction
	q := &platformDrainPhase{binding: drainBinding}
	s := &PlatformCatalogService{}
	for name, c := range map[string]struct {
		err  error
		want func(error) bool
	}{
		"cancelled":   {identity.CancelledError{}, func(err error) bool { return errors.As(err, new(identity.CancelledError)) }},
		"unavailable": {identity.UnavailableError{}, func(err error) bool { return errors.As(err, new(identity.UnavailableError)) }},
	} {
		result := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeNotCommitted}
		if err := s.outcome(context.Background(), p, result, c.err); !c.want(err) {
			t.Fatal(name, "first call", err)
		}
		if err := s.terminal(context.Background(), p, CommandRecord{Binding: binding, Outcome: identity.CommitOutcomeNotCommitted, Feature: &operation}, c.err); !c.want(err) {
			t.Fatal(name, "retry", err)
		}
		if err := q.outcome(context.Background(), identity.CommandResult{Binding: drainBinding, Outcome: identity.CommitOutcomeNotCommitted}, c.err); !c.want(err) {
			t.Fatal(name, "drain first call", err)
		}
		if err := q.terminal(context.Background(), CommandRecord{Binding: drainBinding, Outcome: identity.CommitOutcomeNotCommitted, Feature: &drainOperation}, c.err); !c.want(err) {
			t.Fatal(name, "drain retry", err)
		}
	}
	for name, outcome := range map[string]identity.CommitOutcome{"unknown": identity.CommitOutcomeUnknown, "in progress": identity.CommitOutcomeInProgress} {
		if err := s.outcome(context.Background(), p, identity.CommandResult{Binding: binding, Outcome: outcome}, identity.UnavailableError{}); !errors.As(err, new(identity.UnknownCommitError)) {
			t.Fatal(name, err)
		}
	}
}

func TestPlatformSessionRefusalCodeScope(t *testing.T) {
	code := FeatureFailurePlatformSessionRefused
	if !code.valid() || !userFailureCode(code) || !featureFailureCodeAllowed(platformOperation(platformRoleUpdateAction), code) || !featureFailureCodeAllowed(platformDrainOperation(), code) {
		t.Fatal("session refusal code not allowed for platform commands and drains")
	}
	if featureFailureCodeAllowed(adminUserRoleSetOperation(), code) || featureFailureCodeAllowed(platformDrainOperation(), FeatureFailurePlatformCatalogMoved) || userFailureSubject(platformDrainOperation()) != adminUserRoleSetRecord {
		t.Fatal("session refusal code scope too wide")
	}
}
