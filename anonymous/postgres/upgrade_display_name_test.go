package anonymouspostgres

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func selectedDisplayPlan(t *testing.T) anonymous.MergePlan {
	t.Helper()
	created := time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)
	source, err := anonymous.NewAnonymousSubject(anonymous.SubjectSpec{ID: "AAAAAAAAAAAAAAAAAAAAAQ", UserID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant-a", CreatedAt: created, ExpiresAt: created.Add(time.Hour), State: anonymous.StateActive, Version: 1, Cleanup: anonymous.CleanupAnonymize})
	if err != nil {
		t.Fatal(err)
	}
	return anonymous.MergePlan{Source: source, Target: "01ARZ3NDEKTSV4RRFFQ69G5FAV", Conflicts: []anonymous.Conflict{{Field: "profile.display_name", Disposition: anonymous.KeepSource}}}
}

func TestSelectedDisplayNameOriginalIntentAndSourceAuthority(t *testing.T) {
	plan := selectedDisplayPlan(t)
	source, _ := plan.Source.Record()
	id, _ := identity.NewCommandID()
	binding := identity.CommandBinding{CommandID: id, TenantID: source.TenantID, UserID: identity.UserID(plan.Target), ActorID: identity.ActorID(plan.Target), ActorKind: authorization.SubjectUser, OperationID: upgradeOperation().OperationID, SchemaID: upgradeOperation().SchemaID, SchemaVersion: 1, PolicyID: "selected-policy", PolicyVersion: 1, CorrelationID: string(id), RecordID: string(source.UserID)}
	i := kernel.AnonymousUpgradeProfileIntent{Binding: binding, SourceVersion: 3, TargetVersion: 7, Configuration: [32]byte{1}, NameDigest: [32]byte{2}}
	fields, err := kernel.AnonymousUpgradeProfileFields(i)
	if err != nil {
		t.Fatal(err)
	}
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: upgradeOperation(), Fields: fields}
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	stored := storedDisplayNameIntent(i)
	phase := upgradeExecution{command: command, preparation: &upgradePreparation{merge: plan, input: upgradeInput{Final: spec, Display: &stored, Kernel: deletionStoredKernel{User: identity.User{Version: i.SourceVersion}}}}}
	got, selected, err := phase.AnonymousUpgradeProfile(command)
	if err != nil || !selected || got != i || !selectedDisplayNameOwner(&phase, command, plan) {
		t.Fatal("original typed selected intent was not retained", err)
	}
	phase.preparation.input.Kernel.User.Version++
	if _, selected, err := phase.AnonymousUpgradeProfile(command); err == nil || selected {
		t.Fatal("selected intent disagrees with original source authority")
	}
	phase.preparation.input.Kernel.User.Version--
	phase.preparation.input.Display = nil
	if _, selected, err := phase.AnonymousUpgradeProfile(command); err == nil || selected {
		t.Fatal("selected plan lost its original profile intent")
	}
	phase.preparation.merge.Conflicts[0].Disposition = anonymous.KeepTarget
	if _, selected, err := phase.AnonymousUpgradeProfile(command); err == nil || selected {
		t.Fatal("unselected plan claimed selected command fields")
	}
	legacy := upgradeInput{Schema: 1}
	wire, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var frame map[string]any
	if err := json.Unmarshal(wire, &frame); err != nil {
		t.Fatal(err)
	}
	if _, exists := frame["Display"]; exists {
		t.Fatal("legacy encrypted input acquired a selected field")
	}
}

func TestSelectedDisplayNamePlanCannotBroadenDefaultOrIdentifierPolicy(t *testing.T) {
	p := selectedDisplayPlan(t)
	if supportedUpgradePlan(p) {
		t.Fatal("default no-transfer service accepted KeepSource")
	}
	if !supportedUpgradePlanWithDisplay(p, true) || supportedUpgradePlanWithDisplay(p, false) || !transfersDisplayName(p) {
		t.Fatal("explicit selected display-only plan not distinguished")
	}
	for _, field := range []string{"identifier.email", "identifier.phone", "identifier.username", "resource.cart", "profile.image"} {
		changed := p
		changed.Conflicts = []anonymous.Conflict{{Field: field, Disposition: anonymous.KeepSource}}
		if supportedUpgradePlanWithDisplay(changed, true) {
			t.Fatal("selected display profile enabled another resource")
		}
	}
	for _, disposition := range []anonymous.ConflictDisposition{anonymous.Merge, anonymous.Reject, anonymous.Unspecified} {
		changed := p
		changed.Conflicts = []anonymous.Conflict{{Field: "profile.display_name", Disposition: disposition}}
		if supportedUpgradePlanWithDisplay(changed, true) {
			t.Fatal("selected display profile enabled another disposition")
		}
	}
	p.Conflicts = append(p.Conflicts, anonymous.Conflict{Field: "identifier.email", Disposition: anonymous.KeepTarget})
	if !supportedUpgradePlanWithDisplay(p, true) {
		t.Fatal("target-preserving identifier decision denied beside selected name transfer")
	}
	p.Conflicts[0].Disposition = anonymous.KeepTarget
	if !supportedUpgradePlan(p) || transfersDisplayName(p) {
		t.Fatal("legacy KeepTarget plan changed")
	}
}

func TestSelectedDisplayNameConstructorAndOriginalSelectionRejectZeros(t *testing.T) {
	if owner, err := NewUpgradeServiceWithDisplayNameTransfer(nil, UpgradeConfig{}, nil, DisplayNameTransferConfig{}); err == nil || owner != nil {
		t.Fatal("missing native owners accepted")
	}
	var phase upgradeExecution
	if _, selected, err := phase.AnonymousUpgradeProfile(identity.Command{}); err == nil || selected {
		t.Fatal("zero phase invented original selected profile")
	}
	var owner *UpgradeService
	if _, err := owner.Upgrade(context.Background(), anonymous.UpgradeRequest{}); err == nil {
		t.Fatal("zero upgrade service admitted selected behavior")
	}
	var _ anonymous.Upgrader = (*UpgradeService)(nil)
}
