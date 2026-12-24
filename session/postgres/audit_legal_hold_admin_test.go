package postgres

import (
	"reflect"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestAuditLegalHoldIntentBindsExactInputAndSession(t *testing.T) {
	actor := session.SessionSpec{SessionID: "original-native-session", Version: 2}
	from := time.UnixMicro(1700000000000000).UTC()
	base := auditLegalHoldCommand{registration: kernel.AuditRetentionLegalHoldUpdateRegistration(), holdID: "hold-1", change: auditpg.LegalHoldChange{
		ExpectedVersion: 3, Authority: "court_order", Reason: "litigation", ExpiresAt: from.Add(48 * time.Hour),
		Scope: auditpg.LegalHoldScope{RecordedFrom: from, RecordedBefore: from.Add(time.Hour), Actions: []string{"b", "a"}},
	}}
	fields := func(actor session.SessionSpec, cmd auditLegalHoldCommand, id string, revision uint64) []identity.FeatureField {
		t.Helper()
		intent, err := auditLegalHoldIntent(actor, cmd, id, revision)
		fields, ok := intent.Fields()
		if err != nil || !ok {
			t.Fatal("freeze exact hold intent", err)
		}
		return fields
	}
	want := fields(actor, base, "privacy-policy", 9)
	for _, change := range []func(*auditLegalHoldCommand){
		func(c *auditLegalHoldCommand) { c.holdID = "hold-2" },
		func(c *auditLegalHoldCommand) { c.registration = kernel.AuditRetentionLegalHoldCreateRegistration() },
		func(c *auditLegalHoldCommand) { c.change.ExpectedVersion++ },
		func(c *auditLegalHoldCommand) { c.change.Authority = "regulator" },
		func(c *auditLegalHoldCommand) { c.change.Reason = "other" },
		func(c *auditLegalHoldCommand) { c.change.ExpiresAt = time.Time{} },
		func(c *auditLegalHoldCommand) { c.change.Scope.RecordedFrom = from.Add(time.Microsecond) },
		func(c *auditLegalHoldCommand) { c.change.Scope.RecordedBefore = from.Add(2 * time.Hour) },
		func(c *auditLegalHoldCommand) { c.change.Scope.Actions = []string{"a"} },
		func(c *auditLegalHoldCommand) {
			c.change.Scope = auditpg.LegalHoldScope{RecordIDs: []string{"a", "b"}}
		},
	} {
		cmd := base
		cmd.change.Scope.Actions = append([]string(nil), base.change.Scope.Actions...)
		change(&cmd)
		if reflect.DeepEqual(want, fields(actor, cmd, "privacy-policy", 9)) {
			t.Fatal("changed hold input retained the original key intent")
		}
	}
	for _, source := range []session.SessionSpec{{SessionID: "different-native-session", Version: actor.Version}, {SessionID: actor.SessionID, Version: actor.Version + 1}} {
		if reflect.DeepEqual(want, fields(source, base, "privacy-policy", 9)) {
			t.Fatal("changed session retained the original key intent")
		}
	}
	if reflect.DeepEqual(want, fields(actor, base, "other-policy", 9)) || reflect.DeepEqual(want, fields(actor, base, "privacy-policy", 10)) {
		t.Fatal("changed authorization retained the original key intent")
	}
	reordered := base
	reordered.change.Scope.Actions = []string{"a", "b"}
	reordered.change.Scope.RecordedFrom = from.In(time.FixedZone("example", 3600))
	if !reflect.DeepEqual(want, fields(actor, reordered, "privacy-policy", 9)) {
		t.Fatal("an equivalent list order or instant changed the key intent")
	}
}

func TestAuditLegalHoldReleaseCommandIDIsPerSessionRelease(t *testing.T) {
	owner := &AuditLegalHoldAdministrator{config: AuditLegalHoldAdministratorConfig{ReleaseKey: [32]byte{7}}}
	id := func(tenant identity.TenantID, hold string, version uint64, actor identity.UserID, session string) identity.CommandID {
		t.Helper()
		out, err := owner.releaseCommandID(tenant, hold, version, actor, session)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	want := id("tenant-a", "hold-1", 2, "admin-a", "session-a")
	if id("tenant-a", "hold-1", 2, "admin-a", "session-a") != want {
		t.Fatal("one session's release of a version did not derive one command ID")
	}
	for name, other := range map[string]identity.CommandID{
		"tenant":        id("tenant-b", "hold-1", 2, "admin-a", "session-a"),
		"hold":          id("tenant-a", "hold-2", 2, "admin-a", "session-a"),
		"version":       id("tenant-a", "hold-1", 3, "admin-a", "session-a"),
		"administrator": id("tenant-a", "hold-1", 2, "admin-b", "session-a"),
		"session":       id("tenant-a", "hold-1", 2, "admin-a", "session-b"),
		"framing":       id("tenant-a", "hold-1", 2, "admin-as", "ession-a"),
	} {
		if other == want {
			t.Fatalf("a different %s derived the same release command ID", name)
		}
	}
	rekeyed := &AuditLegalHoldAdministrator{config: AuditLegalHoldAdministratorConfig{ReleaseKey: [32]byte{8}}}
	if other, _ := rekeyed.releaseCommandID("tenant-a", "hold-1", 2, "admin-a", "session-a"); other == want {
		t.Fatal("a different release key derived the same command ID")
	}
}

func TestAuditLegalHoldCommandRejectsKeyMisuseAndUnregisteredCodes(t *testing.T) {
	owner := &AuditLegalHoldAdministrator{config: AuditLegalHoldAdministratorConfig{Authorities: []string{"court_order"}, Reasons: []string{"litigation"}}}
	key, err := identity.NewIdempotencyKey([]byte("client-key-0001"))
	if err != nil {
		t.Fatal(err)
	}
	change := auditpg.LegalHoldChange{Authority: "court_order", Reason: "litigation"}
	release := &auditpg.LegalHoldRelease{ExpectedVersion: 1, Authority: "court_order", Reason: "litigation"}
	for name, cmd := range map[string]auditLegalHoldCommand{
		"keyless change":       {holdID: "hold-1", change: change},
		"keyed release":        {holdID: "hold-1", key: key, release: release},
		"empty hold":           {key: key, change: change},
		"long hold":            {holdID: string(make([]byte, 129)), key: key, change: change},
		"unregistered reason":  {holdID: "hold-1", key: key, change: auditpg.LegalHoldChange{Authority: "court_order", Reason: "other"}},
		"unregistered release": {holdID: "hold-1", release: &auditpg.LegalHoldRelease{ExpectedVersion: 1, Authority: "other", Reason: "litigation"}},
	} {
		if owner.validCommand(cmd) {
			t.Fatalf("%s was accepted", name)
		}
	}
	if !owner.validCommand(auditLegalHoldCommand{holdID: "hold-1", key: key, change: change}) || !owner.validCommand(auditLegalHoldCommand{holdID: "hold-1", release: release}) {
		t.Fatal("a valid keyed change or keyless release was refused")
	}
}
