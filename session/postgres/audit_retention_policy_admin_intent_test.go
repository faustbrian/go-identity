package postgres

import (
	"reflect"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestAuditRetentionPolicyIntentBindsExactProposalAndSession(t *testing.T) {
	actor := session.SessionSpec{SessionID: "original-native-session", Version: 2}
	base := auditpg.RetentionPolicyUpdate{ExpectedVersion: 1, Standard: 90*24*time.Hour + time.Nanosecond,
		Protected: 365 * 24 * time.Hour, Reason: "retention_alignment", EffectiveBoundary: time.UnixMicro(1700000000000000).UTC()}
	fields := func(actor session.SessionSpec, proposal auditpg.RetentionPolicyUpdate, id string, revision uint64) []identity.FeatureField {
		t.Helper()
		intent, err := auditRetentionPolicyUpdateIntent(actor, proposal, id, revision)
		fields, ok := intent.Fields()
		if err != nil || !ok {
			t.Fatal("freeze exact policy intent", err)
		}
		return fields
	}
	want := fields(actor, base, "privacy-policy", 9)
	for _, change := range []func(*auditpg.RetentionPolicyUpdate){
		func(p *auditpg.RetentionPolicyUpdate) { p.ExpectedVersion++ },
		func(p *auditpg.RetentionPolicyUpdate) { p.Standard++ },
		func(p *auditpg.RetentionPolicyUpdate) { p.Protected++ },
		func(p *auditpg.RetentionPolicyUpdate) { p.Reason = "another_reason" },
		func(p *auditpg.RetentionPolicyUpdate) {
			p.EffectiveBoundary = p.EffectiveBoundary.Add(time.Microsecond)
		},
	} {
		proposal := base
		change(&proposal)
		if reflect.DeepEqual(want, fields(actor, proposal, "privacy-policy", 9)) {
			t.Fatal("changed policy proposal retained the original key intent")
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
	sameInstant := base
	sameInstant.EffectiveBoundary = base.EffectiveBoundary.In(time.FixedZone("example", 3600))
	if !reflect.DeepEqual(want, fields(actor, sameInstant, "privacy-policy", 9)) {
		t.Fatal("an equivalent effective instant changed the exact original key intent")
	}
}
