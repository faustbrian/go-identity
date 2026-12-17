package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func adminMFAResetSessionFixture(t *testing.T) adminMFAResetSessionPlan {
	t.Helper()
	intent, err := mfa.NewAdminMFAResetIntent(mfa.AdminMFAResetIntentSpec{TenantID: "tenant", UserID: "target", AdministratorID: "administrator", ApproverID: "approver", Target: mfa.OneFactor, FactorID: "AAAAAAAAAAAAAAAAAAAABA", ExpectedAuthorityVersion: 7, Reason: "verified recovery request"})
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{TenantID: "tenant", UserID: "target", ActorID: "administrator", CommandID: "AAAAAAAAAAAAAAAAAAAABA", RecordID: "target", OperationID: "identity.admin.mfa-reset", SchemaID: "mfa-admin-reset", SchemaVersion: 1}
	p, err := newAdminMFAResetSessionPlan(intent, binding, [32]byte{1}, 3, kernel.LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: 7, AfterVersion: 8}, []adminMFAResetSessionRow{{ID: "affected-a", Version: 2}, {ID: "affected-b", Version: 4}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAdminMFAResetSessionPlanDeniesForeignScopeAndTransition(t *testing.T) {
	for name, mutate := range map[string]func(*adminMFAResetSessionPlan){
		"tenant":         func(p *adminMFAResetSessionPlan) { p.binding.TenantID = "other" },
		"target":         func(p *adminMFAResetSessionPlan) { p.binding.UserID = "other" },
		"actor":          func(p *adminMFAResetSessionPlan) { p.binding.ActorID = "approver" },
		"record":         func(p *adminMFAResetSessionPlan) { p.binding.RecordID = "other" },
		"command":        func(p *adminMFAResetSessionPlan) { p.binding.CommandID = "invalid" },
		"operation":      func(p *adminMFAResetSessionPlan) { p.binding.OperationID = "identity.mfa.recovery-regenerate" },
		"schema":         func(p *adminMFAResetSessionPlan) { p.binding.SchemaID = "mfa-recovery-regenerate" },
		"schema version": func(p *adminMFAResetSessionPlan) { p.binding.SchemaVersion = 2 },
		"anonymous":      func(p *adminMFAResetSessionPlan) { p.binding.AnonymousFlowID = "flow" },
		"fingerprint":    func(p *adminMFAResetSessionPlan) { p.fingerprint = [32]byte{} },
		"generation":     func(p *adminMFAResetSessionPlan) { p.generation = 0 },
		"event":          func(p *adminMFAResetSessionPlan) { p.lifecycle.EventType = "factor.removed.v1" },
		"before":         func(p *adminMFAResetSessionPlan) { p.lifecycle.BeforeVersion = 6 },
		"after":          func(p *adminMFAResetSessionPlan) { p.lifecycle.AfterVersion = 9 },
	} {
		t.Run(name, func(t *testing.T) {
			p := adminMFAResetSessionFixture(t)
			mutate(&p)
			if _, err := p.digest(); err == nil {
				t.Fatal("foreign or invalid reset scope accepted")
			}
		})
	}
}

func TestAdminMFAResetSessionPlanFreezesExactAffectedRows(t *testing.T) {
	p := adminMFAResetSessionFixture(t)
	rows := []adminMFAResetSessionRow{{ID: "affected-a", Version: 2}}
	frozen, err := newAdminMFAResetSessionPlan(p.intent, p.binding, p.fingerprint, p.generation, p.lifecycle, rows)
	if err != nil {
		t.Fatal(err)
	}
	before, err := frozen.digest()
	if err != nil {
		t.Fatal(err)
	}
	rows[0] = adminMFAResetSessionRow{ID: "unaffected", Version: 99}
	after, err := frozen.digest()
	if err != nil || before != after || frozen.rows[0].ID != "affected-a" {
		t.Fatal("caller changed frozen affected set")
	}
	for name, rows := range map[string][]adminMFAResetSessionRow{
		"duplicate":    {{ID: "a", Version: 1}, {ID: "a", Version: 2}},
		"unordered":    {{ID: "b", Version: 1}, {ID: "a", Version: 2}},
		"empty id":     {{ID: "", Version: 1}},
		"zero version": {{ID: "a", Version: 0}},
		"overflow":     make([]adminMFAResetSessionRow, 1025),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newAdminMFAResetSessionPlan(p.intent, p.binding, p.fingerprint, p.generation, p.lifecycle, rows); err == nil {
				t.Fatal("invalid affected set accepted")
			}
		})
	}
}

func TestAdminMFAResetSessionPlanDigestRetainsFactorScopeAndRows(t *testing.T) {
	p := adminMFAResetSessionFixture(t)
	one, err := p.digest()
	if err != nil {
		t.Fatal(err)
	}
	intentDigest, err := p.intent.Digest()
	if err != nil || intentDigest == one {
		t.Fatal("session plan and approved intent must remain distinct digest domains")
	}
	reasonSpec := p.intent.Spec()
	reasonSpec.Reason = "a different verified recovery request"
	reasonPlan := p
	reasonPlan.intent, err = mfa.NewAdminMFAResetIntent(reasonSpec)
	if err != nil {
		t.Fatal(err)
	}
	changedReason, err := reasonPlan.digest()
	if err != nil || changedReason == one {
		t.Fatal("approved reason omitted from session plan intent digest")
	}
	spec := p.intent.Spec()
	spec.Target, spec.FactorID = mfa.AllFactors, ""
	p.intent, err = mfa.NewAdminMFAResetIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	all, err := p.digest()
	if err != nil || one == all {
		t.Fatal("all-factor and one-factor reset dispositions collapsed")
	}
	p.rows[0].Version++
	changed, err := p.digest()
	if err != nil || changed == all {
		t.Fatal("affected session version omitted from disposition")
	}
	p.rows = nil
	if _, err := p.digest(); err != nil {
		t.Fatal("a proven empty affected set must not fabricate a session", err)
	}
}

func TestAdminMFAResetSessionHelpersCannotUseZeroWorkOrDisclosePlan(t *testing.T) {
	p := adminMFAResetSessionFixture(t)
	config := Config{Schema: "sessions", MaximumDuration: time.Second}
	if err := stageAdminMFAResetSessions(context.Background(), kernel.Work{}, nil, identity.Command{}, config, p); err == nil {
		t.Fatal("zero Work staged reset effects")
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if err := stageAdminMFAResetSessions(nil, kernel.Work{}, nil, identity.Command{}, Config{}, p); err == nil {
		t.Fatal("nil context staged reset effects")
	}
	if _, err := p.MarshalJSON(); err == nil {
		t.Fatal("plan JSON serialization allowed")
	}
	if _, err := p.MarshalText(); err == nil {
		t.Fatal("plan text serialization allowed")
	}
	if got := fmt.Sprintf("%+v", p); !strings.Contains(got, "redacted") || strings.Contains(got, "verified recovery") || strings.Contains(got, "affected-a") {
		t.Fatal("plan formatting disclosed reset metadata")
	}
}
