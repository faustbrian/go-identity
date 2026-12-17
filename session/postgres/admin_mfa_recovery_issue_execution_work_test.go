package postgres

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestAdminMFARecoveryIssueRetainedOutputRejectsGenerationAndDigestSubstitution(t *testing.T) {
	wire := []byte("original encrypted native preparation")
	digest := sha256.Sum256(wire)
	if err := adminMFARecoveryIssueOutputMatches(wire, 3, 3, digest); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct {
		wire             []byte
		actual, original uint64
		digest           [32]byte
	}{
		{wire, 4, 3, digest}, {wire, 3, 4, digest}, {wire, 0, 0, digest},
		{nil, 3, 3, digest}, {wire, 3, 3, [32]byte{}}, {[]byte("replacement"), 3, 3, digest},
	} {
		if adminMFARecoveryIssueOutputMatches(candidate.wire, candidate.actual, candidate.original, candidate.digest) == nil {
			t.Fatal("foreign output custody accepted")
		}
	}
}

func TestAdminMFARecoveryIssueWorkRetainsDomainFieldsWithNativeCounters(t *testing.T) {
	intent, approval, authority := recoveryIssueExecutionFixture(t)
	binding, err := adminMFARecoveryIssueBinding("AAAAAAAAAAAAAAAAAAAABw", intent, approval, "recovery", 17)
	if err != nil {
		t.Fatal(err)
	}
	domain, _, err := adminMFARecoveryIssueCommand(binding, intent, approval, authority)
	if err != nil {
		t.Fatal(err)
	}
	base, _ := domain.Feature()
	counters := []identity.FeatureField{
		{Name: "counter.network", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "localhost"}},
		{Name: "counter.session", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "session-a"}},
		{Name: "counter.prepared-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}},
		{Name: "counter.key-versions", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{0, 0, 0, 1}}},
	}
	withCounters := func(fields []identity.FeatureField) identity.Command {
		t.Helper()
		s := base
		s.Fields = fields
		command, err := identity.NewFeatureCommand(s)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	fields := append(append([]identity.FeatureField(nil), base.Fields...), counters...)
	if !adminMFARecoveryIssueWorkCommandMatches(domain, withCounters(fields)) {
		t.Fatal("counter owner metadata displaced the exact native issuance input")
	}
	if adminMFARecoveryIssueWorkCommandMatches(domain, withCounters(fields[:len(fields)-1])) {
		t.Fatal("missing counter metadata admitted")
	}
	extra := append(append([]identity.FeatureField(nil), fields...),
		identity.FeatureField{Name: "counter.capability", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "other-profile"}})
	if adminMFARecoveryIssueWorkCommandMatches(domain, withCounters(extra)) {
		t.Fatal("an unrelated counter profile joined the issue command")
	}
	changed := append([]identity.FeatureField(nil), fields...)
	changed[0].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "changed-domain-field"}
	if adminMFARecoveryIssueWorkCommandMatches(domain, withCounters(changed)) {
		t.Fatal("changed native issuance field admitted")
	}
}

func TestAdminMFARecoveryIssueDecisionContextsBindDistinctActorsAndApprovedScope(t *testing.T) {
	intent, approval, _ := recoveryIssueExecutionFixture(t)
	binding, err := adminMFARecoveryIssueBinding("AAAAAAAAAAAAAAAAAAAABw", intent, approval, "recovery", 17)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := adminMFARecoveryIssueDecisionContext(binding, intent, intent.Spec().AdministratorID, adminMFARecoveryIssueAction)
	if err != nil {
		t.Fatal(err)
	}
	approver, err := adminMFARecoveryIssueDecisionContext(binding, intent, intent.Spec().ApproverID, adminMFARecoveryIssueApprovalAction)
	if err != nil {
		t.Fatal(err)
	}
	if issuer.Request.Subject.ID == approver.Request.Subject.ID || issuer.Request.Action == approver.Request.Action {
		t.Fatal("issuer policy substituted for independent approval policy")
	}
	if !adminMFARecoveryIssueDecisionMatches(issuer, issuer) {
		t.Fatal("original context rejected")
	}
	for name, mutate := range map[string]func(*authorization.DecisionContext){
		"subject": func(c *authorization.DecisionContext) { c.Request.Subject.ID = "other" },
		"action": func(c *authorization.DecisionContext) {
			c.Request.Action = authorization.Action(adminMFARecoveryIssueApprovalAction)
		},
		"tenant":      func(c *authorization.DecisionContext) { c.Request.Tenant = "other" },
		"target":      func(c *authorization.DecisionContext) { c.Request.Resource.ID = "other" },
		"revision":    func(c *authorization.DecisionContext) { c.PolicyRevision++ },
		"correlation": func(c *authorization.DecisionContext) { c.CorrelationID = "other" },
		"reset": func(c *authorization.DecisionContext) {
			c.Request.Attributes["mfa.recovery.issue.reset-command"] = authorization.StringValue("other")
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := issuer.Clone()
			mutate(&changed)
			if adminMFARecoveryIssueDecisionMatches(changed, issuer) {
				t.Fatal("changed policy context accepted")
			}
		})
	}
	if _, err := adminMFARecoveryIssueDecisionContext(binding, intent, intent.Spec().ApproverID, adminMFARecoveryIssueAction); err == nil {
		t.Fatal("approver admitted as issuer")
	}
}

func TestAdminMFARecoveryIssueWorkAndCommitDenyMissingNativeInvocation(t *testing.T) {
	receipt, state, err := applyAdminMFARecoveryIssue(t.Context(), kernel.Work{}, nil, adminMFARecoveryIssueApplyInput{})
	if err == nil || receipt != (identity.FeatureReceipt{}) || !state.approvalUntil.IsZero() {
		t.Fatal("unowned Work returned an issuance receipt or commit authority")
	}
	if checkAdminMFARecoveryIssueCommit(t.Context(), kernel.Work{}, nil, identity.Command{}, adminMFARecoveryIssueCommitState{}) == nil {
		t.Fatal("unowned commit accepted")
	}
}

func TestAdminMFARecoveryIssueDeadlinesAreExclusiveAndDoNotRefresh(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	state := adminMFARecoveryIssueCommitState{approvalUntil: now.Add(time.Second), issuedAt: now.Add(-time.Second), capabilityUntil: now.Add(2 * time.Second)}
	if state.checkDeadlines(now) != nil {
		t.Fatal("original live deadlines rejected")
	}
	for _, at := range []time.Time{now.Add(time.Second), now.Add(2 * time.Second), now.Add(-2 * time.Second), {}} {
		if state.checkDeadlines(at) == nil {
			t.Fatal("expired or not-yet-valid original custody accepted")
		}
	}
	state.approvalUntil = time.Time{}
	if state.checkDeadlines(now) == nil {
		t.Fatal("missing captured approval cutoff accepted")
	}
	state.approvalUntil = now.Add(3 * time.Second)
	if state.checkDeadlines(now.Add(2*time.Second)) == nil {
		t.Fatal("capability expiry accepted while approval remains live")
	}
	state.capabilityUntil = time.Time{}
	if state.checkDeadlines(now) == nil {
		t.Fatal("missing original capability cutoff accepted")
	}
}
