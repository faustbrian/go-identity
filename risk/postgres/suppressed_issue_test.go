package postgres

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// suppressedIssue evaluates a subjectless phone reset initiation through the
// real core and captures its signed issue.
func suppressedIssue(t *testing.T) (risk.EvidenceIssue, risk.EvidenceKey, risk.PhoneEvidenceRequest) {
	t.Helper()
	var issue risk.EvidenceIssue
	issuer, request, key := issuanceFixture(t, risk.PhoneResetInitiation, time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC), "AQEBAQEBAQEBAQEBAQEBAQ", captureExecutor{&issue}, false, nil)
	request.Recovery.Binding.Subject = ""
	if result, err := issuer.Evaluate(context.Background(), request); err != nil || result.Outcome != risk.EvidenceFailed || issue.Prepared().Binding.KeyVersion == 0 {
		t.Fatal("core did not produce a signed suppressed issue", err)
	}
	return issue, key, request
}

func suppressedBinding(p risk.PreparedEvidence, flow string) identity.CommandBinding {
	b := issueBinding(p)
	b.AnonymousFlowID = flow
	b.SchemaID = IssueSuppressedOperation().SchemaID
	return b
}

func TestSuppressedIssueOperationAndMapping(t *testing.T) {
	op := IssueSuppressedOperation()
	if op.Validate() != nil || op.OperationID != IssueOperation().OperationID || op.SchemaID == IssueOperation().SchemaID || op.SubjectRequirement != identity.FeatureSubjectAnonymousFlow {
		t.Fatal("suppressed issuance schema is not a distinct anonymous-flow variant")
	}
	issue, key, request := suppressedIssue(t)
	flow := request.Recovery.Binding.PreAuthTransaction
	if issue.Intent().RecoveryFlow() != flow {
		t.Fatal("evaluated suppressed issue lost its flow")
	}
	cmd, err := MapIssue(issue, suppressedBinding(issue.Prepared(), flow))
	if err != nil {
		t.Fatal("suppressed issue did not map", err)
	}
	spec, _ := cmd.Feature()
	if spec.Operation != op || spec.Binding.UserID != "" || spec.Binding.AnonymousFlowID != flow {
		t.Fatal("suppressed issue mapped to the wrong schema or subject")
	}
	restored, err := restoreCommand(cmd, []risk.EvidenceKey{key}, 3)
	if err != nil || restored.Prepared() != issue.Prepared() {
		t.Fatal("suppressed issue did not round-trip", err)
	}
	// A subjectless issue needs its flow; a recipient issue binds none.
	if _, err := MapIssue(issue, suppressedBinding(issue.Prepared(), "")); err == nil {
		t.Fatal("suppressed issue mapped without a flow")
	}
	registered, _ := evaluatedIssue(t, risk.PhoneResetInitiation)
	withFlow := issueBinding(registered.Prepared())
	withFlow.AnonymousFlowID = flow
	if _, err := MapIssue(registered, withFlow); err == nil {
		t.Fatal("recipient issue mapped with an anonymous flow")
	}
	if cmd, err := MapIssue(registered, issueBinding(registered.Prepared())); err != nil {
		t.Fatal(err)
	} else if spec, _ := cmd.Feature(); spec.Operation != IssueOperation() {
		t.Fatal("recipient issue lost the user-bound schema")
	}
}

func TestSuppressedIssueRequiresOptInAndAnonymousCaller(t *testing.T) {
	_, key := evaluatedIssue(t, risk.PhoneResetInitiation)
	cfg := Config{Schema: "risk_store", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1"}
	plain, err := NewRepository(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range plain.FeatureOperations() {
		if op == IssueSuppressedOperation() {
			t.Fatal("suppressed schema registered without the opt-in")
		}
	}
	cfg.SuppressedInitiation = true
	selected, err := NewRepository(cfg)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, op := range selected.FeatureOperations() {
		found = found || op == IssueSuppressedOperation()
	}
	if !found {
		t.Fatal("selected suppression did not register its schema")
	}
	anonymous := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: "tenant", Action: "identity.risk.evaluate", Subject: authorization.Subject{ID: "phone-service", Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: suppressedExecutorResource, ID: "preauth-transaction"}}}
	user := anonymous.Clone()
	user.Request.Resource = authorization.Resource{Type: "identity.user", ID: "subject"}
	if !boundedSuppressedExecutorCaller(anonymous) || boundedSuppressedExecutorCaller(user) || boundedExecutorCaller(anonymous) || !boundedExecutorCaller(user) {
		t.Fatal("caller resource types do not separate the executors")
	}
	if _, err := NewSuppressedExecutor(ExecutorConfig{Repository: plain, Caller: anonymous}); err == nil {
		t.Fatal("suppressed executor built without the repository opt-in")
	}
}

// Each executor only queries its own kind of evidence.
func TestSuppressedExecutorQueriesOnlyItsKind(t *testing.T) {
	issue, key, request := suppressedIssue(t)
	registered, _ := evaluatedIssue(t, risk.PhoneResetInitiation)
	repo, err := NewRepository(Config{Schema: "risk_store", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", SuppressedInitiation: true})
	if err != nil {
		t.Fatal(err)
	}
	caller := func(resource authorization.Resource) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: "tenant", Action: "identity.risk.evaluate", Subject: authorization.Subject{ID: "phone-service", Kind: authorization.SubjectServiceAccount}, Resource: resource}}
	}
	suppressed := &Executor{repository: repo, caller: caller(authorization.Resource{Type: suppressedExecutorResource, ID: authorization.ResourceID(request.Recovery.Binding.PreAuthTransaction)}), suppressed: true}
	bound := &Executor{repository: repo, caller: caller(authorization.Resource{Type: "identity.user", ID: "subject"})}
	q, err := suppressed.query(issue.Intent())
	if err != nil || q.UserID != "" || q.AnonymousFlowID != request.Recovery.Binding.PreAuthTransaction {
		t.Fatal("suppressed executor did not query its anonymous flow", err)
	}
	if _, err := suppressed.query(registered.Intent()); err == nil {
		t.Fatal("suppressed executor queried recipient evidence")
	}
	if _, err := bound.query(issue.Intent()); err == nil {
		t.Fatal("user-bound executor queried subjectless evidence")
	}
	if q, err := bound.query(registered.Intent()); err != nil || q.UserID != "subject" || q.AnonymousFlowID != "" {
		t.Fatal("user-bound executor lost its recipient query", err)
	}
}

func TestIssuedEvidenceSuppressionMigration(t *testing.T) {
	original, err := (MigrationSource{Schema: "risk_store", Version: 20}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	base := issuanceHistoryForTest(original)
	source := IssuedEvidenceSuppressionMigrationSource{Base: base, Schema: "risk_store", Version: 30, ValidationVersion: 31}
	got, err := source.Load(t.Context())
	if err != nil || len(got) != 3 || got[0] != original[0] {
		t.Fatal("suppression changed the original install", err)
	}
	for i, want := range []struct {
		version migrations.Version
		name    string
	}{{30, issuedEvidenceSuppressionMigrationName}, {31, issuedEvidenceSuppressionValidationMigrationName}} {
		s := got[i+1]
		if s.Version() != want.version || s.Name() != want.name || s.TransactionMode() != migrations.TransactionModeDefault || s.DownSQL() != "" || !strings.HasPrefix(s.UpSQL(), "SET LOCAL lock_timeout='2s';\n") || strings.Contains(s.UpSQL(), "@schema@") {
			t.Fatal("unexpected suppression step", s.Name())
		}
	}
	if !strings.Contains(got[1].UpSQL(), "NOT VALID,") || strings.Count(got[1].UpSQL(), "NOT VALID") != 2 {
		t.Fatal("expansion constraints must both start NOT VALID")
	}
	// The checksum depends only on the schema and versions, not co-selection.
	unrelated, _ := migrations.NewMigration(5, "unrelated_step", migrations.TransactionModeDefault, "SELECT 1;", "")
	wider, err := (IssuedEvidenceSuppressionMigrationSource{Base: issuanceHistoryForTest(append([]migrations.Migration{unrelated}, original...)), Schema: "risk_store", Version: 30, ValidationVersion: 31}).Load(t.Context())
	if err != nil || wider[len(wider)-2].Checksum() != got[1].Checksum() || wider[len(wider)-1].Checksum() != got[2].Checksum() {
		t.Fatal("suppression checksums depend on co-selected sources", err)
	}
	otherSchema, _ := (MigrationSource{Schema: "other_store", Version: 20}).Load(t.Context())
	changed, _ := migrations.NewMigration(20, "identity_risk_issued_evidence", migrations.TransactionModeDefault, original[0].UpSQL()+"\n", "")
	own, _ := migrations.NewMigration(25, issuedEvidenceSuppressionMigrationName, migrations.TransactionModeDefault, "SELECT 1;", "")
	for name, history := range map[string][]migrations.Migration{
		"absent":        nil,
		"other schema":  otherSchema,
		"changed bytes": {changed},
		"duplicate":     {original[0], own},
		"late base step": {original[0], func() migrations.Migration {
			m, _ := migrations.NewMigration(40, "late", migrations.TransactionModeDefault, "SELECT 1;", "")
			return m
		}()},
	} {
		s := source
		s.Base = issuanceHistoryForTest(history)
		if got, err := s.Load(t.Context()); err == nil || got != nil {
			t.Fatal("suppression accepted a wrong base:", name)
		}
	}
	for _, invalid := range []IssuedEvidenceSuppressionMigrationSource{
		{}, {Base: base, Schema: "risk_store"}, {Base: base, Schema: "public", Version: 30, ValidationVersion: 31},
		{Base: base, Schema: "risk_store", Version: 30, ValidationVersion: 30},
		{Base: base, Schema: "risk_store", Version: 30, ValidationVersion: migrations.Version(math.MaxUint64)},
	} {
		if got, err := invalid.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid suppression allocation returned history")
		}
	}
}

type issuanceHistoryForTest []migrations.Migration

func (h issuanceHistoryForTest) Load(context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), h...), nil
}

// Without the opt-in the repository never validates or applies subjectless
// issuance, even though the schema is registered elsewhere.
func TestSuppressedIssueValidationRequiresOptIn(t *testing.T) {
	issue, key, request := suppressedIssue(t)
	cmd, err := MapIssue(issue, suppressedBinding(issue.Prepared(), request.Recovery.Binding.PreAuthTransaction))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := NewRepository(Config{Schema: "risk_store", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := plain.ValidateFeatureCommand(cmd, identitypostgres.CommandPlan{}); err == nil {
		t.Fatal("subjectless issuance validated without the opt-in")
	}
}
