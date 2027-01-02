package risk

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

func ssoDiscoveryOwner(t *testing.T, edit func(*EvaluatorConfig, *time.Time)) SSODiscoveryAdmission {
	t.Helper()
	cfg := ssoDiscoveryConfig(t, true)
	now := cfg.Clock()
	cfg.Clock = func() time.Time { return now }
	old := cfg.Counters.state
	counter, err := NewCounterCoordinator(CounterCoordinatorConfig{Policy: cfg.Policy, Keys: old.keys, Timeout: old.timeout, Clock: cfg.Clock, Store: committedCounterStore()})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Counters = &counter
	cfg.DecisionAudit = auditedConfig(t, &now, func(_ context.Context, r audit.Record) (audit.AppendResult, error) {
		return audit.AppendResult{RecordID: r.ID(), Status: audit.AppendAccepted}, nil
	}).DecisionAudit
	if edit != nil {
		edit(&cfg, &now)
	}
	e, err := NewEvaluator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewSSODiscoveryAdmission(e)
	if err != nil {
		t.Fatal(err)
	}
	return owner
}

// Admission refuses a nil or finished context and the zero owner, turns a
// panicking dependency into a refusal, and refuses, as an unavailable audit,
// a decision whose audit only proceeded after an alert.
func TestSSODiscoveryAdmitRefusals(t *testing.T) {
	tenant, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	owner := ssoDiscoveryOwner(t, nil)
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if got, err := owner.Admit(nil, identity.TenantID(tenant), "192.0.2.17", "browser"); got.evaluator.state != nil || !errors.Is(err, ErrInvalidContext) {
		t.Fatal("nil context admitted", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := owner.Admit(cancelled, identity.TenantID(tenant), "192.0.2.17", "browser"); got.evaluator.state != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context admitted", err)
	}
	if got, err := (SSODiscoveryAdmission{}).Admit(context.Background(), identity.TenantID(tenant), "192.0.2.17", "browser"); got.evaluator.state != nil || !errors.Is(err, ErrInvalidAuthenticationAdmission) {
		t.Fatal("zero owner admitted", err)
	}
	panicking := ssoDiscoveryOwner(t, func(c *EvaluatorConfig, _ *time.Time) {
		c.Clock = func() time.Time { panic("clock unavailable") }
	})
	if got, err := panicking.Admit(context.Background(), identity.TenantID(tenant), "192.0.2.17", "browser"); got.evaluator.state != nil || !errors.Is(err, ErrInvalidAuthenticationAdmission) {
		t.Fatal("a panicking dependency admitted", err)
	}
	alerted := ssoDiscoveryOwner(t, func(c *EvaluatorConfig, _ *time.Time) {
		c.DecisionAudit.Delivery.Sink = decisionSink(func(context.Context, audit.Record) (audit.AppendResult, error) {
			return audit.AppendResult{}, audit.NewAppendError(audit.AppendRejected, errors.New("unavailable"))
		})
		c.DecisionAudit.Delivery.Mode, c.DecisionAudit.Delivery.RecoveryTimeout = audit.DeliveryFailOpenWithAlert, time.Second
		c.DecisionAudit.Delivery.Alerter = audit.AlertFunc(func(context.Context, audit.DeliveryAlert) error { return nil })
	})
	if got, err := alerted.Admit(context.Background(), identity.TenantID(tenant), "192.0.2.17", "browser"); got.evaluator.state != nil || !errors.Is(err, ErrDecisionAuditUnavailable) {
		t.Fatal("an audit that only alerted admitted discovery", err)
	}
}

// failingReader fails every read, standing in for unavailable entropy.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("entropy unavailable") }

// Admission refuses, without evaluating, when no attempt identifier can be
// drawn. Not parallel: it replaces the process-wide crypto/rand reader.
func TestSSODiscoveryAdmitRefusesWithoutEntropy(t *testing.T) {
	tenant, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	owner := ssoDiscoveryOwner(t, nil)
	original := rand.Reader
	t.Cleanup(func() { rand.Reader = original })
	rand.Reader = failingReader{}
	permit, err := owner.Admit(context.Background(), identity.TenantID(tenant), "192.0.2.17", "browser")
	if permit.evaluator.state != nil || !errors.Is(err, identity.ErrCommandIDEntropy) {
		t.Fatal("admission proceeded without entropy", err)
	}
}

// A permit is built only from a decision whose audit committed: the same
// committed decision with its audit delivery removed builds none.
func TestSSODiscoveryPermitRequiresACommittedAudit(t *testing.T) {
	tenant, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	owner := ssoDiscoveryOwner(t, nil)
	admitted, err := owner.Admit(context.Background(), identity.TenantID(tenant), "192.0.2.17", "browser")
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := ssoDiscoveryPermit(owner.evaluator, admitted.result, admitted.scope, admitted.subject)
	if err != nil || rebuilt.evaluator.state != owner.evaluator.state || rebuilt.scope != admitted.scope {
		t.Fatal("fixture: the committed decision built no permit", err)
	}
	unaudited := admitted.result
	unaudited.Audit = DecisionDelivery{}
	permit, err := ssoDiscoveryPermit(owner.evaluator, unaudited, admitted.scope, admitted.subject)
	if permit.evaluator.state != nil || !errors.Is(err, ErrInvalidAuthenticationAdmission) {
		t.Fatal("a decision without a committed audit built a permit", err)
	}
}
