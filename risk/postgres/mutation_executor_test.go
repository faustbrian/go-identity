package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	database "github.com/faustbrian/go-postgres"
)

type executorAllow struct{}

func (executorAllow) Decide(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
}

// executorParticipant is an audit or lifecycle contributor with a fixed
// descriptor; the executor only composes it here and never invokes it.
type executorParticipant struct {
	descriptor identitypostgres.ContributorDescriptor
}

func (p executorParticipant) Descriptor() identitypostgres.ContributorDescriptor { return p.descriptor }
func (executorParticipant) PersistAudits(context.Context, identitypostgres.Work) error {
	return errors.New("executorParticipant persists nothing")
}
func (executorParticipant) PersistLifecycle(context.Context, identitypostgres.Work) error {
	return errors.New("executorParticipant persists nothing")
}
func (executorParticipant) RecoverParticipant(context.Context, identitypostgres.RecoveryWork) (identitypostgres.RecoveryStatus, error) {
	return identitypostgres.RecoveryUnknown, errors.New("executorParticipant recovers nothing")
}

// The executor composes from a complete configuration and refuses each
// missing or mismatched part alone.
func TestNewExecutorRefusesEachInvalidPart(t *testing.T) {
	_, key := evaluatedIssue(t, risk.PhoneResetInitiation)
	repository, err := NewRepository(Config{Schema: "risk_store", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1"})
	if err != nil {
		t.Fatal(err)
	}
	pool := lazyPool(t)
	base := func() ExecutorConfig {
		read := &identitypostgres.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 1, Authorization: executorAllow{}}
		admit := &identitypostgres.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 1, Authorization: executorAllow{}}
		return ExecutorConfig{
			Pool:                   pool,
			Repository:             repository,
			Audit:                  executorParticipant{identitypostgres.ContributorDescriptor{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1}},
			Lifecycle:              executorParticipant{identitypostgres.ContributorDescriptor{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}},
			Coordinator:            identitypostgres.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: read, AdmissionPolicy: admit},
			Caller:                 authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "phone-service"}, Tenant: "tenant", Action: "identity.risk.evaluate", Resource: authorization.Resource{Type: "identity.user", ID: "subject"}}},
			PolicyID:               "risk-policy",
			RetentionPolicyVersion: 1,
		}
	}
	if _, err := newExecutor(base(), true); err != nil {
		t.Fatal("a complete configuration was refused", err)
	}
	if _, err := newExecutor(base(), false); !errors.Is(err, risk.ErrInvalidPolicy) {
		t.Fatal("an invalid caller was accepted", err)
	}
	for name, change := range map[string]func(*ExecutorConfig){
		"a missing pool":              func(c *ExecutorConfig) { c.Pool = nil },
		"a pool without a database":   func(c *ExecutorConfig) { c.Pool = &database.Pool{} },
		"a missing repository":        func(c *ExecutorConfig) { c.Repository = nil },
		"a repository without schema": func(c *ExecutorConfig) { c.Repository = &Repository{} },
		"an invalid policy id":        func(c *ExecutorConfig) { c.PolicyID = "" },
		"retention version 0":         func(c *ExecutorConfig) { c.RetentionPolicyVersion = 0 },
		"a missing query policy":      func(c *ExecutorConfig) { c.Coordinator.QueryPolicy = nil },
		"a missing admission policy":  func(c *ExecutorConfig) { c.Coordinator.AdmissionPolicy = nil },
		"another query revision":      func(c *ExecutorConfig) { c.Coordinator.QueryPolicy.PolicyVersion = 2 },
		"another admission revision":  func(c *ExecutorConfig) { c.Coordinator.AdmissionPolicy.PolicyVersion = 2 },
	} {
		c := base()
		change(&c)
		if _, err := newExecutor(c, true); !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("the executor accepted", name, err)
		}
	}
}
