package passwordpostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestAbortedPasswordChangeCustodyRequiresNativeService(t *testing.T) {
	for _, service := range []*KeyedPasswordChangeService{nil, {},
		{native: &PasswordChangeService{}},
		{native: &PasswordChangeService{source: &ReauthenticationService{}}},
	} {
		tx := &abortedPasswordChangeBeginProbe{t: t}
		got, err := service.StageAbortedPasswordChangeCustodyErasure(t.Context(), tx, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "")
		if got != 0 || !errors.Is(err, password.ErrPasswordWork) || tx.calls != 0 {
			t.Fatal("unconfigured owner reached custody transaction", err)
		}
	}
}

func TestAbortedPasswordChangeCustodyPreservesCancellation(t *testing.T) {
	service := &KeyedPasswordChangeService{config: func() KeyedPasswordChangeConfig {
		t.Fatal("cancelled erasure read native configuration")
		return KeyedPasswordChangeConfig{}
	}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, candidate := range []struct {
		ctx  context.Context
		want error
	}{{nil, password.ErrPasswordWork}, {ctx, context.Canceled}} {
		tx := &abortedPasswordChangeBeginProbe{t: t}
		got, err := service.StageAbortedPasswordChangeCustodyErasure(candidate.ctx, tx, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "")
		if got != 0 || !errors.Is(err, candidate.want) || tx.calls != 0 {
			t.Fatal("invalid context reached custody transaction or changed failure", err)
		}
	}
}

func TestAbortedPasswordChangeCustodyRejectsInvalidNativeConfiguration(t *testing.T) {
	service, _, input := abortedPasswordChangeOwnerService(t)
	defer clear(input.Proof)
	for _, name := range []string{"missing crypto", "missing configuration", "invalid request keys", "invalid coordinator"} {
		t.Run(name, func(t *testing.T) {
			candidate := *service
			switch name {
			case "missing crypto":
				candidate.crypto = nil
			case "missing configuration":
				candidate.config = nil
			case "invalid request keys":
				config := service.config()
				config.RequestKeys = kernel.RequestKeyConfig{}
				candidate.config = func() KeyedPasswordChangeConfig { return config }
			case "invalid coordinator":
				native, source := *service.native, *service.native.source
				source.c.Coordinator = kernel.CoordinatorConfig{}
				native.source, candidate.native = &source, &native
			}
			tx := &abortedPasswordChangeBeginProbe{t: t}
			got, err := candidate.StageAbortedPasswordChangeCustodyErasure(t.Context(), tx, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "")
			if got != 0 || !errors.Is(err, password.ErrPasswordWork) || tx.calls != 0 {
				t.Fatal("invalid native configuration reached custody transaction", err)
			}
		})
	}
}

// This fixture constructs native composition but forbids every connection.
// Transaction probes below prove adapter delegation, not PostgreSQL behavior.
func abortedPasswordChangeOwnerService(t *testing.T) (*KeyedPasswordChangeService, kernel.RequestKeyPreparationBinding, keyedPasswordChangeInput) {
	t.Helper()
	phase, binding, input := passwordChangeSubjectMatchOriginal(t)
	pool, err := database.Connect(t.Context(), database.Config{
		DSN: "postgres://localhost/adapter-test?sslmode=disable", StartupPolicy: database.StartupLazy,
		MaxConns: 1, Configure: func(config *database.PoolConfig) error {
			config.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
				return errors.New("adapter test forbids connections")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	policy := kernel.CommandQueryPolicy{PolicyVersion: 3, Clock: clock.System{}, Authorization: abortedPasswordChangePolicy{t}}
	config := phase.service.config()
	config.RequestKeys, err = kernel.NewRequestKeyConfig(binding.Namespace, [32]byte{4}, policy)
	if err != nil {
		t.Fatal(err)
	}
	phase.service.config = func() KeyedPasswordChangeConfig { return config }
	phase.service.native.source = &ReauthenticationService{pool: pool, c: ReauthenticationConfig{
		Repository: Config{MaximumDuration: time.Second},
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Second,
			CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {5}}},
	}}
	phase.service.native.c.Counters = &riskpg.Repository{}
	return phase.service, binding, input
}

type abortedPasswordChangePolicy struct{ t *testing.T }

func (p abortedPasswordChangePolicy) Decide(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
	p.t.Fatal("custody erasure requested current caller authorization")
	return authorization.Decision{}, password.ErrPasswordWork
}

func TestAbortedPasswordChangeCustodyUsesOriginalBearerAndCookieOwner(t *testing.T) {
	service, binding, input := abortedPasswordChangeOwnerService(t)
	defer clear(input.Proof)
	key, err := session.NewCSRFKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	browser, err := NewCookieKeyedPasswordChangeService(service, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	for _, original := range []*KeyedPasswordChangeService{service, browser.native()} {
		wire := passwordChangeSubjectInputWire(t, &keyedPasswordChangePhase{service: original}, binding, input)
		for _, selected := range []*KeyedPasswordChangeService{service, original} {
			_, owner, err := selected.passwordChangeInputOwner(t.Context())
			if err != nil {
				t.Fatal("original native composition was not selected", err)
			}
			matched, err := owner.MatchPasswordChangeRequestKeySubject(t.Context(), binding, wire, input.Binding.UserID)
			if err != nil || !matched {
				t.Fatal("selected custody owner cannot authenticate original profile", err)
			}
			foreign := *selected
			foreign.identity[0]++
			_, foreignOwner, err := foreign.passwordChangeInputOwner(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if matched, err := foreignOwner.MatchPasswordChangeRequestKeySubject(t.Context(), binding, wire, input.Binding.UserID); matched || !errors.Is(err, password.ErrPasswordWork) {
				t.Fatal("different native configuration authenticated custody", err)
			}
		}
	}
}

type abortedPasswordChangeBeginProbe struct {
	pgx.Tx
	t     *testing.T
	calls int
}

func (tx *abortedPasswordChangeBeginProbe) Begin(ctx context.Context) (pgx.Tx, error) {
	tx.calls++
	if _, finite := ctx.Deadline(); !finite {
		tx.t.Fatal("kernel borrowed transaction without finite deadline")
	}
	return nil, errors.New("controlled transaction begin failure")
}

func TestAbortedPasswordChangeCustodyDelegatesKernelValidationAndErrors(t *testing.T) {
	service, _, input := abortedPasswordChangeOwnerService(t)
	defer clear(input.Proof)
	coordinator, owner, err := service.passwordChangeInputOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant", UserID: input.Binding.UserID, CascadeID: "BAQEBAQEBAQEBAQEBAQEBA", Generation: 1}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/password", RetentionPolicyVersion: 1, Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}}
	for _, name := range []string{"nil transaction", "typed nil transaction", "unbounded context", "invalid scope", "invalid selection", "invalid original", "transaction failure"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			selectedScope, selectedConsumer, original := scope, selection, input.Binding.CommandID
			probe := &abortedPasswordChangeBeginProbe{t: t}
			var tx pgx.Tx = probe
			wantCalls := 0
			switch name {
			case "nil transaction":
				tx = nil
			case "typed nil transaction":
				tx = (*abortedPasswordChangeBeginProbe)(nil)
			case "unbounded context":
				ctx = context.Background()
			case "invalid scope":
				selectedScope.Generation = 0
			case "invalid selection":
				selectedConsumer.ID = "other"
			case "invalid original":
				original = ""
			case "transaction failure":
				wantCalls = 1
			}
			want, wantErr := coordinator.StageUserAnonymizePasswordChangeAbortedCustodyErasure(ctx, tx, selectedScope, selectedConsumer, original, owner)
			if probe.calls != wantCalls {
				t.Fatalf("kernel fixture calls = %d, want %d", probe.calls, wantCalls)
			}
			probe.calls = 0
			got, gotErr := service.StageAbortedPasswordChangeCustodyErasure(ctx, tx, selectedScope, selectedConsumer, original)
			if got != want || gotErr == nil || !reflect.DeepEqual(gotErr, wantErr) || probe.calls != wantCalls {
				t.Fatal("owner changed kernel outcome, error or single delegation", gotErr)
			}
		})
	}
}
