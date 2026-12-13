package passwordpostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestAbortedPasswordChangeCustodyDiscoveryRequiresNativeService(t *testing.T) {
	for _, service := range []*KeyedPasswordChangeService{nil, {},
		{native: &PasswordChangeService{}},
		{native: &PasswordChangeService{source: &ReauthenticationService{}}},
	} {
		got, err := service.ListAbortedPasswordChangeCustodyCandidates(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "", 1)
		if !reflect.DeepEqual(got, kernel.UserAnonymizePasswordChangeAbortedCustodyCandidates{}) || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("discovery accepted missing native composition", got, err)
		}
	}
}

func TestAbortedPasswordChangeCustodyDiscoveryPreservesCancellation(t *testing.T) {
	service := &KeyedPasswordChangeService{config: func() KeyedPasswordChangeConfig {
		t.Fatal("cancelled discovery read native configuration")
		return KeyedPasswordChangeConfig{}
	}}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, candidate := range []struct {
		ctx  context.Context
		want error
	}{{nil, password.ErrPasswordWork}, {cancelled, context.Canceled}} {
		got, err := service.ListAbortedPasswordChangeCustodyCandidates(candidate.ctx, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "", 1)
		if !reflect.DeepEqual(got, kernel.UserAnonymizePasswordChangeAbortedCustodyCandidates{}) || !errors.Is(err, candidate.want) {
			t.Fatal("discovery changed original context failure", got, err)
		}
	}
}

func TestAbortedPasswordChangeCustodyDiscoveryPreservesKernelAdmission(t *testing.T) {
	service, _, input := abortedPasswordChangeOwnerService(t)
	defer clear(input.Proof)
	coordinator, owner, err := service.passwordChangeInputOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant", UserID: input.Binding.UserID, CascadeID: "BAQEBAQEBAQEBAQEBAQEBA", Generation: 1}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/password", RetentionPolicyVersion: 1, Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}}
	for _, name := range []string{"nil transaction", "typed nil transaction", "unbounded context", "invalid scope", "invalid selection", "invalid cursor", "zero page", "oversized page", "admission failure"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			selectedScope, selectedConsumer, after, limit := scope, selection, input.Binding.CommandID, 1
			probe := &abortedPasswordChangeDiscoveryProbe{t: t, parent: ctx}
			var tx pgx.Tx = probe
			wantCalls := 0
			switch name {
			case "nil transaction":
				tx = nil
			case "typed nil transaction":
				tx = (*abortedPasswordChangeDiscoveryProbe)(nil)
			case "unbounded context":
				ctx = context.Background()
			case "invalid scope":
				selectedScope.Generation = 0
			case "invalid selection":
				selectedConsumer.ID = "other"
			case "invalid cursor":
				after = "invalid"
			case "zero page":
				limit = 0
			case "oversized page":
				limit = 17
			case "admission failure":
				wantCalls = 1
			}
			want, wantErr := coordinator.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(ctx, tx, selectedScope, selectedConsumer, after, limit, owner)
			if probe.calls != wantCalls {
				t.Fatalf("kernel admission reads = %d, want %d", probe.calls, wantCalls)
			}
			probe.calls = 0
			got, gotErr := service.ListAbortedPasswordChangeCustodyCandidates(ctx, tx, selectedScope, selectedConsumer, after, limit)
			if !reflect.DeepEqual(got, want) || gotErr == nil || !reflect.DeepEqual(gotErr, wantErr) || probe.calls != wantCalls {
				t.Fatal("native adapter changed kernel admission, page, or error", got, gotErr)
			}
		})
	}
}

// Kernel-native PostgreSQL tests own admission and SQL semantics. This probe
// fails its first borrowed read; it neither opens a connection nor starts a
// transaction, and any attempt to add transaction ownership panics via pgx.Tx.
type abortedPasswordChangeDiscoveryProbe struct {
	pgx.Tx
	t      *testing.T
	parent context.Context
	calls  int
}

func (tx *abortedPasswordChangeDiscoveryProbe) QueryRow(ctx context.Context, _ string, _ ...any) pgx.Row {
	tx.calls++
	wantDeadline, _ := tx.parent.Deadline()
	if deadline, finite := ctx.Deadline(); !finite || deadline != wantDeadline {
		tx.t.Fatal("discovery replaced its caller's earlier deadline")
	}
	return abortedPasswordChangeDiscoveryFailure{}
}

type abortedPasswordChangeDiscoveryFailure struct{}

func (abortedPasswordChangeDiscoveryFailure) Scan(...any) error {
	return errors.New("controlled borrowed admission read failure")
}
