package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestDirectoryGroupInventoryPagesRequireOriginalLiveGraph(t *testing.T) {
	t.Parallel()
	budget := ssopg.DirectoryGroupInventoryDriftPageBudget{
		GroupBudget: scim.SnapshotBudget{Resources: 1, Bytes: 4096},
		UserBudget:  scim.SnapshotBudget{Resources: 128, Bytes: 65536}, MaximumEdges: 128,
	}
	for _, worker := range []*DirectoryGroupApplyService{nil, {}} {
		page, err := worker.ObserveInventoryDriftPage(t.Context(), ssopg.DirectoryGroupInventoryDriftRequest{})
		if !errors.As(err, new(identity.InvalidInputError)) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
			t.Fatal("an absent Group owner disclosed a native preview", err)
		}
		page, err = worker.ContinueInventoryDriftPage(t.Context(), ssopg.DirectoryGroupInventoryDriftPageCursor{}, budget)
		if !errors.As(err, new(identity.InvalidInputError)) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
			t.Fatal("an absent Group owner disclosed a native successor", err)
		}
		if owner, err := worker.RetainInventoryDriftPages(t.Context()); !errors.As(err, new(identity.InvalidInputError)) || owner != nil {
			t.Fatal("an absent Group owner selected retained preview", err)
		}
	}
	for _, test := range []struct {
		name  string
		state *storeState
	}{
		{"uninitialized", &storeState{features: &featureState{composed: true}}},
		{"closed", &storeState{closed: true, features: &featureState{composed: true, ready: true}}},
		{"missing current tenant", &storeState{lifetime: context.Background(), features: &featureState{composed: true, ready: true, timeout: time.Second}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			worker := &DirectoryGroupApplyService{state: test.state, tenant: "selected", executor: new(ssopg.DirectoryGroupSyncService)}
			page, err := worker.ObserveInventoryDriftPage(t.Context(), ssopg.DirectoryGroupInventoryDriftRequest{})
			if !errors.As(err, new(identity.UnavailableError)) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
				t.Fatal("unavailable graph or tenant disclosed an inventory page", err)
			}
			page, err = worker.ContinueInventoryDriftPage(t.Context(), ssopg.DirectoryGroupInventoryDriftPageCursor{}, budget)
			if !errors.As(err, new(identity.UnavailableError)) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
				t.Fatal("unavailable graph or tenant disclosed a successor", err)
			}
			if owner, err := worker.RetainInventoryDriftPages(t.Context()); !errors.As(err, new(identity.UnavailableError)) || owner != nil {
				t.Fatal("unavailable graph or tenant selected retained custody", err)
			}
			custody := &DirectoryGroupInventoryDriftPageCustody{service: *worker, native: new(ssopg.DirectoryGroupInventoryDriftPageCustody)}
			if wire, err := custody.SealCursor(t.Context(), ssopg.DirectoryGroupInventoryDriftPageCursor{}); !errors.As(err, new(identity.UnavailableError)) || wire != nil {
				t.Fatal("retained owner escaped its original graph lifetime", err)
			}
			page, err = custody.Continue(t.Context(), []byte("not-custody"), budget)
			if !errors.As(err, new(identity.UnavailableError)) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
				t.Fatal("retained owner disclosed after its original graph lifetime", err)
			}
			if test.state.active != 0 {
				t.Fatal("a denied operation retained graph lifetime activity")
			}
		})
	}
}

func TestDirectoryGroupInventoryPageCustodyRejectsMissingSelectionAndSerialization(t *testing.T) {
	t.Parallel()
	for _, owner := range []*DirectoryGroupInventoryDriftPageCustody{nil, {}} {
		if wire, err := owner.SealCursor(t.Context(), ssopg.DirectoryGroupInventoryDriftPageCursor{}); !errors.As(err, new(identity.InvalidInputError)) || wire != nil {
			t.Fatal("missing custody selection exported bytes", err)
		}
		page, err := owner.Continue(t.Context(), nil, ssopg.DirectoryGroupInventoryDriftPageBudget{})
		if !errors.As(err, new(identity.InvalidInputError)) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
			t.Fatal("missing custody selection disclosed a preview", err)
		}
	}
	owner := DirectoryGroupInventoryDriftPageCustody{}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if fmt.Sprintf(verb, owner) != "reference.DirectoryGroupInventoryDriftPageCustody(redacted)" {
			t.Fatal("retained preview formatting disclosed borrowed graph owners")
		}
	}
	if _, err := json.Marshal(owner); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("retained preview owner was JSON serializable", err)
	}
	if _, err := owner.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("retained preview owner was text serializable", err)
	}
}

func TestDirectoryGroupInventoryPagesCheckOriginalLifetimeBeforePublication(t *testing.T) {
	t.Parallel()
	lifetime, cancel := context.WithCancel(context.Background())
	state := &storeState{lifetime: lifetime}
	if err := directoryGroupInventoryPagePublication(t.Context(), state); err != nil {
		t.Fatal("a live original lifetime refused publication", err)
	}
	cancel()
	if err := directoryGroupInventoryPagePublication(t.Context(), state); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a canceled original lifetime allowed publication", err)
	}
	state = &storeState{closed: true, lifetime: context.Background()}
	if err := directoryGroupInventoryPagePublication(t.Context(), state); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("closed lifetime allowed output before its cancellation callback", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := directoryGroupInventoryPagePublication(ctx, &storeState{lifetime: context.Background()}); !errors.Is(err, context.Canceled) {
		t.Fatal("a canceled caller allowed publication", err)
	}
}

func TestDirectoryGroupInventoryPagesDoNotActivateFromOrdinaryGroupSelection(t *testing.T) {
	t.Parallel()
	executor := new(ssopg.DirectoryGroupSyncService)
	state := &storeState{lifetime: context.Background(), tenants: map[string]*tenantRecovery{"selected": {}},
		features: &featureState{composed: true, ready: true, timeout: time.Second,
			directorySync: &directorySyncState{groups: &directoryGroupSource{executor: executor}}}}
	worker := &DirectoryGroupApplyService{state: state, tenant: "selected", executor: executor}
	page, err := worker.ObserveInventoryDriftPage(t.Context(), ssopg.DirectoryGroupInventoryDriftRequest{})
	if !errors.As(err, new(identity.UnavailableError)) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
		t.Fatal("ordinary Group selection implicitly activated paging", err)
	}
	if owner, err := worker.RetainInventoryDriftPages(t.Context()); !errors.As(err, new(identity.UnavailableError)) || owner != nil {
		t.Fatal("ordinary Group selection implicitly activated retained custody", err)
	}
	if report, err := worker.ObserveInventoryDrift(t.Context(), ssopg.DirectoryGroupInventoryDriftRequest{}); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(report, ssopg.DirectoryGroupInventoryDrift{}) {
		t.Fatal("preview selection changed ordinary complete-inventory delegation", err)
	}
	if result, err := worker.Apply(t.Context(), ssopg.DirectoryGroupApplyRequest{}); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
		t.Fatal("preview selection changed ordinary Group Apply delegation", err)
	}
	if state.active != 0 {
		t.Fatal("a denied preview or ordinary operation leaked graph activity")
	}
}
