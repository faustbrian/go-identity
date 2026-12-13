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

func TestDirectoryUserInventoryPagesRequireOriginalLiveGraph(t *testing.T) {
	t.Parallel()
	budget := scim.SnapshotBudget{Resources: 1, Bytes: 4096}
	for _, worker := range []*DirectoryUserApplyService{nil, {}} {
		page, err := worker.ObserveInventoryDriftPage(t.Context(), ssopg.DirectoryUserInventoryDriftRequest{})
		if !errors.As(err, new(identity.InvalidInputError)) || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
			t.Fatal("an absent User owner disclosed a native preview", err)
		}
		page, err = worker.ContinueInventoryDriftPage(t.Context(), ssopg.DirectoryUserInventoryDriftPageCursor{}, budget)
		if !errors.As(err, new(identity.InvalidInputError)) || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
			t.Fatal("an absent User owner disclosed a native successor", err)
		}
		if owner, err := worker.RetainInventoryDriftPages(t.Context()); !errors.As(err, new(identity.InvalidInputError)) || owner != nil {
			t.Fatal("an absent User owner selected retained preview", err)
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
			worker := &DirectoryUserApplyService{state: test.state, tenant: "selected", executor: new(ssopg.DirectoryUserSyncService)}
			page, err := worker.ObserveInventoryDriftPage(t.Context(), ssopg.DirectoryUserInventoryDriftRequest{})
			if !errors.As(err, new(identity.UnavailableError)) || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
				t.Fatal("unavailable graph or tenant disclosed an inventory page", err)
			}
			page, err = worker.ContinueInventoryDriftPage(t.Context(), ssopg.DirectoryUserInventoryDriftPageCursor{}, budget)
			if !errors.As(err, new(identity.UnavailableError)) || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
				t.Fatal("unavailable graph or tenant disclosed a successor", err)
			}
			if owner, err := worker.RetainInventoryDriftPages(t.Context()); !errors.As(err, new(identity.UnavailableError)) || owner != nil {
				t.Fatal("unavailable graph or tenant selected retained custody", err)
			}
			custody := &DirectoryUserInventoryDriftPageCustody{service: *worker, native: new(ssopg.DirectoryUserInventoryDriftPageCustody)}
			if wire, err := custody.SealCursor(t.Context(), ssopg.DirectoryUserInventoryDriftPageCursor{}); !errors.As(err, new(identity.UnavailableError)) || wire != nil {
				t.Fatal("retained owner escaped its original graph lifetime", err)
			}
			page, err = custody.Continue(t.Context(), []byte("not-custody"), budget)
			if !errors.As(err, new(identity.UnavailableError)) || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
				t.Fatal("retained owner disclosed after its original graph lifetime", err)
			}
			if test.state.active != 0 {
				t.Fatal("a denied operation retained graph lifetime activity")
			}
		})
	}
}

func TestDirectoryUserInventoryPageCustodyRejectsMissingSelectionAndSerialization(t *testing.T) {
	t.Parallel()
	for _, owner := range []*DirectoryUserInventoryDriftPageCustody{nil, {}} {
		if wire, err := owner.SealCursor(t.Context(), ssopg.DirectoryUserInventoryDriftPageCursor{}); !errors.As(err, new(identity.InvalidInputError)) || wire != nil {
			t.Fatal("missing custody selection exported bytes", err)
		}
		page, err := owner.Continue(t.Context(), nil, scim.SnapshotBudget{Resources: 1, Bytes: 4096})
		if !errors.As(err, new(identity.InvalidInputError)) || !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
			t.Fatal("missing custody selection disclosed a preview", err)
		}
	}
	owner := DirectoryUserInventoryDriftPageCustody{}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if fmt.Sprintf(verb, owner) != "reference.DirectoryUserInventoryDriftPageCustody(redacted)" {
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

func TestDirectoryUserInventoryPagesCheckOriginalLifetimeBeforePublication(t *testing.T) {
	t.Parallel()
	lifetime, cancel := context.WithCancel(context.Background())
	state := &storeState{lifetime: lifetime}
	if err := directoryUserInventoryPagePublication(t.Context(), state); err != nil {
		t.Fatal("a live original lifetime refused publication", err)
	}
	cancel()
	if err := directoryUserInventoryPagePublication(t.Context(), state); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a canceled original lifetime allowed publication", err)
	}
	state = &storeState{closed: true, lifetime: context.Background()}
	if err := directoryUserInventoryPagePublication(t.Context(), state); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("closed lifetime allowed output before its cancellation callback", err)
	}
}

func TestDirectoryUserInventoryPagesRequireValidatedSelectionWithoutChangingOldMethods(t *testing.T) {
	t.Parallel()
	for _, phase := range []DirectoryUserPreviewSchema{0, DirectoryUserPreviewExpand, DirectoryUserPreviewValidate} {
		executor := new(ssopg.DirectoryUserSyncService)
		state := &storeState{lifetime: context.Background(), tenants: map[string]*tenantRecovery{"selected": {}},
			features: &featureState{composed: true, ready: true, timeout: time.Second, directoryUserPreviewSchema: phase,
				directorySync: &directorySyncState{users: &directoryUserSource{executor: executor}}}}
		worker := &DirectoryUserApplyService{state: state, tenant: "selected", executor: executor}
		page, err := worker.ObserveInventoryDriftPage(t.Context(), ssopg.DirectoryUserInventoryDriftRequest{})
		if !reflect.DeepEqual(page, ssopg.DirectoryUserInventoryDriftPage{}) {
			t.Fatal("an invalid native request disclosed an inventory page")
		}
		if phase == DirectoryUserPreviewValidate {
			if !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("validated graph did not delegate to its exact existing native User owner", err)
			}
		} else if !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("default or expansion-only graph selected runtime paging", err)
		}
		if report, err := worker.ObserveInventoryDrift(t.Context(), ssopg.DirectoryUserInventoryDriftRequest{}); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(report, ssopg.DirectoryUserInventoryDrift{}) {
			t.Fatal("preview phase changed ordinary complete-inventory delegation", err)
		}
		if result, err := worker.Apply(t.Context(), ssopg.DirectoryUserApplyRequest{}); !errors.Is(err, sso.ErrInvalidInput) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) {
			t.Fatal("preview phase changed ordinary User Apply delegation", err)
		}
		if state.active != 0 {
			t.Fatal("a phase-gated preview or old operation leaked original graph activity")
		}
	}
}
