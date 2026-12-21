package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestOrganizationActiveRoleDisplaySelectsExistingOwner(t *testing.T) {
	state := activeRoleDisplayTestGraph()
	state.features.ready = false
	reader, err := (FeatureSet{state: state}).OrganizationActiveRoleDisplay()
	if err != nil || reader == nil || reader.state != state {
		t.Fatal("display reader did not borrow the selected graph before startup", err)
	}
	var _ interface {
		GetActiveRole(context.Context, organization.ActiveOrganizationReadRequest) (organization.ActiveRoleSummary, error)
	} = reader

	for name, features := range map[string]FeatureSet{
		"zero":               {},
		"uncomposed":         {state: &storeState{features: &featureState{organization: &organizationState{activeSelection: true}}}},
		"no organization":    {state: &storeState{features: &featureState{composed: true}}},
		"selection disabled": {state: &storeState{features: &featureState{composed: true, organization: &organizationState{}}}},
		"closed":             {state: &storeState{closed: true, features: state.features}},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := features.OrganizationActiveRoleDisplay(); err == nil || got != nil {
				t.Fatal("unselected or closed graph exposed role display")
			}
		})
	}
}

func TestOrganizationActiveRoleDisplayGuardsRetainedHandle(t *testing.T) {
	request := organization.ActiveOrganizationReadRequest{}
	request.Authentication.TenantID = "tenant-a"
	for _, name := range []string{"nil reader", "zero reader", "uninitialized", "selection disabled", "unknown tenant", "nil context", "canceled context", "expired context", "closed"} {
		t.Run(name, func(t *testing.T) {
			state := activeRoleDisplayTestGraph()
			reader, err := (FeatureSet{state: state}).OrganizationActiveRoleDisplay()
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			var want error = identity.UnavailableError{}
			switch name {
			case "nil reader":
				reader = nil
			case "zero reader":
				reader = &OrganizationActiveRoleDisplayReader{}
				want = identity.InvalidInputError{Field: "reference_organization"}
			case "uninitialized":
				state.features.ready = false
			case "selection disabled":
				state.features.organization.activeSelection = false
				want = organization.ErrForbidden
			case "unknown tenant":
				state.tenants = nil
			case "nil context":
				ctx = nil
				want = identity.InvalidInputError{Field: "reference_feature"}
			case "canceled context":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				want = context.Canceled
			case "expired context":
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
				want = context.DeadlineExceeded
			case "closed":
				state.closed = true
			}
			out, err := reader.GetActiveRole(ctx, request)
			if !errors.Is(err, want) || !reflect.DeepEqual(out, organization.ActiveRoleSummary{}) {
				t.Fatalf("denied display = %+v, %v; want zero result and %v", out, err, want)
			}
			if state.active != 0 {
				t.Fatal("denied display leaked graph admission")
			}
		})
	}
}

func TestOrganizationActiveRoleDisplayDelegatesToSelectedNativeOwner(t *testing.T) {
	state := activeRoleDisplayTestGraph()
	reader, err := (FeatureSet{state: state}).OrganizationActiveRoleDisplay()
	if err != nil {
		t.Fatal(err)
	}
	request := organization.ActiveOrganizationReadRequest{}
	request.Authentication.TenantID = "tenant-a"
	// An empty native owner rejects invalid input distinctly from graph admission.
	// Native authenticated display semantics are covered in its own module.
	out, err := reader.GetActiveRole(t.Context(), request)
	if !errors.Is(err, organization.ErrInvalidInput) || !reflect.DeepEqual(out, organization.ActiveRoleSummary{}) {
		t.Fatalf("native display rejection = %+v, %v", out, err)
	}
	if state.active != 0 {
		t.Fatal("native rejection leaked graph admission")
	}
	select {
	case <-state.drained:
	default:
		t.Fatal("native rejection did not drain its graph admission")
	}
}

func TestOrganizationActiveRoleDisplayRedactsOwner(t *testing.T) {
	reader, err := (FeatureSet{state: activeRoleDisplayTestGraph()}).OrganizationActiveRoleDisplay()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(reader); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("graph JSON serialization was not rejected", err)
	}
	if _, err := reader.MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("graph text serialization was not rejected", err)
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(format, reader); !strings.Contains(got, "redacted") {
			t.Fatal("graph diagnostic output was not redacted", got)
		}
	}
}

func activeRoleDisplayTestGraph() *storeState {
	return &storeState{
		lifetime: context.Background(),
		tenants:  map[string]*tenantRecovery{"tenant-a": {}},
		features: &featureState{
			composed: true, ready: true, timeout: time.Second,
			organization: &organizationState{activeSelection: true, operations: &organizationpg.OperationService{}},
		},
	}
}
