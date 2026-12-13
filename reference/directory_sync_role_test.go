package reference

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestDirectoryGroupRoleDriftRequiresLiveSelection(t *testing.T) {
	t.Parallel()
	for _, service := range []*DirectoryGroupRoleApplyService{nil, {}} {
		if report, err := service.ObserveDrift(context.Background(), ssopg.DirectoryGroupRoleApplyRequest{}); report != (ssopg.DirectoryGroupRoleDrift{}) || !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("missing role worker must not expose a drift report", err)
		}
	}
	for _, state := range []*storeState{
		{features: &featureState{composed: true}},
		{closed: true, features: &featureState{composed: true, ready: true}},
	} {
		service := &DirectoryGroupRoleApplyService{state: state, executor: new(ssopg.DirectoryGroupRoleSyncService)}
		if report, err := service.ObserveDrift(context.Background(), ssopg.DirectoryGroupRoleApplyRequest{}); report != (ssopg.DirectoryGroupRoleDrift{}) || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("uninitialized or closed role graph must not expose a drift report", err)
		}
	}
}

func TestDirectoryRetainedRoleInventoryRequiresSelectedLiveGraph(t *testing.T) {
	t.Parallel()
	request := ssopg.DirectoryRetainedRoleInventoryDriftRequest{}
	role := &directoryGroupRoleSource{executor: new(ssopg.DirectoryGroupRoleSyncService)}
	for _, phase := range []DirectoryRoleInventorySchema{0, DirectoryRoleInventoryExpand, DirectoryRoleInventoryValidate} {
		state := &storeState{features: &featureState{composed: true, directorySync: &directorySyncState{
			groups: &directoryGroupSource{roles: role}, roleInventorySchema: phase,
		}}}
		worker, err := (FeatureSet{state: state}).DirectoryGroupRoleApply()
		if err != nil {
			t.Fatal("existing role worker selection changed", err)
		}
		report, err := worker.ObserveRetainedInventoryDrift(t.Context(), request)
		if report.Complete || report.Roles != nil || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("unselected or uninitialized graph exposed retained role inventory", phase, err)
		}
	}
}

func TestDirectoryGroupRoleApplyRequiresExplicitLiveSelection(t *testing.T) {
	t.Parallel()
	if role, err := (FeatureSet{}).DirectoryGroupRoleApply(); role != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("zero feature set must not expose a role worker", err)
	}
	source := &directoryGroupSource{}
	state := &storeState{features: &featureState{composed: true, directorySync: &directorySyncState{groups: source}}}
	features := FeatureSet{state: state}
	for _, selected := range []*directoryGroupRoleSource{nil, {}} {
		source.roles = selected
		if role, err := features.DirectoryGroupRoleApply(); role != nil || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("source or schema selection alone must not expose a role worker", err)
		}
	}
	source.roles = &directoryGroupRoleSource{executor: new(ssopg.DirectoryGroupRoleSyncService)}
	if role, err := features.DirectoryGroupRoleApply(); err != nil || role == nil {
		t.Fatal("explicit live role selection must expose its worker", err)
	}
	state.closed = true
	if role, err := features.DirectoryGroupRoleApply(); role != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("closed graph must not expose a role worker", err)
	}
}
